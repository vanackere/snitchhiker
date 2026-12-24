//! NFQUEUE: new connections are held until a verdict, and nothing passes when nobody decides (unless the table says
//! to fail open).

use std::net::TcpListener;
use std::os::fd::AsFd;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use snitchhiker_netfilter::netlink::{Socket, Writer};
use snitchhiker_netfilter::nftables::{Table, encode_install, encode_remove};
use snitchhiker_netfilter::queue::{Queue, START, Verdict};

use crate::util::check;

/// The test VMs' unprivileged user (see e2e/vm.sh).
pub const MALLORY_UID: u32 = 1001;

/// The table, installed for the life of the value and removed when it is dropped.
pub struct Installed;

impl Installed {
    pub fn new(bypass: bool) -> Result<Self, String> {
        let table = Table {
            queues: 1,
            bypass,
            ..Table::default()
        };
        let mut socket = Socket::open().map_err(|e| format!("netlink socket: {e}"))?;
        let mut writer = Writer::new();
        let batch = encode_install(&mut writer, &table, 1);
        socket
            .transact(&writer, batch.first, batch.last)
            .map_err(|e| format!("installing the table: {e}"))?;
        Ok(Self)
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        if let Ok(mut socket) = Socket::open() {
            let mut writer = Writer::new();
            let batch = encode_remove(&mut writer, "snitchhiker", 1);
            let _ = socket.transact(&writer, batch.first, batch.last);
        }
    }
}

/// Connects to 127.0.0.1:`port` as mallory, giving up after `timeout`; returns how long it took and whether it
/// connected.
fn connect_as_mallory(port: u16, timeout: Duration) -> Result<(Duration, bool), String> {
    let script = format!(
        "import socket\ns = socket.create_connection(('127.0.0.1', {port}), timeout={})\nprint('connected')",
        timeout.as_secs_f32()
    );
    let start = Instant::now();
    let Output { status, stdout, .. } = Command::new("runuser")
        .args(["-u", "mallory", "--", "python3", "-c", &script])
        .output()
        .map_err(|e| format!("runuser: {e}"))?;
    let connected = status.success() && String::from_utf8_lossy(&stdout).contains("connected");
    Ok((start.elapsed(), connected))
}

/// What the queue thread saw of the first packet.
#[derive(Debug)]
struct Seen {
    uid: Option<u32>,
    destination_port: Option<u16>,
    syn_only: bool,
}

/// Binds queue 0 and gives every packet `verdict` after `hold`, reporting the first one to `port`, until `stop`.
/// Packets to other ports (the VM's own NTP or DNS) get the verdict too but aren't reported.
fn serve(
    port: u16,
    verdict: Verdict,
    hold: Duration,
    stop: Arc<AtomicBool>,
    seen: mpsc::Sender<Seen>,
) -> Result<thread::JoinHandle<Result<(), String>>, String> {
    let mut queue = Queue::bind(0).map_err(|e| format!("binding queue 0: {e}"))?;
    Ok(thread::spawn(move || {
        let mut first = true;
        while !stop.load(Ordering::Relaxed) {
            let mut decided = Vec::new();
            for packet in queue.receive().map_err(|e| format!("receive: {e}"))? {
                let tcp = packet.payload.get(20..);
                let destination_port = tcp
                    .and_then(|t| t.get(2..4))
                    .and_then(|p| p.try_into().ok())
                    .map(u16::from_be_bytes);
                if first && destination_port == Some(port) {
                    first = false;
                    let _ = seen.send(Seen {
                        uid: packet.uid,
                        destination_port,
                        syn_only: tcp
                            .and_then(|t| t.get(13))
                            .is_some_and(|f| f & 0x17 == 0x02),
                    });
                }
                decided.push(packet.id);
            }
            thread::sleep(hold);
            for id in decided {
                queue
                    .verdict(id, verdict)
                    .map_err(|e| format!("verdict: {e}"))?;
            }
        }
        Ok(())
    }))
}

fn listener() -> Result<(TcpListener, u16), String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("listen: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    Ok((listener, port))
}

/// Wakes a queue thread blocked in `receive` by making one more connection, after `stop` was set.
fn wake(port: u16) {
    let _ = std::net::TcpStream::connect_timeout(
        &([127, 0, 0, 1], port).into(),
        Duration::from_millis(200),
    );
}

pub fn holds_until_accepted() -> Result<(), String> {
    let _table = Installed::new(false)?;
    let (_listener, port) = listener()?;
    let stop = Arc::new(AtomicBool::new(false));
    let (sender, seen) = mpsc::channel();
    let worker = serve(
        port,
        Verdict::Accept,
        Duration::from_secs(2),
        Arc::clone(&stop),
        sender,
    )?;
    let (took, connected) = connect_as_mallory(port, Duration::from_secs(10))?;
    stop.store(true, Ordering::Relaxed);
    wake(port);
    let _ = worker.join();
    let seen = seen
        .recv_timeout(Duration::from_secs(1))
        .map_err(|_| "no packet was queued".to_owned())?;
    let found = format!("{seen:?}, took {took:?}, connected: {connected}");
    check(connected, "the connection didn't go through", &found)?;
    check(took >= Duration::from_secs(2), "it wasn't held", &found)?;
    check(seen.uid == Some(MALLORY_UID), "wrong socket owner", &found)?;
    check(
        seen.destination_port == Some(port),
        "wrong destination port",
        &found,
    )?;
    check(seen.syn_only, "the queued packet isn't a SYN", &found)
}

pub fn dropped_never_connects() -> Result<(), String> {
    let _table = Installed::new(false)?;
    let (_listener, port) = listener()?;
    let stop = Arc::new(AtomicBool::new(false));
    let (sender, _seen) = mpsc::channel();
    let worker = serve(
        port,
        Verdict::Drop,
        Duration::ZERO,
        Arc::clone(&stop),
        sender,
    )?;
    let (took, connected) = connect_as_mallory(port, Duration::from_secs(3))?;
    stop.store(true, Ordering::Relaxed);
    wake(port);
    let _ = worker.join();
    check(
        !connected,
        "a dropped connection went through",
        &format!("{took:?}"),
    )
}

pub fn unbound_fails_closed() -> Result<(), String> {
    let _table = Installed::new(false)?;
    let (_listener, port) = listener()?;
    let (took, connected) = connect_as_mallory(port, Duration::from_secs(3))?;
    check(
        !connected,
        "a connection went through with no daemon and no bypass",
        &format!("{took:?}"),
    )
}

pub fn unbound_with_bypass_fails_open() -> Result<(), String> {
    let _table = Installed::new(true)?;
    let (_listener, port) = listener()?;
    let (took, connected) = connect_as_mallory(port, Duration::from_secs(3))?;
    check(
        connected,
        "with bypass, a connection didn't go through with no daemon",
        &format!("{took:?}"),
    )
}

/// New UDP flows with large payloads, more than a queue's socket has room for. A socket sends until its own buffer is
/// full of held packets, 100 at most.
const FLOOD: &str = "import socket
for _ in range(400):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    for port in range(20000, 20100):
        try: s.sendto(b'x' * 8000, ('127.0.0.1', port))
        except BlockingIOError: break
        except OSError: pass";

/// Packets queue 0 couldn't deliver, its socket's receive buffer being full.
fn lost() -> u64 {
    std::fs::read_to_string("/proc/net/netfilter/nfnetlink_queue")
        .unwrap_or_default()
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|fields| fields.first() == Some(&"0"))
        .and_then(|fields| fields.get(6)?.parse().ok())
        .unwrap_or(0)
}

/// Accepts a new connection to `port` and drops the rest of what is queued; whether the connection came within `wait`.
fn accept_only(queue: &mut Queue, port: u16, wait: Duration) -> Result<bool, String> {
    let deadline = Instant::now() + wait;
    loop {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            return Ok(false);
        };
        let timeout = PollTimeout::try_from(left).map_err(|e| e.to_string())?;
        let mut fds = [PollFd::new(queue.as_fd(), PollFlags::POLLIN)];
        if poll(&mut fds, timeout).map_err(|e| format!("poll: {e}"))? == 0 {
            return Ok(false);
        }
        let mut decided = Vec::new();
        for packet in queue.receive().map_err(|e| format!("receive: {e}"))? {
            let wanted = packet.payload.get(9) == Some(&6)
                && packet.payload.get(22..24) == Some(&port.to_be_bytes()[..]);
            decided.push((packet.id, wanted));
        }
        for &(id, wanted) in &decided {
            let verdict = if wanted {
                Verdict::Accept
            } else {
                Verdict::Drop
            };
            queue
                .verdict(id, verdict)
                .map_err(|e| format!("verdict: {e}"))?;
        }
        if decided.iter().any(|&(_, wanted)| wanted) {
            return Ok(true);
        }
    }
}

/// An unprivileged program can overflow the queue's socket; the queue goes on.
pub fn goes_on_after_overflow() -> Result<(), String> {
    let mut queue = Queue::bind_copying(0, START, Verdict::Drop)
        .map_err(|e| format!("binding queue 0: {e}"))?;
    let _table = Installed::new(true)?;
    let Output { status, stderr, .. } = Command::new("runuser")
        .args(["-u", "mallory", "--", "python3", "-c", FLOOD])
        .output()
        .map_err(|e| format!("runuser: {e}"))?;
    let stderr = String::from_utf8_lossy(&stderr);
    check(status.success(), "the flood failed", &stderr)?;
    let lost = lost();
    check(lost > 0, "the socket didn't overflow", "0 packets lost")?;

    let (_listener, port) = listener()?;
    // What the flood left, first.
    accept_only(&mut queue, port, Duration::from_millis(500))?;
    let connecting = thread::spawn(move || connect_as_mallory(port, Duration::from_secs(3)));
    let held = accept_only(&mut queue, port, Duration::from_secs(5))?;
    let (took, connected) = connecting
        .join()
        .map_err(|_| "the connecting thread panicked".to_owned())??;
    let found = format!("{lost} packets lost, connected {connected} after {took:?}");
    check(held, "a later connection wasn't held", &found)?;
    check(connected, "a later connection wasn't accepted", &found)
}

/// Packets queue 0 holds for a verdict.
fn held() -> Option<u64> {
    std::fs::read_to_string("/proc/net/netfilter/nfnetlink_queue")
        .ok()?
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .find(|fields| fields.first() == Some(&"0"))
        .and_then(|fields| fields.get(2)?.parse().ok())
}

/// A queue bound while its table is already in place and connections are made (a restart with `fail = closed`): every
/// packet it is given can be decided, none stays held without the daemon knowing.
pub fn bound_under_traffic_holds_nothing_unknown() -> Result<(), String> {
    let _table = Installed::new(true)?;
    for round in 0..30 {
        let stop = Arc::new(AtomicBool::new(false));
        let sender = thread::spawn({
            let stop = Arc::clone(&stop);
            move || {
                while !stop.load(Ordering::Relaxed) {
                    let Ok(socket) = std::net::UdpSocket::bind("127.0.0.1:0") else {
                        continue;
                    };
                    let _ = socket.set_nonblocking(true);
                    for port in 20000..20050 {
                        let _ = socket.send_to(b"x", ("127.0.0.1", port));
                    }
                }
            }
        });
        thread::sleep(Duration::from_millis(5));
        let queue = Queue::bind(0);
        stop.store(true, Ordering::Relaxed);
        sender
            .join()
            .map_err(|_| "the sending thread panicked".to_owned())?;
        let mut queue = queue.map_err(|e| format!("binding queue 0: {e}"))?;
        accept_only(&mut queue, 0, Duration::from_millis(50))?;
        let held = held();
        check(
            held == Some(0),
            "packets are held that the queue's reader was never given",
            &format!("round {round}: {held:?}"),
        )?;
    }
    Ok(())
}
