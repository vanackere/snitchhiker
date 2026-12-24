//! Network namespaces the daemon decides inside (plan §5.10).
//!
//! - **Rootless containers'**: their connections reach the host through a user-mode helper (pasta, slirp4netns),
//!   which makes them itself, so from the host only the container is known, not its program. A namespace is managed
//!   from the first connection of its helper the host sees (that one is decided as the container's), for as long as
//!   the container's process runs: a pidfd says when it ends.
//! - **Named ones** (`ip netns`, a WireGuard namespace): nothing in them passes the host's tables at all. Every
//!   namespace mounted under `/run/netns` is managed, from its mount to its unmount; the mount table's change
//!   notifications say when either happens, so nothing is polled.
//!
//! Inside, the daemon installs its table and binds a queue, on a thread that entered the namespace, and decides
//! packets by the exact (namespace, flow) of the attribution programs, as on the host. A helper's connections for a
//! managed namespace are let through by the host's layer, which would otherwise decide them a second time with less
//! to go on. The namespace is let go when it ends (the daemon's sockets would otherwise keep it alive). Its table is
//! watched: something in there with `CAP_NET_ADMIN` deleting it gets it put back, and an alert.

use std::collections::HashMap;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use snitchhiker_netfilter::netlink::Writer;
use snitchhiker_netfilter::nftables::{Monitor, Table, encode_install};
use snitchhiker_netfilter::queue::{Queue, Verdict};
use tracing::{debug, info, warn};

use crate::runtime::{Daemon, Shared};

/// Where named namespaces are mounted, as init sees it. The service has mounts of its own, and `ip netns` cuts the
/// directory's from those it was copied from: a namespace added later may never show there.
const NAMED: &str = "/proc/1/root/run/netns";

/// Init's mounts, which signal their changes.
const MOUNTS: &str = "/proc/1/mountinfo";

/// How a managed namespace is entered, and what says it ended.
enum Source {
    /// A container's process: entered through it, ended with it.
    Process(u32),
    /// A named namespace: entered through its mount; ended when the manager drops the other end of this pipe.
    Named { path: PathBuf, ended: OwnedFd },
}

/// A managed namespace.
struct Entry {
    /// The daemon decides inside it now: its table and queue are in place.
    ready: bool,
    /// For a named namespace: its name, the key its connections' history rows carry (as a container's identity,
    /// with the runtime `netns`), and the end of the pipe that ends its thread when dropped.
    named: Option<(Arc<str>, Arc<str>, OwnedFd)>,
}

/// The namespaces managed, by inode; and where requests to manage one go.
#[derive(Default)]
pub struct Namespaces {
    managed: Mutex<HashMap<u64, Entry>>,
    requests: Mutex<Option<Sender<(Source, u64)>>>,
}

impl Namespaces {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Entry>> {
        self.managed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the daemon decides inside the namespace `inode` now.
    pub fn is_managed(&self, inode: u64) -> bool {
        self.lock().get(&inode).is_some_and(|e| e.ready)
    }

    /// The name of the named namespace `inode`, and its history key.
    pub fn named(&self, inode: u64) -> Option<(Arc<str>, Arc<str>)> {
        self.lock().get(&inode).and_then(|e| {
            e.named
                .as_ref()
                .map(|(name, key, _)| (Arc::clone(name), Arc::clone(key)))
        })
    }

    fn ready(&self, inode: u64) {
        if let Some(entry) = self.lock().get_mut(&inode) {
            entry.ready = true;
        }
    }

    fn send(&self, source: Source, inode: u64) {
        if let Some(requests) = self
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let _ = requests.send((source, inode));
        }
    }

    /// Asks for the network namespace `inode` of process `pid` (a container's) to be decided inside, until the
    /// process ends; from the packet path, so the work is the manager thread's. Nothing happens if it is managed.
    pub fn request(&self, pid: u32, inode: u64) {
        {
            let mut managed = self.lock();
            if managed.contains_key(&inode) {
                return;
            }
            managed.insert(
                inode,
                Entry {
                    ready: false,
                    named: None,
                },
            );
        }
        self.send(Source::Process(pid), inode);
    }

    /// Starts the manager thread, which starts a thread for each namespace to manage, and the watch of named ones.
    pub fn spawn(daemon: &Arc<Daemon>) -> std::io::Result<()> {
        let (sender, receiver) = channel::<(Source, u64)>();
        *daemon
            .shared
            .namespaces
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(sender);
        {
            let daemon = Arc::clone(daemon);
            thread::Builder::new()
                .name("netns-manager".to_owned())
                .spawn(move || {
                    for (source, inode) in receiver {
                        let for_thread = Arc::clone(&daemon);
                        let spawned = thread::Builder::new().name(format!("netns-{inode}")).spawn(
                            move || {
                                let ended = run(&for_thread, source, inode);
                                let namespaces = &for_thread.shared.namespaces;
                                namespaces.forget(inode);
                                match ended {
                                    // It may have got a name since, passed over as it was still managed.
                                    Ok(true) => namespaces.sync_named(),
                                    Ok(false) => {}
                                    Err(error) => {
                                        warn!(%error, inode, "deciding inside a namespace");
                                    }
                                }
                            },
                        );
                        if let Err(error) = spawned {
                            warn!(%error, "starting a namespace's thread");
                            daemon.shared.namespaces.forget(inode);
                        }
                    }
                })?;
        }
        let daemon = Arc::clone(daemon);
        thread::Builder::new()
            .name("netns-named".to_owned())
            .spawn(move || {
                if let Err(error) = watch_named(&daemon.shared.namespaces) {
                    warn!(%error, "watching named network namespaces");
                }
            })?;
        Ok(())
    }

    fn forget(&self, inode: u64) {
        self.lock().remove(&inode);
    }

    /// Manages the named namespaces mounted now, and lets go of those unmounted.
    fn sync_named(&self) {
        let mounted = named_namespaces();
        let mut managed = self.lock();
        // Unmounted: dropping the pipe's end ends the namespace's thread, which forgets it. By inode: a name may have
        // gone to another namespace since, and a namespace have another name left.
        for (inode, entry) in managed.iter_mut() {
            let Some((name, key, _)) = &mut entry.named else {
                continue;
            };
            let mut names = mounted.iter().filter(|(_, _, i)| i == inode).peekable();
            let Some((other, _, _)) = names.peek() else {
                entry.named = None;
                continue;
            };
            if !names.any(|(n, _, _)| **n == **name) {
                (*name, *key) = (Arc::from(other.as_str()), key_of(other));
            }
        }
        let mut new = Vec::new();
        for (name, path, inode) in mounted {
            if managed.contains_key(&inode) {
                continue;
            }
            let Ok((ended, end)) = rustix::pipe::pipe() else {
                continue;
            };
            managed.insert(
                inode,
                Entry {
                    ready: false,
                    named: Some((Arc::from(name.as_str()), key_of(&name), end)),
                },
            );
            new.push((Source::Named { path, ended }, inode));
        }
        drop(managed);
        for (source, inode) in new {
            self.send(source, inode);
        }
    }
}

/// The key the history rows of the namespace `name`'s connections carry.
fn key_of(name: &str) -> Arc<str> {
    let container = snitchhiker_core::context::Container {
        runtime: "netns".to_owned(),
        name: name.to_owned(),
        ..Default::default()
    };
    Arc::from(container.key())
}

/// The named namespaces mounted under [`NAMED`]: their names, paths and inodes. A name for the daemon's own namespace
/// is left out: it is decided already.
fn named_namespaces() -> Vec<(String, PathBuf, u64)> {
    let Ok(own) = std::fs::metadata("/proc/self/ns/net") else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(NAMED) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let meta = std::fs::metadata(entry.path()).ok()?;
            // Before its mount (or after), the file is an ordinary empty one.
            (meta.dev() == own.dev() && meta.ino() != own.ino()).then(|| {
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    entry.path(),
                    meta.ino(),
                )
            })
        })
        .collect()
}

/// Follows mounts and unmounts under [`NAMED`].
fn watch_named(namespaces: &Namespaces) -> std::io::Result<()> {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    let mountinfo = std::fs::File::open(MOUNTS)?;
    namespaces.sync_named();
    loop {
        let mut fds = [PollFd::new(mountinfo.as_fd(), PollFlags::POLLPRI)];
        poll(&mut fds, PollTimeout::NONE).map_err(std::io::Error::from)?;
        // The change is acknowledged by reading the file again from its start.
        let mut file = &mountinfo;
        let _ = std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(0));
        let _ = std::io::Read::read_to_end(&mut file, &mut Vec::new());
        namespaces.sync_named();
    }
}

/// The table inside a managed namespace: the host's, with one queue and no forwarding.
fn table(shared: &Shared) -> Table {
    Table {
        queue: shared.config.queue,
        queues: 1,
        // With nothing bound to the queue (the daemon killed outright), packets pass, whatever `fail` says: the
        // service's cleanup after a crash can't reach into the namespaces to remove these tables.
        bypass: true,
        ..Table::default()
    }
}

fn install(table: &Table) -> std::io::Result<()> {
    let mut socket = snitchhiker_netfilter::netlink::Socket::open()?;
    let mut writer = Writer::new();
    let batch = encode_install(&mut writer, table, 1);
    socket.transact(&writer, batch.first, batch.last)
}

/// The namespace's thread: in the namespace from its first line, until it ends (true) or its queue is lost.
fn run(daemon: &Arc<Daemon>, source: Source, inode: u64) -> std::io::Result<bool> {
    let shared = &daemon.shared;
    let (namespace, ended): (std::fs::File, OwnedFd) = match source {
        Source::Process(pid) => {
            let pidfd = rustix::process::pidfd_open(
                rustix::process::Pid::from_raw(i32::try_from(pid).unwrap_or(-1))
                    .ok_or_else(|| std::io::Error::other("no such process"))?,
                rustix::process::PidfdFlags::empty(),
            )?;
            (std::fs::File::open(format!("/proc/{pid}/ns/net"))?, pidfd)
        }
        Source::Named { path, ended } => (std::fs::File::open(path)?, ended),
    };
    // The process or the mount may be another's by now. In the daemon's own namespace, the table installed below would
    // replace the daemon's.
    let opened = namespace.metadata()?.ino();
    if opened != inode || opened == u64::from(shared.netns) {
        return Err(std::io::Error::other(
            "another network namespace took its place",
        ));
    }
    // This thread only: the daemon's others stay where they are.
    rustix::thread::move_into_link_name_space(
        namespace.as_fd(),
        Some(rustix::thread::LinkNameSpaceType::Network),
    )?;
    drop(namespace);
    let netns = u32::try_from(inode).unwrap_or(0);
    let table = table(shared);
    let mut monitor = Monitor::open()?;
    // The queue before the table: one another program holds leaves nothing in place.
    let mut queue = Queue::bind(table.queue)?;
    install(&table)?;
    let writer = shared.broker.add_writer(queue.verdict_writer()?);
    shared.namespaces.ready(inode);
    info!(inode, name = ?shared.namespaces.named(inode).map(|n| n.0), "deciding inside a network namespace");
    let served = serve(
        daemon,
        &mut queue,
        &mut monitor,
        &table,
        &ended,
        (writer, netns),
    );
    let ended = served.is_ok();
    if let Err(error) = served {
        crate::runtime::queue_lost(table.queue, Some(inode), &error.into());
    }
    shared.broker.remove_writer(writer);
    debug!(inode, "a network namespace is let go");
    Ok(ended)
}

fn serve(
    daemon: &Daemon,
    queue: &mut Queue,
    monitor: &mut Monitor,
    table: &Table,
    ended: &OwnedFd,
    (writer, netns): (usize, u32),
) -> std::io::Result<()> {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    let shared = &daemon.shared;
    let mut processes = crate::process::ProcessCache::new(shared.host);
    let mut senders = crate::forward::Senders::default();
    let mut verdicts: Vec<(u32, Verdict)> = Vec::with_capacity(64);
    // The deletions still to be announced that are the daemon's own: each install starts with one.
    let mut own: usize = 1;
    // When to try again to put the table back, after a failure.
    let mut again: Option<Instant> = None;
    loop {
        let (packets, tampered, ended) = {
            let wait = again.map_or(PollTimeout::NONE, |at| {
                let left = at.saturating_duration_since(Instant::now()).as_millis();
                // A millisecond more: never woken just before it.
                PollTimeout::from(u16::try_from(left + 1).unwrap_or(u16::MAX))
            });
            let mut fds = [
                PollFd::new(queue.as_fd(), PollFlags::POLLIN),
                PollFd::new(monitor.as_fd(), PollFlags::POLLIN),
                PollFd::new(ended.as_fd(), PollFlags::POLLIN),
            ];
            poll(&mut fds, wait).map_err(std::io::Error::from)?;
            let ready = |fd: &PollFd<'_>| fd.revents().is_some_and(|r| !r.is_empty());
            (ready(&fds[0]), ready(&fds[1]), ready(&fds[2]))
        };
        if ended {
            return Ok(());
        }
        // Counted rather than the table looked for: one of the same name could have replaced it.
        let removed = if !tampered {
            again
                .is_some_and(|at| Instant::now() >= at)
                .then_some(false)
        } else if let Some(deletions) = monitor.deletions(&[&table.name])? {
            let others = deletions > own;
            own = own.saturating_sub(deletions);
            others.then_some(true)
        } else {
            // One of the announcements lost may have been a deletion: the table is installed again whatever is there.
            own = 0;
            Some(
                crate::runtime::table_missing(&table.name).unwrap_or_else(|error| {
                    warn!(%error, netns, "looking for the table in a network namespace");
                    false
                }),
            )
        };
        if let Some(missing) = removed {
            let put_back = install(table);
            if put_back.is_ok() {
                own = own.saturating_add(1);
            }
            let first = again.is_none();
            again = put_back
                .is_err()
                .then(|| Instant::now() + Duration::from_secs(1));
            if missing {
                daemon.raise(&crate::alerts::NewAlert {
                    kind: "table_removed",
                    title: "Something in a container removed the daemon's nftables table there"
                        .to_owned(),
                    body: match &put_back {
                        Ok(()) => {
                            "It was put back. A process in the container holds CAP_NET_ADMIN."
                                .to_owned()
                        }
                        Err(error) => format!("Putting it back failed: {error}"),
                    },
                    rule: None,
                });
            } else if let Err(error) = &put_back
                && first
            {
                warn!(%error, netns, "installing the table again in a network namespace");
            }
        }
        if !packets {
            continue;
        }
        verdicts.clear();
        for packet in queue.receive()? {
            let decided = crate::runtime::decide(
                shared,
                &mut processes,
                &mut senders,
                &packet,
                (writer, netns),
                None,
            );
            if let Some(verdict) = decided.verdict {
                verdicts.push((packet.id, verdict));
            }
        }
        for &(id, verdict) in &verdicts {
            queue.verdict(id, verdict)?;
        }
    }
}
