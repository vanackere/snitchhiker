//! Snitchhiker's eBPF programs, embedded in the binary, and their loader.
//!
//! The programs (in `bpf/`, `GPL-2.0-only OR MIT`) record, for every new TCP connection and UDP flow, which process
//! opened it, keyed by the flow; [`Attribution::owner`] looks a queued packet's flow up. The hooks run before the
//! flow's first packet leaves, so its owner is known by the time the packet is queued.
//!
//! [`Resolutions`] are the names processes resolve through libc's `getaddrinfo()`, with the addresses it returned
//! them (uprobes, `bpf/names.bpf.c`).

// Some of what the programs report is read from the memory of any process: an overflow or a panic would be its to
// cause.
#![cfg_attr(not(test), deny(clippy::arithmetic_side_effects, clippy::panic))]

use std::net::IpAddr;

use aya::maps::{HashMap, MapData, RingBuf};
use aya::programs::{FEntry, FExit, UProbe, uprobe::UProbeScope};
use aya::{Btf, Ebpf};

/// The compiled programs (`build.rs`), aligned as the ELF parser needs.
static ATTRIBUTION: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/attribution.bpf.o"));

static NAMES: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/names.bpf.o"));

/// Where distributions keep the C library, for when this process doesn't map it itself (a static build).
const LIBC_PATHS: &[&str] = &[
    "/usr/lib/libc.so.6",
    "/usr/lib/x86_64-linux-gnu/libc.so.6",
    "/lib/x86_64-linux-gnu/libc.so.6",
    "/usr/lib/aarch64-linux-gnu/libc.so.6",
    "/lib/aarch64-linux-gnu/libc.so.6",
    "/usr/lib64/libc.so.6",
    "/lib64/libc.so.6",
];

/// The system's C library: the one this process is linked to (from its memory map), or where distributions keep it.
fn libc_path() -> Option<std::path::PathBuf> {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    maps.lines()
        .filter_map(|line| line.split_whitespace().nth(5))
        .find(|path| {
            std::path::Path::new(path)
                .file_name()
                .is_some_and(|name| name == "libc.so.6")
        })
        .map(std::path::PathBuf::from)
        .or_else(|| {
            LIBC_PATHS
                .iter()
                .map(std::path::PathBuf::from)
                .find(|path| path.exists())
        })
}
const ADDRESSES: usize = 8;
const NAME_LEN: usize = 256;
const RESOLVED_LEN: usize = 24 + ADDRESSES * 16 + NAME_LEN;

/// Each entry program and the kernel function it is attached to.
const ENTRY_HOOKS: &[(&str, &str)] = &[
    ("on_tcp_connect", "tcp_connect"),
    ("on_udp_sendmsg", "udp_sendmsg"),
    ("on_udpv6_sendmsg", "udpv6_sendmsg"),
    ("on_tcp_read", "tcp_cleanup_rbuf"),
    ("on_udp_read", "skb_consume_udp"),
];

/// Each exit program (it sees the function's result) and its function.
const EXIT_HOOKS: &[(&str, &str)] = &[
    ("on_tcp_sent", "tcp_sendmsg"),
    ("on_udp_sent", "udp_sendmsg"),
    ("on_udpv6_sent", "udpv6_sendmsg"),
];

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const KEY_LEN: usize = 28;
const OWNER_LEN: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("loading the eBPF object: {0}")]
    Load(#[from] aya::EbpfError),
    #[error("reading the kernel's BTF: {0}")]
    Btf(#[from] aya::BtfError),
    #[error("program {program}: {source}")]
    Program {
        program: &'static str,
        source: aya::programs::ProgramError,
    },
    #[error("map {map}: {source}")]
    Map {
        map: &'static str,
        source: aya::maps::MapError,
    },
    #[error("the object has no {0}")]
    Missing(&'static str),
}

/// A flow as its first packet identifies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// The inode number of the sending socket's network namespace.
    pub netns: u32,
    /// `IPPROTO_TCP` or `IPPROTO_UDP`.
    pub protocol: u8,
    pub source_port: u16,
    pub destination: IpAddr,
    pub destination_port: u16,
}

impl FlowKey {
    /// The key as the programs store it: `struct flow_key`, in the machine's byte order.
    #[must_use]
    pub fn encode(&self) -> [u8; KEY_LEN] {
        let mut key = [0_u8; KEY_LEN];
        let (family, address) = match self.destination {
            IpAddr::V4(address) => {
                let mut bytes = [0_u8; 16];
                if let Some(head) = bytes.get_mut(..4) {
                    head.copy_from_slice(&address.octets());
                }
                (AF_INET, bytes)
            }
            IpAddr::V6(address) => (AF_INET6, address.octets()),
        };
        let fields: [&[u8]; 7] = [
            &self.netns.to_ne_bytes(),
            &[self.protocol],
            &[family],
            &self.source_port.to_ne_bytes(),
            &self.destination_port.to_ne_bytes(),
            &[0, 0],
            &address,
        ];
        for (target, byte) in key.iter_mut().zip(fields.into_iter().flatten()) {
            *target = *byte;
        }
        key
    }
}

/// Who opened a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowOwner {
    pub cgroup: u64,
    /// The socket's cookie, the key of its byte counts.
    pub cookie: u64,
    /// `CLOCK_MONOTONIC` nanoseconds when the flow was recorded.
    pub ktime: u64,
    /// When the process started, in nanoseconds since boot; with `pid`, it identifies the process.
    pub start_boottime: u64,
    /// The process (thread group) id.
    pub pid: u32,
    /// The thread id.
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    /// The thread's name, NUL-padded.
    pub comm: [u8; 16],
}

impl FlowOwner {
    fn decode(bytes: &[u8; OWNER_LEN]) -> Self {
        let u64_at = |at: usize| {
            bytes
                .get(at..)
                .and_then(|b| b.first_chunk())
                .map_or(0, |b| u64::from_ne_bytes(*b))
        };
        let u32_at = |at: usize| {
            bytes
                .get(at..)
                .and_then(|b| b.first_chunk())
                .map_or(0, |b| u32::from_ne_bytes(*b))
        };
        let mut comm = [0_u8; 16];
        if let Some(source) = bytes.get(48..64) {
            comm.copy_from_slice(source);
        }
        Self {
            cgroup: u64_at(0),
            cookie: u64_at(8),
            ktime: u64_at(16),
            start_boottime: u64_at(24),
            pid: u32_at(32),
            tid: u32_at(36),
            uid: u32_at(40),
            gid: u32_at(44),
            comm,
        }
    }

    /// The thread's name, up to its first NUL.
    #[must_use]
    pub fn comm(&self) -> &[u8] {
        let end = self
            .comm
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.comm.len());
        self.comm.get(..end).unwrap_or_default()
    }
}

/// The attribution programs, loaded and attached for as long as this lives.
pub struct Attribution {
    flows: HashMap<MapData, [u8; KEY_LEN], [u8; OWNER_LEN]>,
    bytes: HashMap<MapData, [u8; 8], [u8; 16]>,
    _ebpf: Ebpf,
}

impl Attribution {
    /// Loads the programs (fitting them to the running kernel's BTF) and attaches them.
    pub fn load() -> Result<Self, Error> {
        let mut ebpf = Ebpf::load(ATTRIBUTION)?;
        let btf = Btf::from_sys_fs()?;
        for &(program, function) in ENTRY_HOOKS {
            let hook: &mut FEntry = ebpf
                .program_mut(program)
                .ok_or(Error::Missing(program))?
                .try_into()
                .map_err(|source| Error::Program { program, source })?;
            hook.load(function, &btf)
                .map_err(|source| Error::Program { program, source })?;
            hook.attach()
                .map_err(|source| Error::Program { program, source })?;
        }
        for &(program, function) in EXIT_HOOKS {
            let hook: &mut FExit = ebpf
                .program_mut(program)
                .ok_or(Error::Missing(program))?
                .try_into()
                .map_err(|source| Error::Program { program, source })?;
            hook.load(function, &btf)
                .map_err(|source| Error::Program { program, source })?;
            hook.attach()
                .map_err(|source| Error::Program { program, source })?;
        }
        let map = ebpf.take_map("flows").ok_or(Error::Missing("flows"))?;
        let flows = HashMap::try_from(map).map_err(|source| Error::Map {
            map: "flows",
            source,
        })?;
        let map = ebpf.take_map("bytes").ok_or(Error::Missing("bytes"))?;
        let bytes = HashMap::try_from(map).map_err(|source| Error::Map {
            map: "bytes",
            source,
        })?;
        Ok(Self {
            flows,
            bytes,
            _ebpf: ebpf,
        })
    }

    /// Every counted socket: (cookie, bytes sent, bytes read). Walks the live sockets in the map.
    pub fn socket_bytes(&self) -> impl Iterator<Item = (u64, u64, u64)> + '_ {
        self.bytes
            .iter()
            .filter_map(Result::ok)
            .map(|(cookie, counts)| {
                let half = |at: usize| {
                    counts
                        .get(at..)
                        .and_then(|b| b.first_chunk())
                        .map_or(0, |b| u64::from_ne_bytes(*b))
                };
                (u64::from_ne_bytes(cookie), half(0), half(8))
            })
    }

    /// The owner of a flow, if the programs saw it open.
    #[must_use]
    pub fn owner(&self, key: &FlowKey) -> Option<FlowOwner> {
        self.flows
            .get(&key.encode(), 0)
            .ok()
            .map(|owner| FlowOwner::decode(&owner))
    }
}

/// A name a process resolved through `getaddrinfo()`, with the addresses it was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub pid: u32,
    /// When the process started, in nanoseconds since boot; with `pid`, it identifies the process.
    pub start_boottime: u64,
    /// The name as the process asked it (it may be an address written out, or not end in a dot).
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

impl Resolved {
    fn decode(bytes: &[u8]) -> Option<Self> {
        let start_boottime = u64::from_ne_bytes(bytes.get(0..8)?.try_into().ok()?);
        let pid = u32::from_ne_bytes(bytes.get(8..12)?.try_into().ok()?);
        let count =
            usize::try_from(u32::from_ne_bytes(bytes.get(12..16)?.try_into().ok()?)).ok()?;
        let families = bytes.get(16..16 + ADDRESSES)?;
        let mut addresses = Vec::with_capacity(count.min(ADDRESSES));
        for index in 0..count.min(ADDRESSES) {
            #[expect(
                clippy::arithmetic_side_effects,
                reason = "index is less than ADDRESSES"
            )]
            let at = 24 + index * 16;
            let raw: &[u8; 16] = bytes.get(at..)?.first_chunk()?;
            addresses.push(match *families.get(index)? {
                AF_INET => IpAddr::from(<[u8; 4]>::try_from(raw.get(..4)?).ok()?),
                AF_INET6 => IpAddr::from(*raw),
                _ => continue,
            });
        }
        let name = bytes.get(24 + ADDRESSES * 16..RESOLVED_LEN)?;
        let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        Some(Self {
            pid,
            start_boottime,
            name: String::from_utf8_lossy(name.get(..end)?).into_owned(),
            addresses,
        })
    }
}

/// The `getaddrinfo()` uprobes, attached to the system's C library for as long as this lives. Programs linked to
/// another C library (a container's, a static binary) aren't seen.
pub struct Resolutions {
    events: RingBuf<MapData>,
    _ebpf: Ebpf,
}

impl Resolutions {
    /// Loads the programs and attaches them to `getaddrinfo()` of the system's C library.
    pub fn load() -> Result<Self, Error> {
        let libc = libc_path().ok_or(Error::Missing("C library (libc.so.6)"))?;
        let mut ebpf = Ebpf::load(NAMES)?;
        for program in ["on_getaddrinfo", "on_getaddrinfo_return"] {
            let probe: &mut UProbe = ebpf
                .program_mut(program)
                .ok_or(Error::Missing("a getaddrinfo program"))?
                .try_into()
                .map_err(|source| Error::Program {
                    program: "getaddrinfo",
                    source,
                })?;
            probe.load().map_err(|source| Error::Program {
                program: "getaddrinfo",
                source,
            })?;
            probe
                .attach(["getaddrinfo"], &libc, UProbeScope::AllProcesses)
                .map_err(|source| Error::Program {
                    program: "getaddrinfo",
                    source,
                })?;
        }
        let map = ebpf
            .take_map("resolutions")
            .ok_or(Error::Missing("resolutions"))?;
        let events = RingBuf::try_from(map).map_err(|source| Error::Map {
            map: "resolutions",
            source,
        })?;
        Ok(Self {
            events,
            _ebpf: ebpf,
        })
    }

    /// The descriptor that becomes readable when resolutions wait (for `poll`).
    #[must_use]
    pub fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.events)
    }

    /// Every resolution waiting, given to `each`.
    pub fn drain(&mut self, mut each: impl FnMut(Resolved)) {
        while let Some(item) = self.events.next() {
            if let Some(resolved) = Resolved::decode(&item) {
                each(resolved);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn keys_have_the_c_layout() {
        let key = FlowKey {
            netns: 0x0102_0304,
            protocol: 6,
            source_port: 0x0a0b,
            destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            destination_port: 443,
        };
        let bytes = key.encode();
        assert_eq!(&bytes[0..4], &0x0102_0304_u32.to_ne_bytes());
        assert_eq!(&bytes[4..6], &[6, AF_INET]);
        assert_eq!(&bytes[6..8], &0x0a0b_u16.to_ne_bytes());
        assert_eq!(&bytes[8..10], &443_u16.to_ne_bytes());
        assert_eq!(&bytes[10..12], &[0, 0]);
        assert_eq!(&bytes[12..16], &[198, 51, 100, 7]);
        assert!(bytes[16..].iter().all(|&b| b == 0));
    }

    #[test]
    fn ipv6_keys_carry_the_whole_address() {
        let key = FlowKey {
            netns: 1,
            protocol: 17,
            source_port: 1,
            destination: IpAddr::V6(Ipv6Addr::LOCALHOST),
            destination_port: 53,
        };
        let bytes = key.encode();
        assert_eq!(bytes[5], AF_INET6);
        assert_eq!(&bytes[12..], &Ipv6Addr::LOCALHOST.octets());
    }

    #[test]
    fn resolutions_decode_the_c_layout() {
        let mut bytes = [0_u8; RESOLVED_LEN];
        bytes[0..8].copy_from_slice(&5_u64.to_ne_bytes());
        bytes[8..12].copy_from_slice(&42_u32.to_ne_bytes());
        bytes[12..16].copy_from_slice(&2_u32.to_ne_bytes());
        bytes[16] = AF_INET;
        bytes[17] = AF_INET6;
        bytes[24..28].copy_from_slice(&[203, 0, 113, 9]);
        bytes[40..56].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        bytes[152..167].copy_from_slice(b"api.example.com");
        let resolved = Resolved::decode(&bytes).unwrap();
        assert_eq!((resolved.pid, resolved.start_boottime), (42, 5));
        assert_eq!(resolved.name, "api.example.com");
        assert_eq!(
            resolved.addresses,
            [
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
    }

    #[test]
    fn owners_decode_the_c_layout() {
        let mut bytes = [0_u8; OWNER_LEN];
        bytes[8..16].copy_from_slice(&99_u64.to_ne_bytes());
        bytes[24..32].copy_from_slice(&7_u64.to_ne_bytes());
        bytes[32..36].copy_from_slice(&42_u32.to_ne_bytes());
        bytes[40..44].copy_from_slice(&1001_u32.to_ne_bytes());
        bytes[48..52].copy_from_slice(b"curl");
        let owner = FlowOwner::decode(&bytes);
        assert_eq!(owner.cookie, 99);
        assert_eq!(owner.start_boottime, 7);
        assert_eq!(owner.pid, 42);
        assert_eq!(owner.uid, 1001);
        assert_eq!(owner.comm(), b"curl");
    }
}
