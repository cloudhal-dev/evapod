//! Bounds on what visitors can make a gateway or an agent hold.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv6Addr},
    num::NonZeroU32,
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};

use tokio_util::sync::CancellationToken;

/// Counts open connections, in total and per address.
#[derive(Debug)]
pub struct ConnectionCap {
    max_total: usize,
    max_per_address: usize,
    open: Mutex<Open>,
}

#[derive(Debug, Default)]
struct Open {
    total: usize,
    per_address: HashMap<IpAddr, usize>,
}

/// Holds one place under the cap until it is dropped.
#[derive(Debug)]
pub struct Place {
    cap: Arc<ConnectionCap>,
    address: IpAddr,
}

/// One IPv6 visitor usually has a whole /64 to pick addresses from.
fn counted_as(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() & !(u64::MAX as u128))),
        v4 => v4,
    }
}

impl ConnectionCap {
    pub fn new(max_total: usize, max_per_address: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_address,
            open: Mutex::default(),
        })
    }

    /// How many are open now.
    pub fn open(&self) -> usize {
        self.open.lock().expect("no panic while counting").total
    }

    /// Takes a place, or `None` when the cap is reached.
    pub fn enter(self: &Arc<Self>, address: IpAddr) -> Option<Place> {
        let address = counted_as(address);
        let mut open = self.open.lock().expect("no panic while counting");
        if open.total >= self.max_total {
            return None;
        }
        let count = open.per_address.entry(address).or_default();
        if *count >= self.max_per_address {
            return None;
        }
        *count += 1;
        open.total += 1;
        Some(Place {
            cap: self.clone(),
            address,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.cap.open.lock().expect("no panic while counting");
        open.total -= 1;
        if let Some(count) = open.per_address.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                open.per_address.remove(&self.address);
            }
        }
    }
}

/// Limits how fast one address may open connections. Each address has `burst` in stock and gets
/// `per_second` back.
#[derive(Debug)]
pub struct ArrivalRate {
    per_second: f64,
    burst: f64,
    addresses: Mutex<Addresses>,
}

#[derive(Debug, Default)]
struct Addresses {
    stock: HashMap<IpAddr, (f64, Instant)>,
    /// The table is cleaned when it has grown to this size.
    clean_at: usize,
}

impl ArrivalRate {
    pub fn new(per_second: NonZeroU32, burst: NonZeroU32) -> Self {
        Self {
            per_second: per_second.get().into(),
            burst: burst.get().into(),
            addresses: Mutex::default(),
        }
    }

    pub fn admit(&self, address: IpAddr, now: Instant) -> bool {
        let refilled = |(stock, since): (f64, Instant)| {
            let back = now.saturating_duration_since(since).as_secs_f64() * self.per_second;
            (stock + back).min(self.burst)
        };
        let mut addresses = self.addresses.lock().expect("no panic while counting");
        if addresses.stock.len() >= addresses.clean_at {
            // A full stock says no more than no entry. Cleaning only after the table has doubled
            // keeps the cost of it small for each visitor.
            addresses
                .stock
                .retain(|_, entry| refilled(*entry) < self.burst);
            addresses.clean_at = (addresses.stock.len() * 2).max(1024);
        }
        let entry = addresses
            .stock
            .entry(counted_as(address))
            .or_insert((self.burst, now));
        let stock = refilled(*entry);
        let admitted = stock >= 1.0;
        *entry = (if admitted { stock - 1.0 } else { stock }, now);
        admitted
    }
}

/// Bounds the memory for data that waits: in a gateway for visitors or agents that take it slowly, in an
/// agent for visitors or origins that do. Nobody can see how much waits for one of them, only how much
/// it can be at most, so each one counts in full. That includes the socket buffers. They belong to the
/// kernel, which counts them against the same memory limit.
#[derive(Debug)]
pub struct WaitingRoom {
    bytes: u64,
    waiting: Mutex<Waiting>,
}

#[derive(Debug, Default)]
struct Waiting {
    next: u64,
    bytes: u64,
    /// In the order in which they began to wait.
    since: BTreeMap<u64, Entry>,
}

#[derive(Debug)]
struct Entry {
    address: IpAddr,
    bytes: u64,
    out: CancellationToken,
}

impl Waiting {
    /// The one that has waited longest, of the address that has the most. Otherwise one address could
    /// take the whole room and push out everybody who is only paused. What an address has is counted
    /// in `share`s, so that among addresses with little the time decides and not a slightly larger
    /// buffer.
    fn next_to_go(&self, share: u64) -> Option<CancellationToken> {
        let mut addresses = HashMap::<_, (u64, u64)>::new();
        for (ticket, entry) in &self.since {
            // The first ticket of an address is its oldest one.
            addresses.entry(entry.address).or_insert((0, *ticket)).0 += entry.bytes;
        }
        let most = addresses
            .into_values()
            .max_by_key(|(bytes, oldest)| (bytes / share, Reverse(*oldest)));
        Some(self.since[&most?.1].out.clone())
    }

    fn remove(&mut self, ticket: u64) {
        if let Some(entry) = self.since.remove(&ticket) {
            self.bytes -= entry.bytes;
        }
    }
}

/// Something that waits, until it is dropped.
#[derive(Debug)]
pub struct Waiter {
    room: Arc<WaitingRoom>,
    ticket: u64,
}

impl WaitingRoom {
    pub fn new(bytes: u64) -> Arc<Self> {
        Arc::new(Self {
            bytes,
            waiting: Mutex::default(),
        })
    }

    /// Always lets `bytes` in. When that is too much, others go: their `out` is cancelled, and
    /// everything that came with the same one leaves together. The last one may stay, however much
    /// it has.
    pub fn enter(self: &Arc<Self>, address: IpAddr, bytes: u64, out: CancellationToken) -> Waiter {
        let mut waiting = self.waiting.lock().expect("no panic while counting");
        let ticket = waiting.next;
        waiting.next += 1;
        // One that has to go already is not counted a second time.
        if !out.is_cancelled() {
            waiting.bytes += bytes;
            let address = counted_as(address);
            let entry = Entry {
                address,
                bytes,
                out,
            };
            waiting.since.insert(ticket, entry);
        }
        let share = (self.bytes / 8).max(1);
        while waiting.bytes > self.bytes
            && waiting.since.len() > 1
            && let Some(out) = waiting.next_to_go(share)
        {
            out.cancel();
            waiting.since.retain(|_, entry| !entry.out.is_cancelled());
            waiting.bytes = waiting.since.values().map(|entry| entry.bytes).sum();
        }
        Waiter {
            room: self.clone(),
            ticket,
        }
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        let mut waiting = self.room.waiting.lock().expect("no panic while counting");
        waiting.remove(self.ticket);
    }
}

const LEAST_WAITING_BYTES: u64 = 128 << 20;

/// A quarter of the memory this process may use, and at least 128 MB.
pub fn default_waiting_bytes() -> u64 {
    let memory = memory_under(Path::new("/")).or_else(memory_from_sysctl);
    memory.map_or(LEAST_WAITING_BYTES, |all| {
        (all / 4).max(LEAST_WAITING_BYTES)
    })
}

/// Linux: the machine's memory, or less when a container or a service manager allows less. The
/// limit of every group above this process's own counts too.
fn memory_under(root: &Path) -> Option<u64> {
    let machine = std::fs::read_to_string(root.join("proc/meminfo")).ok()?;
    let machine = machine
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let machine: u64 = machine.trim().strip_suffix("kB")?.trim().parse().ok()?;

    let groups = std::fs::read_to_string(root.join("proc/self/cgroup")).unwrap_or_default();
    let group = groups.lines().find_map(|line| line.strip_prefix("0::/"));
    let limits = Path::new(group.unwrap_or_default())
        .ancestors()
        .filter_map(|group| {
            let file = root.join("sys/fs/cgroup").join(group).join("memory.max");
            // The file says "max" where there is no limit.
            std::fs::read_to_string(file).ok()?.trim().parse().ok()
        });
    limits.chain([machine * 1024]).min()
}

/// macOS, where only a system call or this command knows.
fn memory_from_sysctl() -> Option<u64> {
    let output = std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()?;
    String::from_utf8(output.stdout).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn one_address_cannot_take_every_place() {
        let cap = ConnectionCap::new(3, 2);
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let first = cap.enter(a).unwrap();
        let _second = cap.enter(a).unwrap();
        assert!(cap.enter(a).is_none());
        let _third = cap.enter(b).unwrap();
        assert!(cap.enter(b).is_none(), "the total is reached");
        drop(first);
        assert!(cap.enter(b).is_some());
    }

    #[test]
    fn an_ipv6_network_counts_as_one() {
        let cap = ConnectionCap::new(9, 1);
        let _place = cap.enter("2001:db8::1".parse().unwrap()).unwrap();
        assert!(cap.enter("2001:db8::ffff:1".parse().unwrap()).is_none());
        assert!(cap.enter("2001:db8:0:1::1".parse().unwrap()).is_some());
    }

    #[test]
    fn nothing_is_kept_after_the_last_connection() {
        let cap = ConnectionCap::new(9, 9);
        drop(cap.enter("192.0.2.1".parse().unwrap()));
        assert!(cap.open.lock().unwrap().per_address.is_empty());
    }

    fn rate() -> ArrivalRate {
        ArrivalRate::new(NonZeroU32::new(50).unwrap(), NonZeroU32::new(200).unwrap())
    }

    #[test]
    fn an_address_that_comes_too_often_has_to_wait() {
        let rate = rate();
        let (a, b) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let start = Instant::now();
        let admitted = |address, now| (0..500).filter(|_| rate.admit(address, now)).count();
        assert_eq!(admitted(a, start), 200);
        assert_eq!(admitted(b, start), 200, "another address has its own stock");
        assert_eq!(admitted(a, start + Duration::from_secs(1)), 50);
        assert_eq!(admitted(a, start + Duration::from_secs(60)), 200);
    }

    #[test]
    fn addresses_that_left_are_forgotten() {
        let rate = rate();
        let start = Instant::now();
        for second in 0..50 {
            for n in 0..200 {
                let address = IpAddr::from([10, 0, second, n]);
                rate.admit(address, start + Duration::from_secs(second.into()));
            }
        }
        let known = rate.addresses.lock().unwrap().stock.len();
        assert!(known <= 1024, "{known} of 10000");
    }

    #[test]
    fn the_longest_waiting_visitor_leaves_a_full_room() {
        let room = WaitingRoom::new(250);
        let [a, b, c, d] = [1, 2, 3, 4].map(|n| IpAddr::from([192, 0, 2, n]));
        let out = [(); 4].map(|()| CancellationToken::new());
        let first = room.enter(a, 100, out[0].clone());
        // A little more than the others must not matter.
        let second = room.enter(b, 110, out[1].clone());
        assert!(!out[0].is_cancelled());
        let _third = room.enter(c, 100, out[2].clone());
        assert!(out[0].is_cancelled());
        assert!(!out[1].is_cancelled());
        // It leaves late, and must not take the place of somebody else with it.
        drop(first);
        drop(second);
        let _fourth = room.enter(d, 100, out[3].clone());
        assert!(!out[2].is_cancelled());
        assert_eq!(room.waiting.lock().unwrap().bytes, 200);
    }

    #[test]
    fn as_many_go_as_the_next_one_needs() {
        let room = WaitingRoom::new(1000);
        let enter = |n, bytes| {
            let out = CancellationToken::new();
            let address = IpAddr::from([192, 0, 2, n]);
            (room.enter(address, bytes, out.clone()), out)
        };
        let small = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map(|n| enter(n, 100));
        let large = enter(10, 120);
        let gone = small.iter().filter(|(_, out)| out.is_cancelled());
        assert_eq!(gone.count(), 2);
        assert!(small[0].1.is_cancelled() && small[1].1.is_cancelled());
        assert!(!large.1.is_cancelled());
    }

    #[test]
    fn a_visitor_goes_with_everything_it_has() {
        let room = WaitingRoom::new(300);
        let [a, b] = [1, 2].map(|n| IpAddr::from([192, 0, 2, n]));
        let [greedy, other] = [(); 2].map(|()| CancellationToken::new());
        let _other = room.enter(b, 100, other.clone());
        let _all = [(); 5].map(|()| room.enter(a, 60, greedy.clone()));
        assert!(greedy.is_cancelled());
        assert!(!other.is_cancelled());
        assert_eq!(room.waiting.lock().unwrap().bytes, 100);
    }

    #[test]
    fn one_address_cannot_push_out_the_others() {
        let room = WaitingRoom::new(300);
        let paused = CancellationToken::new();
        let _paused = room.enter("192.0.2.1".parse().unwrap(), 100, paused.clone());
        let greedy: IpAddr = "192.0.2.2".parse().unwrap();
        let mut held = Vec::new();
        for _ in 0..10 {
            let out = CancellationToken::new();
            held.push((room.enter(greedy, 100, out.clone()), out));
        }
        assert!(!paused.is_cancelled());
        let left = held.iter().filter(|(_, out)| !out.is_cancelled());
        assert_eq!(left.count(), 2);
    }

    #[test]
    fn a_room_is_never_too_small_for_one() {
        let out = CancellationToken::new();
        let _one = WaitingRoom::new(1).enter("192.0.2.1".parse().unwrap(), 100, out.clone());
        assert!(!out.is_cancelled());
    }

    #[test]
    fn the_smallest_memory_limit_counts() {
        let root = tempfile::tempdir().unwrap();
        let write = |file: &str, text: &str| {
            let file = root.path().join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, text).unwrap();
        };
        assert_eq!(memory_under(root.path()), None);
        write("proc/meminfo", "MemTotal:        1000 kB\nMemFree: 10 kB\n");
        assert_eq!(memory_under(root.path()), Some(1_024_000));
        write("proc/self/cgroup", "0::/system.slice/evapod.service\n");
        write("sys/fs/cgroup/system.slice/memory.max", "500000\n");
        write(
            "sys/fs/cgroup/system.slice/evapod.service/memory.max",
            "max\n",
        );
        assert_eq!(memory_under(root.path()), Some(500_000));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_says_how_much_memory_there_is() {
        assert!(memory_from_sysctl().unwrap() >= 1 << 30);
    }
}
