//! Bounds on what visitors can make the gateway hold.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex},
};

/// Counts open visitor connections, in total and per address.
#[derive(Debug)]
pub struct VisitorCap {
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
    cap: Arc<VisitorCap>,
    address: IpAddr,
}

/// One IPv6 visitor usually has a whole /64 to pick addresses from.
fn counted_as(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() & !(u64::MAX as u128))),
        v4 => v4,
    }
}

impl VisitorCap {
    pub fn new(max_total: usize, max_per_address: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_address,
            open: Mutex::default(),
        })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_address_cannot_take_every_place() {
        let cap = VisitorCap::new(3, 2);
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
        let cap = VisitorCap::new(9, 1);
        let _place = cap.enter("2001:db8::1".parse().unwrap()).unwrap();
        assert!(cap.enter("2001:db8::ffff:1".parse().unwrap()).is_none());
        assert!(cap.enter("2001:db8:0:1::1".parse().unwrap()).is_some());
    }

    #[test]
    fn nothing_is_kept_after_the_last_connection() {
        let cap = VisitorCap::new(9, 9);
        drop(cap.enter("192.0.2.1".parse().unwrap()));
        assert!(cap.open.lock().unwrap().per_address.is_empty());
    }
}
