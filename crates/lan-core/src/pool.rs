//! Connection-state-only IPv4 pool (`10.199.n.2..=254`) and per-connection broadcast rate limiter.

use std::net::Ipv4Addr;
use std::time::Instant;

use crate::protocol::LanNet;

/// Pure in-memory slot allocator for `10.199.n.2..=254`. No device IDs, no persistent leases.
#[derive(Debug)]
pub struct Ipv4Pool {
    net: LanNet,
    used: [bool; 256],
    active: usize,
    max_devices: usize,
}

impl Ipv4Pool {
    pub fn new(net: LanNet, max_devices: usize) -> Self {
        let mut used = [false; 256];
        used[0] = true; // network
        used[1] = true; // gateway host 10.199.n.1
        used[255] = true; // broadcast
        Self {
            net,
            used,
            active: 0,
            max_devices: max_devices.clamp(1, 253),
        }
    }

    pub fn set_max_devices(&mut self, max_devices: usize) {
        self.max_devices = max_devices.clamp(1, 253);
    }

    pub fn max_devices(&self) -> usize {
        self.max_devices
    }

    pub fn active_count(&self) -> usize {
        self.active
    }

    /// Allocate the lowest free IPv4 slot in `10.199.n.2..=254`, respecting `max_devices`.
    pub fn allocate(&mut self) -> Option<Ipv4Addr> {
        if self.active >= self.max_devices {
            return None;
        }
        for host in 2u8..=254u8 {
            if !self.used[host as usize] {
                self.used[host as usize] = true;
                self.active += 1;
                return Some(self.net.host(host));
            }
        }
        None
    }

    /// Immediately release a slot on disconnect or kick so the next connection reuses it.
    pub fn release(&mut self, ip: Ipv4Addr) {
        let o = ip.octets();
        if self.net.contains(ip) && (2..=254).contains(&o[3]) {
            let idx = o[3] as usize;
            if self.used[idx] {
                self.used[idx] = false;
                self.active = self.active.saturating_sub(1);
            }
        }
    }
}

/// Per-connection token bucket limiting broadcast/multicast replication to 64 pps.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    tokens: f64,
    capacity: f64,
    rate_per_sec: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(rate_per_sec: f64) -> Self {
        Self {
            tokens: rate_per_sec,
            capacity: rate_per_sec,
            rate_per_sec,
            last: Instant::now(),
        }
    }

    pub fn allow(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn pool_allocates_releases_and_enforces_cap() {
        let mut pool = Ipv4Pool::new(LanNet::new(4), 2);
        let a = pool.allocate().unwrap();
        let b = pool.allocate().unwrap();
        assert_eq!(a, Ipv4Addr::new(10, 199, 4, 2));
        assert_eq!(b, Ipv4Addr::new(10, 199, 4, 3));
        assert_eq!(pool.allocate(), None);

        // Addresses of another subnet are not this pool's to release.
        pool.release(Ipv4Addr::new(10, 199, 5, 2));
        assert_eq!(pool.active_count(), 2);

        pool.release(a);
        assert_eq!(pool.active_count(), 1);
        assert_eq!(pool.allocate(), Some(Ipv4Addr::new(10, 199, 4, 2)));
    }

    #[test]
    fn token_bucket_caps_broadcast_rate_at_64_pps() {
        let start = Instant::now();
        let mut tb = TokenBucket::new(64.0);
        let mut allowed = 0;
        for _ in 0..100 {
            if tb.allow(start) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, 64);
        assert!(tb.allow(start + Duration::from_millis(20)));
    }
}
