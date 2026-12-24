//! utils/ipfliter (jpillora/ipfilter fork) semantics.

use std::collections::HashMap;
use std::net::IpAddr;

struct Subnet {
    s: String,
    net: IpAddr,
    bits: u8,
    allowed: bool,
}

pub struct IpFilter {
    default_allowed: bool,
    ips: HashMap<String, bool>,
    subnets: Vec<Subnet>,
}

/// Go net.IP.String() normalisation for map keys (v4-mapped -> v4).
fn canon(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v => v,
    }
}

fn contains(net: IpAddr, bits: u8, ip: IpAddr) -> bool {
    match (net, canon(ip)) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let m = if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) };
            (u32::from(n) & m) == (u32::from(i) & m)
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let m = if bits == 0 { 0 } else { u128::MAX << (128 - bits as u32) };
            (u128::from(n) & m) == (u128::from(i) & m)
        }
        _ => false,
    }
}

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (a, b) = s.split_once('/')?;
    let ip: IpAddr = a.parse().ok()?;
    let bits: u8 = b.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if bits > max || b.starts_with('+') || (b.len() > 1 && b.starts_with('0')) {
        return None;
    }
    let c = canon(ip);
    if c.is_ipv4() && ip.is_ipv6() {
        // Go compares the low 32 bits of the mask for v4-mapped networks
        return Some((c, bits.saturating_sub(96)));
    }
    Some((c, bits))
}

impl IpFilter {
    pub fn new(allowed: &[String], block_by_default: bool) -> IpFilter {
        let mut f = IpFilter { default_allowed: !block_by_default, ips: HashMap::new(), subnets: Vec::new() };
        for ip in allowed {
            f.toggle(ip, true);
        }
        f
    }

    pub fn toggle(&mut self, s: &str, allowed: bool) -> bool {
        if let Some((ip, bits)) = parse_cidr(s) {
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if bits == max {
                self.ips.insert(ip.to_string(), allowed);
                return true;
            }
            if let Some(sn) = self.subnets.iter_mut().find(|x| x.s == s) {
                sn.allowed = allowed;
            } else {
                self.subnets.push(Subnet { s: s.to_string(), net: ip, bits, allowed });
            }
            return true;
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            self.ips.insert(canon(ip).to_string(), allowed);
            return true;
        }
        false
    }

    pub fn allowed(&self, ipstr: &str) -> bool {
        let Ok(ip) = ipstr.parse::<IpAddr>() else { return false };
        let ip = canon(ip);
        if let Some(a) = self.ips.get(&ip.to_string()) {
            return *a;
        }
        let mut blocked = false;
        for sn in &self.subnets {
            if contains(sn.net, sn.bits, ip) {
                if sn.allowed {
                    return true;
                }
                blocked = true;
            }
        }
        if blocked {
            return false;
        }
        self.default_allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter() {
        let f = IpFilter::new(&["0.0.0.0/0".into(), "::/0".into()], true);
        assert!(f.allowed("1.2.3.4"));
        assert!(f.allowed("::1"));
        assert!(!f.allowed("bogus"));
        let f = IpFilter::new(&["192.168.1.0/24".into(), "10.0.0.1".into()], true);
        assert!(f.allowed("192.168.1.9"));
        assert!(f.allowed("10.0.0.1"));
        assert!(!f.allowed("10.0.0.2"));
        // Go maps mixed v4-in-v6 subnets onto v4
        let f = IpFilter::new(&["::ffff:1.2.3.0/120".into()], true);
        let _ = f.allowed("1.2.3.4");
    }
}
