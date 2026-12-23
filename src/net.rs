//! Deciding what counts as "the local network".

use std::{
    fs,
    net::{Ipv4Addr, UdpSocket},
};

use anyhow::{Context, Result};
use if_addrs::{IfAddr, get_if_addrs};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Lan {
    pub ip: Ipv4Addr,
    netmask: Ipv4Addr,
}

impl Lan {
    fn contains(&self, peer: Ipv4Addr) -> bool {
        let mask = self.netmask.to_bits();
        self.ip.to_bits() & mask == peer.to_bits() & mask
    }
}

/// The IPv4 networks this machine is directly attached to by Ethernet or Wi-Fi.
pub fn lans() -> Result<Vec<Lan>> {
    Ok(get_if_addrs()
        .context("listing network interfaces")?
        .into_iter()
        .filter(|i| !i.is_loopback() && is_lan_interface(&i.name))
        .filter_map(|i| match i.addr {
            IfAddr::V4(a) => Some(Lan {
                ip: a.ip,
                netmask: a.netmask,
            }),
            IfAddr::V6(_) => None,
        })
        .collect())
}

fn is_lan_interface(name: &str) -> bool {
    // Containers and virtual machines.
    if ["docker", "br-", "veth", "virbr", "podman"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return false;
    }
    // Type 1 is Ethernet and Wi-Fi. VPN tunnels report something else.
    fs::read_to_string(format!("/sys/class/net/{name}/type")).is_ok_and(|t| t.trim() == "1")
}

/// Whether a connection comes from this machine or a device on the same network segment.
pub fn is_local_peer(peer: Ipv4Addr, lans: &[Lan]) -> bool {
    peer.is_loopback() || lans.iter().any(|lan| lan.contains(peer))
}

/// The address other devices should use to reach this machine.
pub fn primary_ip(lans: &[Lan]) -> Option<Ipv4Addr> {
    // Connecting a UDP socket sends nothing; it only asks the kernel which route it would use.
    let default_route = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.0.2.1:9").and_then(|()| s.local_addr()))
        .ok()
        .map(|addr| addr.ip());
    lans.iter()
        .find(|lan| Some(lan.ip.into()) == default_route)
        .or(lans.first())
        .map(|lan| lan.ip)
}

/// This machine's name on the local network, as announced by Avahi.
pub fn mdns_name() -> Option<String> {
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname").ok()?;
    let label = hostname.trim().split('.').next()?.to_lowercase();
    let valid = !label.is_empty()
        && label != "localhost"
        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    valid.then(|| format!("{label}.local"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_same_subnet_and_loopback_are_local() {
        let lans = [Lan {
            ip: Ipv4Addr::new(10, 0, 0, 80),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
        }];
        let local = |ip: [u8; 4]| is_local_peer(ip.into(), &lans);
        assert!(local([10, 0, 0, 5]));
        assert!(local([127, 0, 0, 1]));
        // Private, but not our network.
        assert!(!local([10, 0, 1, 5]));
        assert!(!local([192, 168, 1, 5]));
        assert!(!local([172, 17, 0, 2]));
        assert!(!local([8, 8, 8, 8]));
    }

    #[test]
    fn no_network_means_loopback_only() {
        assert!(!is_local_peer(Ipv4Addr::new(10, 0, 0, 5), &[]));
        assert!(is_local_peer(Ipv4Addr::LOCALHOST, &[]));
    }
}
