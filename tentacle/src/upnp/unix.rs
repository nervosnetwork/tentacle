use std::net::Ipv4Addr;
use std::{ffi, io, ptr};

use libc::{AF_INET, freeifaddrs, getifaddrs, ifaddrs, sockaddr};

use crate::upnp::Network;

struct IfAddrsGuard(*mut ifaddrs);

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { freeifaddrs(self.0) };
            self.0 = ptr::null_mut();
        }
    }
}

/// Get machine local network status
pub fn get_local_net_state() -> io::Result<Vec<Network>> {
    let mut p_ifa: *mut ifaddrs = ptr::null_mut();
    if unsafe { getifaddrs(&mut p_ifa) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let _guard = IfAddrsGuard(p_ifa);
    Ok(unsafe { collect_networks(p_ifa) })
}

unsafe fn collect_networks(mut p_ifa: *mut ifaddrs) -> Vec<Network> {
    let mut result = Vec::new();

    while !p_ifa.is_null() {
        let ifa = unsafe { *p_ifa };
        if !ifa.ifa_name.is_null() {
            let name = unsafe { ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy() };
            // Filter docker virtual NIC and lo
            if name.starts_with("docker") || name.starts_with("lo") {
                p_ifa = ifa.ifa_next;
                continue;
            }
        }
        if let Some(address) = parse_addr(ifa.ifa_addr)
            && let Some(net_mask) = parse_addr(ifa.ifa_netmask)
        {
            result.push(Network { address, net_mask });
        }

        p_ifa = ifa.ifa_next;
    }

    result
}

/// parse ptr to std struct
fn parse_addr(p_sock: *const sockaddr) -> Option<Ipv4Addr> {
    if p_sock.is_null() {
        return None;
    }
    let addr = unsafe { *p_sock };
    // Why ignore ipv6?
    // Because igd does not support ipv6
    match i32::from(addr.sa_family) {
        AF_INET => Some(Ipv4Addr::new(
            addr.sa_data[2] as u8,
            addr.sa_data[3] as u8,
            addr.sa_data[4] as u8,
            addr.sa_data[5] as u8,
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{collect_networks, get_local_net_state};
    use std::{ffi::CString, net::Ipv4Addr, ptr};

    fn make_sockaddr_in(ip: Ipv4Addr) -> libc::sockaddr_in {
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_addr.s_addr = u32::from(ip).to_be();
        sa
    }

    #[test]
    fn collect_networks_skips_null_and_non_ipv4_netmask_and_filtered_nics() {
        let mut wg_addr = make_sockaddr_in(Ipv4Addr::new(10, 0, 0, 2));
        let mut tun_addr = make_sockaddr_in(Ipv4Addr::new(10, 0, 1, 2));
        let mut tun_v6_mask: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        tun_v6_mask.sin6_family = libc::AF_INET6 as libc::sa_family_t;

        let mut lo_addr = make_sockaddr_in(Ipv4Addr::new(127, 0, 0, 1));
        let mut lo_mask = make_sockaddr_in(Ipv4Addr::new(255, 0, 0, 0));

        let mut docker_addr = make_sockaddr_in(Ipv4Addr::new(172, 17, 0, 1));
        let mut docker_mask = make_sockaddr_in(Ipv4Addr::new(255, 255, 0, 0));

        let mut eth_addr = make_sockaddr_in(Ipv4Addr::new(192, 168, 1, 42));
        let mut eth_mask = make_sockaddr_in(Ipv4Addr::new(255, 255, 255, 0));

        let wg_name = CString::new("wg0").unwrap();
        let tun_name = CString::new("tun0").unwrap();
        let lo_name = CString::new("lo0").unwrap();
        let docker_name = CString::new("docker0").unwrap();
        let eth_name = CString::new("eth0").unwrap();

        let mut node_eth: libc::ifaddrs = unsafe { std::mem::zeroed() };
        node_eth.ifa_name = eth_name.as_ptr() as *mut libc::c_char;
        node_eth.ifa_addr = (&mut eth_addr as *mut libc::sockaddr_in).cast();
        node_eth.ifa_netmask = (&mut eth_mask as *mut libc::sockaddr_in).cast();

        let mut node_unnamed: libc::ifaddrs = unsafe { std::mem::zeroed() };
        node_unnamed.ifa_next = &mut node_eth;
        node_unnamed.ifa_name = ptr::null_mut();
        node_unnamed.ifa_addr = (&mut wg_addr as *mut libc::sockaddr_in).cast();
        node_unnamed.ifa_netmask = ptr::null_mut();

        let mut node_docker: libc::ifaddrs = unsafe { std::mem::zeroed() };
        node_docker.ifa_next = &mut node_unnamed;
        node_docker.ifa_name = docker_name.as_ptr() as *mut libc::c_char;
        node_docker.ifa_addr = (&mut docker_addr as *mut libc::sockaddr_in).cast();
        node_docker.ifa_netmask = (&mut docker_mask as *mut libc::sockaddr_in).cast();

        let mut node_lo: libc::ifaddrs = unsafe { std::mem::zeroed() };
        node_lo.ifa_next = &mut node_docker;
        node_lo.ifa_name = lo_name.as_ptr() as *mut libc::c_char;
        node_lo.ifa_addr = (&mut lo_addr as *mut libc::sockaddr_in).cast();
        node_lo.ifa_netmask = (&mut lo_mask as *mut libc::sockaddr_in).cast();

        let mut node_tun: libc::ifaddrs = unsafe { std::mem::zeroed() };
        node_tun.ifa_next = &mut node_lo;
        node_tun.ifa_name = tun_name.as_ptr() as *mut libc::c_char;
        node_tun.ifa_addr = (&mut tun_addr as *mut libc::sockaddr_in).cast();
        node_tun.ifa_netmask = (&mut tun_v6_mask as *mut libc::sockaddr_in6).cast();

        let mut node_wg: libc::ifaddrs = unsafe { std::mem::zeroed() };
        node_wg.ifa_next = &mut node_tun;
        node_wg.ifa_name = wg_name.as_ptr() as *mut libc::c_char;
        node_wg.ifa_addr = (&mut wg_addr as *mut libc::sockaddr_in).cast();
        node_wg.ifa_netmask = ptr::null_mut();

        let nets = unsafe { collect_networks(&mut node_wg) };
        assert_eq!(nets.len(), 1);
        assert_eq!(nets[0].address, Ipv4Addr::new(192, 168, 1, 42));
        assert_eq!(nets[0].net_mask, Ipv4Addr::new(255, 255, 255, 0));
    }

    #[test]
    fn get_local_net_state_succeeds_without_panicking() {
        let nets = get_local_net_state().expect("getifaddrs should succeed");
        for net in nets {
            assert!(!net.address.is_loopback());
        }
    }
}
