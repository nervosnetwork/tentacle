/// I have tested this mod on win10, and other windows platforms are theoretically no problem.
///
/// To write this code, I looked at the code that includes the crates like
/// `ipconfig`/`systemstat`/`get_if_addr` and flipped through the documentation for mdns.
///
use std::{io, net::Ipv4Addr, ptr, slice::from_raw_parts};

use winapi::ctypes::*;
use winapi::{
    shared::{
        basetsd::SIZE_T,
        minwindef::{DWORD, LPVOID, ULONG},
        winerror::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS},
        ws2def::{AF_INET, SOCKADDR},
    },
    um::heapapi::{GetProcessHeap, HeapAlloc, HeapFree},
};

use crate::upnp::Network;

const MAX_ADAPTER_ADDRESS_LENGTH: usize = 8;
const INITIAL_BUFFER_SIZE: usize = 15 * 1024;
const MAX_BUFFER_SIZE: usize = 16 * 1024 * 1024;
const MAX_RETRIES: usize = 6;

#[repr(C)]
struct LengthIfIndex {
    length: ULONG,
    ifindex: DWORD,
}

#[repr(C)]
struct LengthFlags {
    length: ULONG,
    flags: DWORD,
}

#[repr(C)]
struct SoketAddress {
    lp_sockaddr: *mut SOCKADDR,
    i_sockaddr_length: c_int,
}

#[repr(C)]
struct IpAdapterPrefix {
    aol: LengthIfIndex,
    next: *mut IpAdapterPrefix,
    address: SoketAddress,
    prefix_length: ULONG,
}

#[repr(C)]
struct IpAdapterUnicastAddress {
    aol: LengthFlags,
    next: *mut IpAdapterUnicastAddress,
    address: SoketAddress,
    prefix_origin: c_int,
    suffix_origin: c_int,
    dad_state: c_int,
    valid_lifetime: ULONG,
    preferred_lifetime: ULONG,
    lease_lifetime: ULONG,
    on_link_prefix_length: __uint8,
}

#[repr(C)]
struct IpAdapterAddresses {
    aol: LengthIfIndex,
    next: *mut IpAdapterAddresses,
    adapter_name: *mut c_char,
    first_unicass_address: *mut IpAdapterUnicastAddress,
    first_anycass_address: *const c_void,
    first_multicass_address: *const c_void,
    first_dns_server_address: *const c_void,
    dns_suffix: *mut wchar_t,
    description: *mut wchar_t,
    friendly_name: *mut wchar_t,
    physical_address: [u8; MAX_ADAPTER_ADDRESS_LENGTH],
    physical_address_length: DWORD,
    flags: DWORD,
    mtu: DWORD,
    if_type: DWORD,
    oper_status: c_int,
    ipv6_if_index: DWORD,
    zone_indices: [DWORD; 16],
    first_prefix: *mut IpAdapterPrefix,
}

// https://msdn.microsoft.com/en-us/library/aa365915(v=vs.85).aspx
// https://msdn.microsoft.com/zh-cn/library/windows/desktop/aa366066(d=printer,v=vs.85).aspx
// https://docs.microsoft.com/zh-cn/windows/desktop/api/iphlpapi/nf-iphlpapi-getadaptersaddresses
// C:\Program Files (x86)\Windows Kits\10\Include\um\iphlpApi.h
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetAdaptersAddresses(
        family: ULONG,
        flags: ULONG,
        reserved: *const c_void,
        addresses: *mut IpAdapterAddresses,
        size: *mut ULONG,
    ) -> ULONG;
}

struct ProcessHeapBuf {
    ptr: *mut u8,
    size: usize,
}

impl ProcessHeapBuf {
    fn alloc(size: usize) -> io::Result<Self> {
        if size == 0 || size > MAX_BUFFER_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid GetAdaptersAddresses buffer size: {size}"),
            ));
        }
        // https://docs.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heapalloc
        let ptr = unsafe { HeapAlloc(GetProcessHeap(), 0, size as SIZE_T) } as *mut u8;
        if ptr.is_null() {
            return Err(io::Error::other("Failed: HeapAlloc!"));
        }
        Ok(Self { ptr, size })
    }

    fn as_mut_ptr(&mut self) -> *mut IpAdapterAddresses {
        self.ptr as *mut IpAdapterAddresses
    }
}

impl Drop for ProcessHeapBuf {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // https://docs.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heapfree#return-value
            let _ignore = unsafe { HeapFree(GetProcessHeap(), 0, self.ptr as LPVOID) };
            self.ptr = ptr::null_mut();
        }
    }
}

fn next_retry_buffer_size(current_size: usize, reported_size: ULONG) -> Option<usize> {
    let reported = reported_size as usize;
    if reported > MAX_BUFFER_SIZE || reported > ULONG::MAX as usize {
        return None;
    }
    let doubled = current_size.saturating_mul(2).min(MAX_BUFFER_SIZE);
    let next = reported.max(doubled);
    if next <= current_size || next > MAX_BUFFER_SIZE || next > ULONG::MAX as usize {
        None
    } else {
        Some(next)
    }
}

pub fn get_local_net_state() -> io::Result<Vec<Network>> {
    let mut buf_size = INITIAL_BUFFER_SIZE;
    let mut adapter_buf = None;

    for _ in 0..MAX_RETRIES {
        let mut buf = ProcessHeapBuf::alloc(buf_size)?;
        let mut out_len = buf.size as ULONG;
        let res_code = unsafe {
            GetAdaptersAddresses(
                2,               // ipv4
                0x0002 as ULONG, // GAA_FLAG_SKIP_ANYCAST
                ptr::null(),
                buf.as_mut_ptr(),
                &mut out_len as *mut ULONG,
            )
        };
        match res_code {
            // 0
            ERROR_SUCCESS => {
                adapter_buf = Some(buf);
                break;
            }
            // 111, retry with a larger allocation
            ERROR_BUFFER_OVERFLOW => {
                buf_size = next_retry_buffer_size(buf_size, out_len).ok_or_else(|| {
                    io::Error::other("GetAdaptersAddresses buffer size limit exceeded")
                })?;
                continue;
            }
            code => {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
        }
    }

    let mut adapter_buf = adapter_buf.ok_or_else(|| {
        io::Error::other("GetAdaptersAddresses exceeded retry limit on buffer overflow")
    })?;

    let mut result = Vec::new();
    unsafe {
        let mut cur_p_adapter = adapter_buf.as_mut_ptr();
        while !cur_p_adapter.is_null() {
            let friendly_name = u16_array_to_string((*cur_p_adapter).friendly_name).to_lowercase();
            // Filter docker virtual NIC and lo
            if friendly_name.starts_with("loopback") || friendly_name.starts_with("docker") {
                cur_p_adapter = (*cur_p_adapter).next;
                continue;
            }

            // ip
            let mut cur_p_addr = (*cur_p_adapter).first_unicass_address;
            while !cur_p_addr.is_null() {
                if let Some(address) = parse_addr((*cur_p_addr).address.lp_sockaddr)
                    && let Some(net_mask) = netmask_v4((*cur_p_addr).on_link_prefix_length)
                {
                    result.push(Network { address, net_mask });
                }

                // next addr
                cur_p_addr = (*cur_p_addr).next;
            }

            // next adapter
            cur_p_adapter = (*cur_p_adapter).next;
        }
    }

    Ok(result)
}

fn parse_addr(p_sock: *const SOCKADDR) -> Option<Ipv4Addr> {
    if p_sock.is_null() {
        return None;
    }
    let addr = unsafe { *p_sock };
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

fn u16_array_to_string(p_array: *const u16) -> String {
    use std::char::{REPLACEMENT_CHARACTER, decode_utf16};
    unsafe {
        if p_array.is_null() {
            return String::new();
        }
        let mut cur = 0usize;
        while !p_array.add(cur).is_null() && *p_array.add(cur) != 0u16 {
            cur += 1;
        }
        let u16s = from_raw_parts(p_array, cur);
        decode_utf16(u16s.iter().cloned())
            .map(|r| r.unwrap_or(REPLACEMENT_CHARACTER))
            .collect::<String>()
    }
}

fn netmask_v4(bits: u8) -> Option<Ipv4Addr> {
    if bits <= 32 {
        let mut i = (0..4u8).map(|idx| {
            let idx8 = idx << 3;
            match (bits > idx8, bits > idx8 + 8) {
                (true, true) => 255,
                (true, false) => 255u8.wrapping_shl(u32::from(8 - bits % 8)),
                _ => 0,
            }
        });

        Some(Ipv4Addr::new(
            i.next().unwrap(),
            i.next().unwrap(),
            i.next().unwrap(),
            i.next().unwrap(),
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod test {
    use super::{
        INITIAL_BUFFER_SIZE, Ipv4Addr, MAX_BUFFER_SIZE, ULONG, netmask_v4, next_retry_buffer_size,
        parse_addr,
    };
    use std::ptr;

    #[test]
    fn netmask_v4_test() {
        vec![
            (0, "0.0.0.0"),
            (1, "128.0.0.0"),
            (2, "192.0.0.0"),
            (3, "224.0.0.0"),
            (4, "240.0.0.0"),
            (5, "248.0.0.0"),
            (6, "252.0.0.0"),
            (7, "254.0.0.0"),
            (8, "255.0.0.0"),
            (9, "255.128.0.0"),
            (10, "255.192.0.0"),
            (11, "255.224.0.0"),
            (12, "255.240.0.0"),
            (13, "255.248.0.0"),
            (14, "255.252.0.0"),
            (15, "255.254.0.0"),
            (16, "255.255.0.0"),
            (17, "255.255.128.0"),
            (18, "255.255.192.0"),
            (19, "255.255.224.0"),
            (20, "255.255.240.0"),
            (21, "255.255.248.0"),
            (22, "255.255.252.0"),
            (23, "255.255.254.0"),
            (24, "255.255.255.0"),
            (25, "255.255.255.128"),
            (26, "255.255.255.192"),
            (27, "255.255.255.224"),
            (28, "255.255.255.240"),
            (29, "255.255.255.248"),
            (30, "255.255.255.252"),
            (31, "255.255.255.254"),
            (32, "255.255.255.255"),
        ]
        .into_iter()
        .for_each(|(i, addr)| assert_eq!(netmask_v4(i), addr.parse::<Ipv4Addr>().ok()));

        assert_eq!(netmask_v4(33), None);
        assert_eq!(netmask_v4(255), None);
        assert_eq!(parse_addr(ptr::null()), None);
    }

    #[test]
    fn retry_buffer_size_grows_safely_and_enforces_cap() {
        assert_eq!(
            next_retry_buffer_size(INITIAL_BUFFER_SIZE, 20_000),
            Some(INITIAL_BUFFER_SIZE * 2)
        );
        assert_eq!(
            next_retry_buffer_size(INITIAL_BUFFER_SIZE, 64 * 1024),
            Some(64 * 1024)
        );
        assert_eq!(
            next_retry_buffer_size(MAX_BUFFER_SIZE, MAX_BUFFER_SIZE as ULONG),
            None
        );
        assert_eq!(
            next_retry_buffer_size(INITIAL_BUFFER_SIZE, (MAX_BUFFER_SIZE + 1) as ULONG),
            None
        );
        assert_eq!(
            next_retry_buffer_size(MAX_BUFFER_SIZE - 1024, (MAX_BUFFER_SIZE - 512) as ULONG),
            Some(MAX_BUFFER_SIZE)
        );
    }
}
