use crate::error::AppError;
use crate::model::NetworkInterface;

/// Collects network interfaces and their unicast addresses through the Windows
/// IP Helper API. Ordering is stable (interface index, then name).
pub fn collect_interfaces() -> Result<Vec<NetworkInterface>, AppError> {
    imp::collect()
}

#[cfg(windows)]
mod imp {
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{
        IF_OPER_STATUS, IfOperStatusDormant, IfOperStatusDown, IfOperStatusLowerLayerDown,
        IfOperStatusNotPresent, IfOperStatusTesting, IfOperStatusUnknown, IfOperStatusUp,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
    };

    use crate::error::AppError;
    use crate::model::NetworkInterface;

    const AF_UNSPEC: u32 = 0;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const MAX_ATTEMPTS: usize = 6;

    pub(super) fn collect() -> Result<Vec<NetworkInterface>, AppError> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;

        for _ in 0..MAX_ATTEMPTS {
            let words = (size as usize).div_ceil(8).max(1);
            let mut buffer = vec![0u64; words];
            let mut bytes = (buffer.len() * size_of::<u64>()) as u32;
            // SAFETY: `buffer` is 8-byte aligned and has `bytes` writable bytes;
            // GetAdaptersAddresses writes at most `bytes` into it.
            let status = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC,
                    flags,
                    ptr::null(),
                    buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut bytes,
                )
            };
            if status == ERROR_SUCCESS {
                // SAFETY: the API reported success and wrote a linked list of
                // IP_ADAPTER_ADDRESSES_LH nodes inside `buffer`, which stays
                // alive for the duration of `parse_adapters`.
                return Ok(unsafe {
                    parse_adapters(buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>())
                });
            }
            if status != ERROR_BUFFER_OVERFLOW {
                return Err(AppError::windows("GetAdaptersAddresses", status));
            }
            size = bytes.max(16 * 1024);
        }
        Err(AppError::message(
            "GetAdaptersAddresses buffer size kept changing between calls",
        ))
    }

    /// SAFETY: `head` must be null or point to a valid linked list produced by
    /// GetAdaptersAddresses that remains alive and immutable for this call.
    unsafe fn parse_adapters(head: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<NetworkInterface> {
        let mut interfaces = Vec::new();
        let mut current = head;
        while !current.is_null() {
            // SAFETY: `current` is a valid node from the API linked list.
            let adapter = unsafe { &*current };
            // SAFETY: the union holds the adapter index for this structure.
            let index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            let index = if index != 0 {
                index
            } else {
                adapter.Ipv6IfIndex
            };
            let mut name = unsafe { wide_ptr_to_string(adapter.FriendlyName) };
            if name.is_empty() {
                name = format!("Interface {index}");
            }
            let alias = unsafe { wide_ptr_to_string(adapter.Description) };
            let status = oper_status_label(adapter.OperStatus).to_string();

            let mut ipv4_addresses: Vec<Ipv4Addr> = Vec::new();
            let mut ipv6_addresses: Vec<Ipv6Addr> = Vec::new();
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                // SAFETY: `unicast` belongs to the same API buffer as the adapter.
                let node = unsafe { &*unicast };
                if let Some(ip) = unsafe {
                    socket_address_ip(node.Address.lpSockaddr, node.Address.iSockaddrLength)
                } {
                    match ip {
                        IpAddr::V4(address) => {
                            if !ipv4_addresses.contains(&address) {
                                ipv4_addresses.push(address);
                            }
                        }
                        IpAddr::V6(address) => {
                            if !ipv6_addresses.contains(&address) {
                                ipv6_addresses.push(address);
                            }
                        }
                    }
                }
                unicast = node.Next;
            }

            interfaces.push(NetworkInterface {
                name,
                alias,
                index,
                status,
                ipv4_addresses,
                ipv6_addresses,
            });
            current = adapter.Next;
        }
        interfaces.sort_by(|left, right| {
            left.index
                .cmp(&right.index)
                .then_with(|| left.name.cmp(&right.name))
        });
        interfaces
    }

    /// SAFETY: `ptr` must be null or a valid NUL-terminated UTF-16 string.
    unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut length = 0usize;
        // SAFETY: bound the scan to a defensive maximum so a malformed pointer
        // cannot loop forever; Windows friendly names are far shorter.
        while length < 1024 {
            let unit = unsafe { *ptr.add(length) };
            if unit == 0 {
                break;
            }
            length += 1;
        }
        // SAFETY: `ptr` points to at least `length` initialized UTF-16 units.
        let slice = unsafe { std::slice::from_raw_parts(ptr, length) };
        String::from_utf16_lossy(slice).trim().to_string()
    }

    /// SAFETY: `sockaddr` must be null or point to `length` valid bytes holding
    /// a SOCKADDR_IN or SOCKADDR_IN6 structure.
    unsafe fn socket_address_ip(sockaddr: *const SOCKADDR, length: i32) -> Option<IpAddr> {
        if sockaddr.is_null() || length <= 0 {
            return None;
        }
        // SAFETY: the family field is the common prefix of every sockaddr.
        let family = unsafe { (*sockaddr).sa_family } as i32;
        let length = length as usize;
        if family == AF_INET as i32 && length >= size_of::<SOCKADDR_IN>() {
            // SAFETY: family and length confirm a SOCKADDR_IN layout.
            let address = unsafe { &*(sockaddr.cast::<SOCKADDR_IN>()) };
            // SAFETY: the byte view of the network-order address is always valid.
            let bytes = unsafe { address.sin_addr.S_un.S_un_b };
            return Some(IpAddr::V4(Ipv4Addr::new(
                bytes.s_b1, bytes.s_b2, bytes.s_b3, bytes.s_b4,
            )));
        }
        if family == AF_INET6 as i32 && length >= size_of::<SOCKADDR_IN6>() {
            // SAFETY: family and length confirm a SOCKADDR_IN6 layout.
            let address = unsafe { &*(sockaddr.cast::<SOCKADDR_IN6>()) };
            // SAFETY: the byte array view of the 16-byte address is valid.
            let bytes = unsafe { address.sin6_addr.u.Byte };
            return Some(IpAddr::V6(Ipv6Addr::from(bytes)));
        }
        None
    }

    #[allow(non_upper_case_globals)]
    fn oper_status_label(status: IF_OPER_STATUS) -> &'static str {
        match status {
            IfOperStatusUp => "up",
            IfOperStatusDown => "down",
            IfOperStatusTesting => "testing",
            IfOperStatusUnknown => "unknown",
            IfOperStatusDormant => "dormant",
            IfOperStatusNotPresent => "not_present",
            IfOperStatusLowerLayerDown => "lower_layer_down",
            _ => "unknown",
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::error::AppError;
    use crate::model::NetworkInterface;

    pub(super) fn collect() -> Result<Vec<NetworkInterface>, AppError> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::interface_for_ip;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn sample_interface() -> NetworkInterface {
        NetworkInterface {
            name: "Ethernet".to_string(),
            alias: "Intel(R) Ethernet Controller".to_string(),
            index: 5,
            status: "up".to_string(),
            ipv4_addresses: vec![Ipv4Addr::new(192, 168, 1, 20)],
            ipv6_addresses: vec!["fe80::1".parse::<Ipv6Addr>().unwrap()],
        }
    }

    #[test]
    fn model_helpers_match_specific_addresses_only() {
        let interfaces = vec![sample_interface()];
        assert!(interfaces[0].is_up());
        assert!(interfaces[0].contains_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))));
        assert!(!interfaces[0].contains_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(!interfaces[0].contains_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(
            interface_for_ip(
                &interfaces,
                IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap())
            )
            .map(|item| item.name.as_str()),
            Some("Ethernet")
        );
        assert!(interface_for_ip(&interfaces, IpAddr::V6(Ipv6Addr::UNSPECIFIED)).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn live_interface_collection_reports_loopback() {
        let interfaces = collect_interfaces().expect("GetAdaptersAddresses should succeed");
        assert!(!interfaces.is_empty());
        assert!(interfaces.iter().any(|interface| {
            interface.contains_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
                || interface.contains_ip(IpAddr::V6(Ipv6Addr::LOCALHOST))
        }));
        assert!(
            interfaces
                .iter()
                .all(|interface| !interface.status.is_empty())
        );
    }
}
