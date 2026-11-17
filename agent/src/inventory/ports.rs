//! Which ports the machine listens on, from the kernel's socket tables.
//! (Which program holds each one would need more privilege than an observer
//! should have.)

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use pilottree_proto::inventory::{Found, Port};

/// `0100007F:1F90`: the address as the kernel holds it in memory, in
/// hexadecimal, then the port.
pub fn parse_endpoint(text: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |hex: &str| u32::from_str_radix(hex, 16).ok().map(u32::to_ne_bytes);
    let address = match address.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(address)?)),
        32 => {
            let mut bytes = [0u8; 16];
            for (index, chunk) in bytes.chunks_mut(4).enumerate() {
                chunk.copy_from_slice(&word(address.get(index * 8..index * 8 + 8)?)?);
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some((address, port))
}

/// The local endpoints of a socket table in the state given (`0A` is
/// listening for TCP; a UDP socket that is bound has no such state).
pub fn parse_table(table: &str, state: Option<&str>) -> Vec<(IpAddr, u16)> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let local = fields.nth(1)?;
            let _remote = fields.next()?;
            let socket_state = fields.next()?;
            if state.is_some_and(|wanted| wanted != socket_state) {
                return None;
            }
            parse_endpoint(local).filter(|(_, port)| *port != 0)
        })
        .collect()
}

pub fn listening(proc_root: &Path) -> Found<Port> {
    let mut ports = BTreeSet::new();
    let mut readable = false;
    for (file, protocol, state) in [
        ("net/tcp", "tcp", Some("0A")),
        ("net/tcp6", "tcp", Some("0A")),
        ("net/udp", "udp", None),
        ("net/udp6", "udp", None),
    ] {
        let Ok(table) = std::fs::read_to_string(proc_root.join(file)) else {
            continue;
        };
        readable = true;
        for (address, port) in parse_table(&table, state) {
            ports.insert((protocol, port, address));
        }
    }
    if !readable {
        return Found::Unavailable {
            reason: "the kernel's socket tables cannot be read".to_owned(),
        };
    }
    Found::Ok {
        items: ports
            .into_iter()
            .map(|(protocol, port, address)| Port {
                protocol: protocol.to_owned(),
                address: address.to_string(),
                port,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // As printed on a little-endian machine, which is what the tests run on.
    #[cfg(target_endian = "little")]
    #[test]
    fn addresses_are_read_the_way_the_kernel_prints_them() {
        assert_eq!(
            parse_endpoint("0100007F:1F90"),
            Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080))
        );
        assert_eq!(
            parse_endpoint("00000000:0016"),
            Some((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 22))
        );
        assert_eq!(
            parse_endpoint("00000000000000000000000001000000:01BB"),
            Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 443))
        );
        assert_eq!(
            parse_endpoint("00000000000000000000000000000000:0050"),
            Some((IpAddr::V6(Ipv6Addr::UNSPECIFIED), 80))
        );
        for bad in [
            "",
            "0100007F",
            "0100007F:",
            "xyz:0016",
            "0100007F:1F90F",
            "01007F:0016",
        ] {
            assert_eq!(parse_endpoint(bad), None, "{bad}");
        }
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn only_listening_sockets_count() {
        let table = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 x
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 x
   2: 0A000005:D431 0A000009:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 3 1 x
";
        let listening = parse_table(table, Some("0A"));
        assert_eq!(
            listening,
            [
                (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 22),
                (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080),
            ]
        );
        // Every bound socket of a table without the notion of listening.
        assert_eq!(parse_table(table, None).len(), 3);
    }

    #[test]
    fn this_machines_tables_can_be_read() {
        assert!(matches!(listening(Path::new("/proc")), Found::Ok { .. }));
        assert!(matches!(
            listening(Path::new("/nonexistent")),
            Found::Unavailable { .. }
        ));
    }
}
