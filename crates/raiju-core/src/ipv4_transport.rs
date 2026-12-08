use std::ops::Range;

use crate::{
    Icmpv4Header, Icmpv4ParseError, Ipv4Header, TcpHeader, TcpParseError, UdpHeader, UdpParseError,
    parse_icmpv4_header, parse_tcp_header, parse_udp_header,
};

pub enum Ipv4Transport {
    Tcp(Result<TcpHeader, TcpParseError>),
    Udp(Result<UdpHeader, UdpParseError>),
    Icmpv4(Result<Icmpv4Header, Icmpv4ParseError>),
}

/// Parses a transport header and returns the captured IPv4 payload range
/// Offsets are relative to the start of the IPv4 header
pub fn parse_ipv4_transport(
    ipv4: &Ipv4Header,
    ipv4_bytes: &[u8],
) -> Option<(Range<usize>, Ipv4Transport)> {
    let range = ipv4.transport_payload_range(ipv4_bytes.len())?;
    let payload = ipv4_bytes.get(range.clone())?;

    let transport = match ipv4.protocol {
        6 => Ipv4Transport::Tcp(parse_tcp_header(payload)),
        17 => Ipv4Transport::Udp(parse_udp_header(payload)),
        1 => Ipv4Transport::Icmpv4(parse_icmpv4_header(payload)),
        _ => return None,
    };

    Some((range, transport))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ipv4_header;

    #[test]
    fn bounds_udp_after_ipv4_options() {
        let mut bytes = [0u8; 36];
        bytes[0] = 0x46;
        bytes[2..4].copy_from_slice(&32u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        bytes[9] = 17;
        bytes[28..30].copy_from_slice(&8u16.to_be_bytes());

        let ipv4 = parse_ipv4_header(&bytes).unwrap();
        let (range, transport) = parse_ipv4_transport(&ipv4, &bytes).unwrap();

        assert_eq!(range, 24..32);
        assert!(matches!(transport, Ipv4Transport::Udp(Ok(_))));

        let (range, transport) = parse_ipv4_transport(&ipv4, &bytes[..31]).unwrap();

        assert_eq!(range, 24..31);
        assert!(matches!(
            transport,
            Ipv4Transport::Udp(Err(UdpParseError::Truncated)),
        ))
    }
}
