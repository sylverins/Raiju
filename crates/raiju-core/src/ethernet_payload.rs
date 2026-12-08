use crate::{
    ArpParseError, EthernetIpv4Arp, Ipv4Header, Ipv4ParseError, Ipv6Header, Ipv6ParseError,
    parse_ethernet_ipv4_arp, parse_ipv4_header, parse_ipv6_header,
};

pub enum EthernetPayload {
    Arp(Result<EthernetIpv4Arp, ArpParseError>),
    Ipv4(Result<Ipv4Header, Ipv4ParseError>),
    Ipv6(Result<Ipv6Header, Ipv6ParseError>),
}

/// Returns `None` for unsupported types and preserves parse errors for supported types
pub fn parse_ethernet_payload(type_or_length: u16, payload: &[u8]) -> Option<EthernetPayload> {
    match type_or_length {
        0x0806 => Some(EthernetPayload::Arp(parse_ethernet_ipv4_arp(payload))),
        0x0800 => Some(EthernetPayload::Ipv4(parse_ipv4_header(payload))),
        0x86DD => Some(EthernetPayload::Ipv6(parse_ipv6_header(payload))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_truncated_ipv4_from_an_unsupported_type() {
        assert!(matches!(
            parse_ethernet_payload(0x800, &[]),
            Some(EthernetPayload::Ipv4(Err(Ipv4ParseError::Truncated))),
        ));
        assert!(parse_ethernet_payload(0x88b5, &[]).is_none());
    }
}
