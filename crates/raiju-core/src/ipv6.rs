use std::net::Ipv6Addr;

#[derive(Debug, PartialEq, Eq)]
pub struct Ipv6Header {
    pub payload_len: u16,
    pub next_header: u8,
    pub hop_limit: u8,
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Ipv6ParseError {
    Truncated,
    WrongVersion,
}

pub fn parse_ipv6_header(bytes: &[u8]) -> Result<Ipv6Header, Ipv6ParseError> {
    if bytes.len() < 40 {
        return Err(Ipv6ParseError::Truncated);
    }

    if bytes[0] >> 4 != 6 {
        return Err(Ipv6ParseError::WrongVersion);
    }

    let payload_len = u16::from_be_bytes([bytes[4], bytes[5]]);
    let next_header = bytes[6];
    let hop_limit = bytes[7];

    let mut source = [0u8; 16];
    source.copy_from_slice(&bytes[8..24]);

    let mut destination = [0u8; 16];
    destination.copy_from_slice(&bytes[24..40]);

    Ok(Ipv6Header {
        payload_len,
        next_header,
        hop_limit,
        source: Ipv6Addr::from(source),
        destination: Ipv6Addr::from(destination),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_complete_ipv6_header_without_capture_payload() {
        let bytes = [
            0x60, 0x00, 0x00, 0x00, 0x01, 0x2c, 17, 64, // Fixed fields
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, // Source: 2001:db8::1
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            2, // Destination: 2001:db8::2
        ];

        let header = parse_ipv6_header(&bytes).expect("complete IPv6 base header");

        assert_eq!(header.payload_len, 300);
        assert_eq!(header.next_header, 17);
        assert_eq!(header.hop_limit, 64);
        assert_eq!(header.source, "2001:db8::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(
            header.destination,
            "2001:db8::2".parse::<Ipv6Addr>().unwrap()
        );
    }
}
