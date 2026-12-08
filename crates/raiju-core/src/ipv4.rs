use crate::ipv4::Ipv4ParseError::{InvalidHeaderLength, Truncated, WrongVersion};

#[derive(Debug, PartialEq, Eq)]
pub struct Ipv4Header {
    pub version: u8,
    pub header_len: usize,
    pub total_len: u16,
    pub protocol: u8,
    pub source: [u8; 4],
    pub destination: [u8; 4],
    pub dont_fragment: bool,
    pub more_fragments: bool,
    pub fragment_offset: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Ipv4ParseError {
    Truncated,
    WrongVersion,
    InvalidHeaderLength,
    InvalidTotalLength,
}

impl Ipv4Header {
    pub fn is_fragmented(&self) -> bool {
        self.more_fragments || self.fragment_offset != 0
    }

    pub fn transport_payload_range(
        &self,
        captured_ipv4_len: usize,
    ) -> Option<std::ops::Range<usize>> {
        if self.is_fragmented() {
            return None;
        }

        let start = self.header_len;
        let end = usize::from(self.total_len).min(captured_ipv4_len);

        if end < start {
            return None;
        }

        Some(start..end)
    }
}

pub fn parse_ipv4_header(bytes: &[u8]) -> Result<Ipv4Header, Ipv4ParseError> {
    if bytes.len() < 20 {
        return Err(Truncated);
    }

    let version = bytes[0] >> 4;

    if version != 4 {
        return Err(WrongVersion);
    }

    let header_len = usize::from(bytes[0] & 0x0f) * 4;

    if header_len < 20 {
        return Err(InvalidHeaderLength);
    }

    if bytes.len() < header_len {
        return Err(Truncated);
    }

    let total_len = u16::from_be_bytes([bytes[2], bytes[3]]);

    if usize::from(total_len) < header_len {
        return Err(Ipv4ParseError::InvalidTotalLength);
    }

    let flags_and_offset = u16::from_be_bytes([bytes[6], bytes[7]]);
    let dont_fragment = (flags_and_offset & 0x4000) != 0;
    let more_fragments = (flags_and_offset & 0x2000) != 0;
    let fragment_offset = flags_and_offset & 0x1fff;

    let protocol = bytes[9];

    let mut source = [0u8; 4];
    source.copy_from_slice(&bytes[12..16]);

    let mut destination = [0u8; 4];
    destination.copy_from_slice(&bytes[16..20]);

    Ok(Ipv4Header {
        version,
        header_len,
        total_len,
        protocol,
        source,
        destination,
        dont_fragment,
        more_fragments,
        fragment_offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_minimum_ipv4_header() {
        let mut bytes = [0u8; 20];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&20u16.to_be_bytes());
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[192, 168, 1, 10]);
        bytes[16..20].copy_from_slice(&[192, 168, 1, 1]);
        let header = parse_ipv4_header(&bytes).unwrap();

        assert_eq!(header.version, 4);
        assert_eq!(header.header_len, 20);
        assert_eq!(header.source, [192, 168, 1, 10]);
        assert_eq!(header.destination, [192, 168, 1, 1]);
        assert_eq!(header.total_len, 20);
        assert_eq!(header.protocol, 6);
    }

    #[test]
    fn rejects_truncated_ipv4_header_with_options() {
        let mut bytes = [0u8; 20];
        bytes[0] = 0x46;

        assert_eq!(parse_ipv4_header(&bytes), Err(Truncated));
    }

    #[test]
    fn rejects_ipv4_total_length_smaller_than_header() {
        let mut bytes = [0u8; 20];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&19u16.to_be_bytes());

        assert_eq!(
            parse_ipv4_header(&bytes),
            Err(Ipv4ParseError::InvalidTotalLength),
        )
    }

    #[test]
    fn reads_ipv4_fragment_flags_and_offset() {
        let mut bytes = [0u8; 20];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&20u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&0x2001u16.to_be_bytes());
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[192, 168, 1, 10]);
        bytes[16..20].copy_from_slice(&[192, 168, 1, 1]);
        let header = parse_ipv4_header(&bytes).unwrap();

        assert!(!header.dont_fragment);
        assert!(header.more_fragments);
        assert_eq!(header.fragment_offset, 1);
    }

    #[test]
    fn dont_fragment_flag_alone_is_not_fragmented() {
        let mut bytes = [0u8; 20];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&20u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[192, 168, 1, 10]);
        bytes[16..20].copy_from_slice(&[192, 168, 1, 1]);
        let header = parse_ipv4_header(&bytes).unwrap();

        assert!(!header.is_fragmented());
    }

    #[test]
    fn last_ipv4_fragment_is_still_fragmented() {
        let mut bytes = [0u8; 20];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&20u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[192, 168, 1, 10]);
        bytes[16..20].copy_from_slice(&[192, 168, 1, 1]);
        let header = parse_ipv4_header(&bytes).unwrap();

        assert!(header.is_fragmented());
    }

    #[test]
    fn first_ipv4_fragment_is_still_fragmented() {
        let mut bytes = [0u8; 20];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&20u16.to_be_bytes());
        bytes[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[192, 168, 1, 10]);
        bytes[16..20].copy_from_slice(&[192, 168, 1, 1]);
        let header = parse_ipv4_header(&bytes).unwrap();

        assert!(header.is_fragmented());
    }
}
