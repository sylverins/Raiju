#[derive(Debug, PartialEq, Eq)]
pub struct UdpHeader {
    pub source_port: u16,
    pub destination_port: u16,
    pub length: u16,
    pub checksum: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UdpParseError {
    Truncated,
    InvalidLength,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UdpDatagramStatus {
    Complete,
    Truncated,
    ExceedsIpv4Payload,
}

impl UdpHeader {
    pub fn datagram_status(
        &self,
        declared_ipv4_payload_len: usize,
        captured_ipv4_payload_len: usize,
    ) -> UdpDatagramStatus {
        let udp_length = usize::from(self.length);

        if udp_length > declared_ipv4_payload_len {
            return UdpDatagramStatus::ExceedsIpv4Payload;
        } else if udp_length > captured_ipv4_payload_len {
            return UdpDatagramStatus::Truncated;
        } else {
            return UdpDatagramStatus::Complete;
        }
    }

    pub fn complete_payload<'a>(&self, datagram: &'a [u8]) -> Option<&'a [u8]> {
        datagram.get(8..usize::from(self.length))
    }
}

pub fn parse_udp_header(bytes: &[u8]) -> Result<UdpHeader, UdpParseError> {
    if bytes.len() < 8 {
        return Err(UdpParseError::Truncated);
    }

    let length = u16::from_be_bytes([bytes[4], bytes[5]]);

    if length < 8 {
        return Err(UdpParseError::InvalidLength);
    }

    let source_port = u16::from_be_bytes([bytes[0], bytes[1]]);

    let destination_port = u16::from_be_bytes([bytes[2], bytes[3]]);

    let checksum = u16::from_be_bytes([bytes[6], bytes[7]]);

    Ok(UdpHeader {
        source_port,
        destination_port,
        length,
        checksum,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_udp_header_when_payload_was_not_captured() {
        let bytes = [0x12, 0x34, 0x00, 0x35, 0x00, 0x0c, 0xab, 0xcd];
        let header = parse_udp_header(&bytes).unwrap();

        assert_eq!(header.source_port, 0x1234);
        assert_eq!(header.destination_port, 53);
        assert_eq!(header.length, 12);
        assert_eq!(header.checksum, 0xabcd);
    }

    #[test]
    fn rejects_udp_length_smaller_than_header() {
        let bytes = [0x12, 0x34, 0x00, 0x35, 0x00, 0x07, 0xab, 0xcd];
        assert_eq!(parse_udp_header(&bytes), Err(UdpParseError::InvalidLength));
    }

    #[test]
    fn classifies_udp_datagram_length() {
        let bytes = [0x12, 0x34, 0x00, 0x35, 0x00, 0x0c, 0xab, 0xcd];
        let header = parse_udp_header(&bytes).unwrap();

        assert_eq!(
            header.datagram_status(10, 8),
            UdpDatagramStatus::ExceedsIpv4Payload
        );

        assert_eq!(header.datagram_status(12, 8), UdpDatagramStatus::Truncated);

        assert_eq!(header.datagram_status(12, 12), UdpDatagramStatus::Complete);
    }

    #[test]
    fn payload_respects_declared_udp_length() {
        let datagram = [
            0x12, 0x34, // Source port
            0x00, 0x35, // Destination port: 53
            0x00, 0x0C, // UDP length: 12 bytes (8 header + 4 payload)
            0x00, 0x00, // Checksum
            0x01, 0x02, 0x03, 0x04, // Declared payload
            0xAA, 0xBB, // Extra bytes outside the declared datagram
        ];

        let udp = parse_udp_header(&datagram).expect("UDP header should parse");

        assert_eq!(udp.complete_payload(&datagram), Some(&datagram[8..12]));
        assert_eq!(udp.complete_payload(&datagram[..11]), None);
    }
}
