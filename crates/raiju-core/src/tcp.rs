#[derive(Debug, PartialEq, Eq)]
pub struct TcpHeader {
    pub header_len: usize,
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence_number: u32,
    pub acknowledgment_number: u32,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TcpParseError {
    Truncated,
    InvalidHeaderLength,
}

pub fn parse_tcp_header(bytes: &[u8]) -> Result<TcpHeader, TcpParseError> {
    if bytes.len() < 20 {
        return Err(TcpParseError::Truncated);
    }

    let header_len = usize::from(bytes[12] >> 4) * 4;

    if header_len < 20 {
        return Err(TcpParseError::InvalidHeaderLength);
    }

    if bytes.len() < header_len {
        return Err(TcpParseError::Truncated);
    }

    let source_port = u16::from_be_bytes([bytes[0], bytes[1]]);
    let destination_port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let sequence_number = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let acknowledgment_number = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let flags = bytes[13];
    let window = u16::from_be_bytes([bytes[14], bytes[15]]);
    let checksum = u16::from_be_bytes([bytes[16], bytes[17]]);

    Ok(TcpHeader {
        header_len,
        source_port,
        destination_port,
        sequence_number,
        acknowledgment_number,
        flags,
        window,
        checksum,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_tcp_data_offset() {
        let mut bytes = [0u8; 24];

        bytes[12] = 0x50;
        assert_eq!(
            parse_tcp_header(&bytes[..20]).map(|header| header.header_len),
            Ok(20)
        );

        bytes[12] = 0x40;
        assert_eq!(
            parse_tcp_header(&bytes[..20]),
            Err(TcpParseError::InvalidHeaderLength),
        );

        bytes[12] = 0x60;
        assert_eq!(
            parse_tcp_header(&bytes[..20]),
            Err(TcpParseError::Truncated),
        );
        assert_eq!(
            parse_tcp_header(&bytes).map(|header| header.header_len),
            Ok(24)
        );
    }

    #[test]
    fn reads_tcp_fixed_header_fields() {
        let bytes = [
            0xC0, 0x01, 0x01, 0xBB, // source port 49153, destination port 443
            0x12, 0x34, 0x56, 0x78, // sequence number
            0x9A, 0xBC, 0xDE, 0xF0, // acknowledgment number
            0x50, 0x12, // 20-byte header, SYN + ACK
            0x20, 0x00, // window 8192
            0xA1, 0xB2, // checksum
            0x00, 0x00, // urgent pointer (not decoded)
        ];
        let header = parse_tcp_header(&bytes).expect("valid TCP header");

        assert_eq!(header.source_port, 49153);
        assert_eq!(header.destination_port, 443);
        assert_eq!(header.sequence_number, 0x1234_5678);
        assert_eq!(header.acknowledgment_number, 0x9ABC_DEF0);
        assert_eq!(header.flags, 0x12);
        assert_eq!(header.window, 8192);
        assert_eq!(header.checksum, 0xA1B2);
    }
}
