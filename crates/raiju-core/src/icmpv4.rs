#[derive(Debug, PartialEq, Eq)]
pub struct Icmpv4Header {
    pub message_type: u8,
    pub code: u8,
    pub checksum: u16,
    pub echo: Icmpv4Echo,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Icmpv4Echo {
    NotEcho,
    Truncated,
    Complete { identifier: u16, sequence: u16 },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Icmpv4ParseError {
    Truncated,
}

pub fn parse_icmpv4_header(bytes: &[u8]) -> Result<Icmpv4Header, Icmpv4ParseError> {
    if bytes.len() < 4 {
        return Err(Icmpv4ParseError::Truncated);
    }

    let message_type = bytes[0];
    let code = bytes[1];
    let checksum = u16::from_be_bytes([bytes[2], bytes[3]]);
    let is_echo = (message_type == 0 || message_type == 8) && code == 0;

    let echo = if !is_echo {
        Icmpv4Echo::NotEcho
    } else if bytes.len() < 8 {
        Icmpv4Echo::Truncated
    } else {
        Icmpv4Echo::Complete {
            identifier: u16::from_be_bytes([bytes[4], bytes[5]]),
            sequence: u16::from_be_bytes([bytes[6], bytes[7]]),
        }
    };

    Ok(Icmpv4Header {
        message_type,
        code,
        checksum,
        echo,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_icmpv4_common_header() {
        let bytes = [11, 1, 0x12, 0x34];
        let header = parse_icmpv4_header(&bytes).unwrap();

        assert_eq!(header.message_type, 11);
        assert_eq!(header.code, 1);
        assert_eq!(header.checksum, 0x1234);
        assert_eq!(header.echo, Icmpv4Echo::NotEcho);
    }

    #[test]
    fn rejects_truncated_icmpv4_header() {
        let bytes = [11, 1, 0x12];

        assert_eq!(
            parse_icmpv4_header(&bytes),
            Err(Icmpv4ParseError::Truncated),
        );
    }

    #[test]
    fn reads_icmpv4_echo_request() {
        let bytes = [8, 0, 0x12, 0x34, 0xAB, 0xCD, 0x00, 0x07];
        let header = parse_icmpv4_header(&bytes).unwrap();

        assert_eq!(
            header.echo,
            Icmpv4Echo::Complete {
                identifier: 0xABCD,
                sequence: 7
            }
        );
    }

    #[test]
    fn preserves_common_header_when_echo_is_truncated() {
        let bytes = [8, 0, 0x12, 0x34, 0xAB, 0xCD];
        let header = parse_icmpv4_header(&bytes).expect("common header is complete");

        assert_eq!(header.echo, Icmpv4Echo::Truncated);
        assert_eq!(header.checksum, 0x1234);
    }
}
