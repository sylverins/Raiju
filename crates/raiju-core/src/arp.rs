#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ArpHeader {
    pub(crate) hardware_type: u16,
    pub(crate) protocol_type: u16,
    pub(crate) hardware_address_len: u8,
    pub(crate) protocol_address_len: u8,
    pub(crate) operation: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TruncatedArpHeader;

pub(crate) fn parse_arp_header(bytes: &[u8]) -> Result<ArpHeader, TruncatedArpHeader> {
    if bytes.len() < 8 {
        return Err(TruncatedArpHeader);
    }

    let hardware_type = u16::from_be_bytes([bytes[0], bytes[1]]);
    let protocol_type = u16::from_be_bytes([bytes[2], bytes[3]]);
    let hardware_address_len = bytes[4];
    let protocol_address_len = bytes[5];
    let operation = u16::from_be_bytes([bytes[6], bytes[7]]);

    Ok(ArpHeader {
        hardware_type,
        protocol_type,
        hardware_address_len,
        protocol_address_len,
        operation,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct EthernetIpv4Arp {
    pub operation: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: [u8; 4],
    pub target_mac: [u8; 6],
    pub target_ip: [u8; 4],
}

#[derive(Debug, PartialEq, Eq)]
pub enum ArpParseError {
    Truncated,
    UnsupportedAddressFormat,
}

pub fn parse_ethernet_ipv4_arp(bytes: &[u8]) -> Result<EthernetIpv4Arp, ArpParseError> {
    let header = parse_arp_header(bytes).map_err(|_| ArpParseError::Truncated)?;

    if header.hardware_type != 1
        || header.protocol_type != 0x800
        || header.hardware_address_len != 6
        || header.protocol_address_len != 4
    {
        return Err(ArpParseError::UnsupportedAddressFormat);
    }

    if bytes.len() < 28 {
        return Err(ArpParseError::Truncated);
    }

    let mut sender_mac = [0u8; 6];
    sender_mac.copy_from_slice(&bytes[8..14]);

    let mut sender_ip = [0u8; 4];
    sender_ip.copy_from_slice(&bytes[14..18]);

    let mut target_mac = [0u8; 6];
    target_mac.copy_from_slice(&bytes[18..24]);

    let mut target_ip = [0u8; 4];
    target_ip.copy_from_slice(&bytes[24..28]);

    Ok(EthernetIpv4Arp {
        operation: header.operation,
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ethernet_ipv4_arp_request_header() {
        let bytes = [0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01];

        let header = parse_arp_header(&bytes).unwrap();

        assert_eq!(header.hardware_type, 1);
        assert_eq!(header.protocol_type, 0x0800);
        assert_eq!(header.hardware_address_len, 6);
        assert_eq!(header.protocol_address_len, 4);
        assert_eq!(header.operation, 1);
    }

    #[test]
    fn rejects_truncated_arp_header() {
        let bytes = [0u8; 7];

        assert_eq!(parse_arp_header(&bytes), Err(TruncatedArpHeader));
    }

    #[test]
    fn reads_addresses_from_an_arp_request() {
        let bytes = [
            0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01, // fixed header
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // sender MAC
            192, 168, 1, 10, // sender IPv4
            0, 0, 0, 0, 0, 0, // target MAC (unknown)
            192, 168, 1, 1, // target IPv4
        ];

        let arp = parse_ethernet_ipv4_arp(&bytes).unwrap();

        assert_eq!(arp.operation, 1);
        assert_eq!(arp.sender_mac, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(arp.sender_ip, [192, 168, 1, 10]);
        assert_eq!(arp.target_mac, [0; 6]);
        assert_eq!(arp.target_ip, [192, 168, 1, 1]);
    }

    #[test]
    fn rejects_truncated_arp_addresses() {
        let mut bytes = [0u8; 27];
        bytes[..8].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01]);

        assert_eq!(
            parse_ethernet_ipv4_arp(&bytes),
            Err(ArpParseError::Truncated),
        );
    }

    #[test]
    fn rejects_unsupported_hardware_address_length() {
        let mut bytes = [0u8; 28];
        bytes[..8].copy_from_slice(&[0x00, 0x01, 0x08, 0x00, 5, 4, 0x00, 0x01]);

        assert_eq!(
            parse_ethernet_ipv4_arp(&bytes),
            Err(ArpParseError::UnsupportedAddressFormat),
        );
    }
}
