use std::ops::Range;

const ETHERNET_HEADER_LEN: usize = 14;

#[derive(Debug, PartialEq, Eq)]
pub struct EthernetHeader {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    pub type_or_length: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub struct EthernetFrame {
    pub header: EthernetHeader,
    /// Frame relative range of the captured ethernet payload
    pub payload_range: Range<usize>,
    pub vlan: Option<VlanTag>,
}

impl EthernetFrame {
    pub fn payload_type_or_length(&self) -> u16 {
        self.vlan
            .as_ref()
            .map_or(self.header.type_or_length, |tag| tag.inner_type_or_length)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct VlanTag {
    pub id: u16,
    pub inner_type_or_length: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EthernetFrameError {
    TruncatedHeader,
    TruncatedVlanTag,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TruncatedEthernetHeader;

pub fn parse_ethernet_header(bytes: &[u8]) -> Result<EthernetHeader, TruncatedEthernetHeader> {
    if bytes.len() < ETHERNET_HEADER_LEN {
        return Err(TruncatedEthernetHeader);
    }

    let mut destination = [0u8; 6];
    destination.copy_from_slice(&bytes[0..6]);

    let mut source = [0u8; 6];
    source.copy_from_slice(&bytes[6..12]);

    let type_or_length = u16::from_be_bytes([bytes[12], bytes[13]]);

    Ok(EthernetHeader {
        destination,
        source,
        type_or_length,
    })
}

pub fn parse_ethernet_frame(frame: &[u8]) -> Result<EthernetFrame, EthernetFrameError> {
    let header = parse_ethernet_header(frame).map_err(|_| EthernetFrameError::TruncatedHeader)?;

    let (vlan, payload_start) = if header.type_or_length == 0x8100 {
        let tag = frame
            .get(ETHERNET_HEADER_LEN..ETHERNET_HEADER_LEN + 4)
            .ok_or(EthernetFrameError::TruncatedVlanTag)?;
        let control = u16::from_be_bytes([tag[0], tag[1]]);
        let vlan = VlanTag {
            id: control & 0x0fff,
            inner_type_or_length: u16::from_be_bytes([tag[2], tag[3]]),
        };
        (Some(vlan), ETHERNET_HEADER_LEN + 4)
    } else {
        (None, ETHERNET_HEADER_LEN)
    };

    Ok(EthernetFrame {
        header,
        payload_range: payload_start..frame.len(),
        vlan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_addresses_and_type_from_frame() {
        let bytes = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // destination
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // source
            0x08, 0x00, // type/length
            0x42, // payload byte
        ];

        let header = parse_ethernet_header(&bytes).unwrap();

        assert_eq!(header.destination, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(header.source, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(header.type_or_length, 0x0800)
    }

    #[test]
    fn preserves_an_uninterpreted_ethertype() {
        let mut bytes = [0u8; 14];
        bytes[12..14].copy_from_slice(&[0x88, 0xb5]);

        let header = parse_ethernet_header(&bytes).unwrap();

        assert_eq!(header.type_or_length, 0x88b5);
    }

    #[test]
    fn finds_payload_range_at_ethernet_header_boundary() {
        let bytes = [0u8; 17];

        let frame = parse_ethernet_frame(&bytes).unwrap();
        assert_eq!(frame.payload_range, 14..17);

        let header_only = parse_ethernet_frame(&bytes[..14]).unwrap();
        assert_eq!(header_only.payload_range, 14..14);

        assert_eq!(
            parse_ethernet_frame(&bytes[..13]),
            Err(EthernetFrameError::TruncatedHeader)
        )
    }

    #[test]
    fn rejects_vlan_tag_without_inner_type() {
        let mut frame = [0u8; 16];
        frame[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        frame[14..16].copy_from_slice(&10u16.to_be_bytes());

        assert_eq!(
            parse_ethernet_frame(&frame),
            Err(EthernetFrameError::TruncatedVlanTag)
        );
    }
}
