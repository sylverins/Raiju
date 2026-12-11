use std::io::Read;

use crate::decode_packet_facts;
use crate::model::{
    CaptureMetadata, PacketDiagnostic, PacketRecord, PacketTimestamp, TimestampPrecision,
};
use crate::packet_facts::PacketFacts;
use pcap_file::DataLink;
use pcap_file::pcap::{
    PcapHeader, PcapPacket, PcapReadError, PcapReader, PcapTsResolution, PcapValidationError,
};
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceTsResolution,
};
use pcap_file::pcapng::{PcapNgReadError, PcapNgReader};
use std::sync::Arc;

const MAX_CAPTURED_PACKET_BYTES: usize = 65_535;
const PCAP_RECORD_HEADER_BYTES: usize = 16;

#[derive(Debug)]
pub enum HeaderError {
    UnsupportedVersion,
    UnsupportedLinkType,
    ExpectedPcapNgInterface,
    UnsupportedPcapNgTimestampSettings,
}

#[derive(Debug)]
pub enum CaptureError {
    Reader(PcapReadError),
    Header(HeaderError),
    PcapNgReader(PcapNgReadError),
    UnsupportedPcapNgBlock,
    Cancelled,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CaptureFormat {
    ClassicPcap,
    PcapNg,
}

#[derive(Debug)]
pub enum LoadStop {
    Complete,
    PacketLimit,
    ByteLimit,
    ReadError(CaptureError),
    Cancelled,
}

pub struct LoadLimits {
    pub max_packets: usize,
    pub max_captured_bytes: usize,
}

pub struct LoadedCapture {
    pub metadata: CaptureMetadata,
    pub records: Vec<PacketRecord>,
    pub stop: LoadStop,
    pub packet_facts: Arc<[Option<PacketFacts>]>,
}

fn detect_capture_format<R: Read>(mut input: R) -> std::io::Result<(CaptureFormat, impl Read)> {
    let mut prefix = [0u8; 4];
    input.read_exact(&mut prefix)?;

    let format = if prefix == [0x0A, 0x0D, 0x0D, 0x0A] {
        CaptureFormat::PcapNg
    } else {
        CaptureFormat::ClassicPcap
    };

    let replay = std::io::Cursor::new(prefix).chain(input);
    Ok((format, replay))
}

pub fn load_capture<R: Read>(
    input: R,
    limits: LoadLimits,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<LoadedCapture, CaptureError> {
    if is_cancelled() {
        return Err(CaptureError::Cancelled);
    }

    let (format, replay) = detect_capture_format(input)
        .map_err(|error| CaptureError::Reader(PcapReadError::Io(error)))?;

    let (mut reader, metadata) = match format {
        CaptureFormat::ClassicPcap => open_pcap(replay)?,
        CaptureFormat::PcapNg => {
            let mut reader = open_pcapng(replay)?;
            let metadata = read_pcapng_ethernet_interface(&mut reader)?;
            if is_cancelled() {
                return Err(CaptureError::Cancelled);
            }

            let mut display_precision = metadata.timestamp_precision;
            let mut capture = collect_capture(metadata, limits, is_cancelled, |is_cancelled| {
                next_pcapng_record(&mut reader, &mut display_precision, is_cancelled)
            });
            capture.metadata.timestamp_precision = display_precision;
            return Ok(capture);
        }
    };

    if is_cancelled() {
        return Err(CaptureError::Cancelled);
    }

    Ok(collect_capture(metadata, limits, is_cancelled, |_| {
        next_record(&mut reader)
    }))
}

fn collect_capture<C: FnMut() -> bool>(
    metadata: CaptureMetadata,
    limits: LoadLimits,
    mut is_cancelled: C,
    mut read_next: impl FnMut(&mut C) -> Result<Option<PacketRecord>, CaptureError>,
) -> LoadedCapture {
    let mut records = Vec::new();
    let mut packet_facts = Vec::new();
    let mut captured_bytes: usize = 0;

    let stop = loop {
        if is_cancelled() {
            break LoadStop::Cancelled;
        }

        match read_next(&mut is_cancelled) {
            Ok(None) => {
                break LoadStop::Complete;
            }
            Err(CaptureError::Cancelled) => {
                break LoadStop::Cancelled;
            }
            Err(error) => {
                break LoadStop::ReadError(error);
            }
            Ok(Some(record)) => {
                if records.len() >= limits.max_packets {
                    break LoadStop::PacketLimit;
                }
                let remaining_bytes = limits.max_captured_bytes - captured_bytes;

                if record.bytes.len() > remaining_bytes {
                    break LoadStop::ByteLimit;
                }

                captured_bytes += record.bytes.len();
                packet_facts.push(decode_packet_facts(&record.bytes));
                records.push(record);
            }
        }
    };

    LoadedCapture {
        metadata,
        records,
        stop,
        packet_facts: packet_facts.into(),
    }
}

fn normalize_packet(packet: &PcapPacket<'_>) -> PacketRecord {
    PacketRecord {
        timestamp: PacketTimestamp {
            seconds: packet.timestamp().as_secs(),
            nanoseconds: packet.timestamp().subsec_nanos(),
        },
        reported_length: packet.orig_len(),
        bytes: packet.data().to_vec(),
        diagnostics: Vec::new(),
    }
}

fn normalize_pcapng_packet(packet: &EnhancedPacketBlock<'_>) -> PacketRecord {
    let timestamp = PacketTimestamp {
        seconds: packet.timestamp.as_secs(),
        nanoseconds: packet.timestamp.subsec_nanos(),
    };

    PacketRecord {
        timestamp,
        reported_length: packet.original_len,
        bytes: packet.data.to_vec(),
        diagnostics: Vec::new(),
    }
}

fn validate_header(header: &PcapHeader) -> Result<(), HeaderError> {
    if (header.version_major != 2) || (header.version_minor != 4) {
        return Err(HeaderError::UnsupportedVersion);
    } else if header.datalink != DataLink::ETHERNET {
        return Err(HeaderError::UnsupportedLinkType);
    } else {
        Ok(())
    }
}

fn open_pcapng<R: Read>(input: R) -> Result<PcapNgReader<R>, CaptureError> {
    let reader =
        PcapNgReader::with_capacity(input, 128 * 1024).map_err(CaptureError::PcapNgReader)?;
    Ok(reader)
}

fn read_pcapng_ethernet_interface<R: Read>(
    reader: &mut PcapNgReader<R>,
) -> Result<CaptureMetadata, CaptureError> {
    use pcap_file::pcapng::Block;

    let interface = match reader.next_block() {
        Some(Ok((Block::InterfaceDescription(interface), _))) => interface,
        Some(Err(error)) => return Err(CaptureError::PcapNgReader(error)),
        None | Some(Ok(_)) => {
            return Err(CaptureError::Header(HeaderError::ExpectedPcapNgInterface));
        }
    };

    pcapng_interface_metadata(&interface)
}

fn pcapng_interface_metadata(
    interface: &InterfaceDescriptionBlock<'_>,
) -> Result<CaptureMetadata, CaptureError> {
    if interface.linktype != DataLink::ETHERNET {
        return Err(CaptureError::Header(HeaderError::UnsupportedLinkType));
    }

    if interface.ts_offset() != 0 {
        return Err(CaptureError::Header(
            HeaderError::UnsupportedPcapNgTimestampSettings,
        ));
    }

    let timestamp_precision = match interface.ts_resolution() {
        InterfaceTsResolution::MICRO => TimestampPrecision::Microseconds,
        InterfaceTsResolution::NANO => TimestampPrecision::Nanoseconds,
        _ => {
            return Err(CaptureError::Header(
                HeaderError::UnsupportedPcapNgTimestampSettings,
            ));
        }
    };

    Ok(CaptureMetadata {
        timestamp_precision,
    })
}

fn open_pcap<R: Read>(input: R) -> Result<(PcapReader<R>, CaptureMetadata), CaptureError> {
    let reader =
        PcapReader::with_capacity(input, MAX_CAPTURED_PACKET_BYTES + PCAP_RECORD_HEADER_BYTES)
            .map_err(CaptureError::Reader)?;
    validate_header(&reader.header()).map_err(CaptureError::Header)?;
    let metadata = normalize_metadata(&reader.header());
    Ok((reader, metadata))
}

fn next_pcapng_record<R: Read>(
    reader: &mut PcapNgReader<R>,
    display_precision: &mut TimestampPrecision,
    is_cancelled: &mut impl FnMut() -> bool,
) -> Result<Option<PacketRecord>, CaptureError> {
    use pcap_file::pcapng::Block;

    loop {
        if is_cancelled() {
            return Err(CaptureError::Cancelled);
        }

        let metadata = match reader.next_block() {
            None if is_cancelled() => return Err(CaptureError::Cancelled),
            None => return Ok(None),
            Some(Err(error)) => return Err(CaptureError::PcapNgReader(error)),
            Some(Ok((Block::EnhancedPacket(packet), _))) => {
                let record = normalize_pcapng_packet(&packet);
                return Ok(Some(record));
            }
            Some(Ok((Block::SectionHeader(_), _))) => read_pcapng_ethernet_interface(reader)?,
            Some(Ok((Block::InterfaceDescription(interface), _))) => {
                pcapng_interface_metadata(&interface)?
            }
            Some(Ok((
                Block::NameResolution(_)
                | Block::InterfaceStatistics(_)
                | Block::CustomCopiable(_)
                | Block::CustomNonCopiable(_),
                _,
            ))) => continue,
            Some(Ok(_)) => return Err(CaptureError::UnsupportedPcapNgBlock),
        };

        if metadata.timestamp_precision == TimestampPrecision::Nanoseconds {
            *display_precision = TimestampPrecision::Nanoseconds;
        }
    }
}

fn next_record<R: Read>(reader: &mut PcapReader<R>) -> Result<Option<PacketRecord>, CaptureError> {
    let header = reader.header();
    match reader.next_raw_packet() {
        None => Ok(None),
        Some(result) => {
            let raw = result.map_err(CaptureError::Reader)?;
            let validation = raw
                .clone()
                .try_into_pcap_packet(header.ts_resolution, header.snaplen);
            match validation {
                Ok(packet) => {
                    let record = normalize_packet(&packet);
                    Ok(Some(record))
                }
                Err(PcapValidationError::OriginLenTooSmall(_, _)) => {
                    // pcap-file 3.0.0 validates timestamps before reporting OriginLenTooSmall
                    let nanoseconds = match header.ts_resolution {
                        PcapTsResolution::MicroSecond => raw.ts_frac * 1_000,
                        PcapTsResolution::NanoSecond => raw.ts_frac,
                    };
                    let record = PacketRecord {
                        timestamp: PacketTimestamp {
                            seconds: u64::from(raw.ts_sec),
                            nanoseconds: nanoseconds,
                        },
                        reported_length: raw.orig_len,
                        bytes: raw.data.as_ref().to_vec(),
                        diagnostics: vec![PacketDiagnostic::ReportedLengthSmallerThanCaptured],
                    };
                    Ok(Some(record))
                }
                Err(error) => Err(CaptureError::Reader(PcapReadError::Validation(error))),
            }
        }
    }
}

fn normalize_metadata(header: &PcapHeader) -> CaptureMetadata {
    let precision = match header.ts_resolution {
        PcapTsResolution::MicroSecond => TimestampPrecision::Microseconds,
        PcapTsResolution::NanoSecond => TimestampPrecision::Nanoseconds,
    };
    CaptureMetadata {
        timestamp_precision: precision,
    }
}

#[cfg(test)]
mod tests {
    use crate::capture_file::{LoadLimits, LoadStop, load_capture};
    use crate::model::{PacketDiagnostic, TimestampPrecision};

    use super::CaptureError;
    use super::HeaderError;
    use super::next_record;
    use super::open_pcap;

    use pcap_file::pcap::PcapReadError;
    use pcap_file::pcapng::blocks::custom::CustomBlock;
    use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
    use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
    use pcap_file::pcapng::blocks::interface_description::{
        InterfaceDescriptionOption, InterfaceTsResolution,
    };
    use pcap_file::pcapng::blocks::interface_statistics::InterfaceStatisticsBlock;
    use pcap_file::pcapng::{Block, PcapNgWriter};
    use pcap_file::{DataLink, Endianness};
    use std::io::Cursor;
    use std::{borrow::Cow, cell::Cell, io, io::Read, time::Duration};

    fn ethernet_microseconds_header() -> Vec<u8> {
        vec![
            0xD4, 0xC3, 0xB2, 0xA1, // magic number
            0x02, 0x00, // major version - 2
            0x04, 0x00, // minor version - 4
            0x00, 0x00, 0x00, 0x00, // reserved
            0x00, 0x00, 0x00, 0x00, // reserved
            0xFF, 0xFF, 0x00, 0x00, // snapshot length
            0x01, 0x00, 0x00, 0x00, // link type - ethernet
        ]
    }

    fn ethernet_microseconds_one_packet() -> Vec<u8> {
        classic_pcap_one_packet(false, false)
    }

    fn classic_pcap_one_packet(big_endian: bool, nanoseconds: bool) -> Vec<u8> {
        let mut bytes = match (big_endian, nanoseconds) {
            (false, false) => vec![0xD4, 0xC3, 0xB2, 0xA1],
            (false, true) => vec![0x4D, 0x3C, 0xB2, 0xA1],
            (true, false) => vec![0xA1, 0xB2, 0xC3, 0xD4],
            (true, true) => vec![0xA1, 0xB2, 0x3C, 0x4D],
        };

        let u16_bytes = |value: u16| {
            if big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        };
        let u32_bytes = |value: u32| {
            if big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        };

        bytes.extend_from_slice(&u16_bytes(2)); // version major
        bytes.extend_from_slice(&u16_bytes(4)); // version minor
        bytes.extend_from_slice(&[0; 8]); // reserved fields
        bytes.extend_from_slice(&u32_bytes(65_535)); // snapshot length
        bytes.extend_from_slice(&u32_bytes(1)); // Ethernet link type
        bytes.extend_from_slice(&u32_bytes(12)); // timestamp seconds
        bytes.extend_from_slice(&u32_bytes(500_000)); // timestamp fraction
        bytes.extend_from_slice(&u32_bytes(4)); // captured length
        bytes.extend_from_slice(&u32_bytes(10)); // reported length
        bytes.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        bytes
    }

    #[test]
    fn valid_header_without_packets_is_accepted() {
        let v = ethernet_microseconds_header();
        assert_eq!(v.len(), 24);
        let c = Cursor::new(v);
        let (mut reader, metadata) =
            open_pcap(c).expect("the synthetic capture should be supported");
        assert!(
            next_record(&mut reader)
                .expect("checking for another record should succeed")
                .is_none()
        );
        assert!(matches!(
            metadata.timestamp_precision,
            TimestampPrecision::Microseconds
        ));
    }

    #[test]
    fn loads_classic_pcap_in_both_byte_orders_and_precisions() {
        for (case, big_endian, nanoseconds, expected_ns) in [
            ("little-endian microseconds", false, false, 500_000_000),
            ("little-endian nanoseconds", false, true, 500_000),
            ("big-endian microseconds", true, false, 500_000_000),
            ("big-endian nanoseconds", true, true, 500_000),
        ] {
            let bytes = classic_pcap_one_packet(big_endian, nanoseconds);
            let capture = load_capture(
                bytes.as_slice(),
                LoadLimits {
                    max_packets: 2,
                    max_captured_bytes: 64,
                },
                || false,
            )
            .unwrap_or_else(|error| panic!("{case}: {error:?}"));

            assert!(matches!(capture.stop, LoadStop::Complete), "{case}");
            assert_eq!(capture.records.len(), 1, "{case}");
            assert!(
                matches!(
                    (&capture.metadata.timestamp_precision, nanoseconds),
                    (TimestampPrecision::Microseconds, false)
                        | (TimestampPrecision::Nanoseconds, true)
                ),
                "{case}: wrong timestamp precision"
            );

            let record = &capture.records[0];
            assert_eq!(record.timestamp.seconds, 12, "{case}");
            assert_eq!(record.timestamp.nanoseconds, expected_ns, "{case}");
            assert_eq!(record.reported_length, 10, "{case}");
            assert_eq!(record.bytes.as_slice(), &[0xDE, 0xAD, 0xBE, 0xEF], "{case}");
            assert!(record.diagnostics.is_empty(), "{case}");
        }
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let mut v = ethernet_microseconds_header();
        v[6] = 3;
        let c = Cursor::new(v);
        let result = open_pcap(c);
        assert!(matches!(
            result,
            Err(CaptureError::Header(HeaderError::UnsupportedVersion))
        ));
    }

    #[test]
    fn unsupported_link_type_is_rejected() {
        let mut v = ethernet_microseconds_header();
        v[20] = 101;
        let c = Cursor::new(v);
        let result = open_pcap(c);
        assert!(matches!(
            result,
            Err(CaptureError::Header(HeaderError::UnsupportedLinkType))
        ));
    }

    #[test]
    fn inconsistent_reported_length_preserves_bytes_with_diagnostic() {
        let v = vec![
            0xD4, 0xC3, 0xB2, 0xA1, // magic number
            0x02, 0x00, // major version - 2
            0x04, 0x00, // minor version - 4
            0x00, 0x00, 0x00, 0x00, // reserved field - zero
            0x00, 0x00, 0x00, 0x00, // reserved field - zero
            0xFF, 0xFF, 0x00, 0x00, // snapshot length
            0x01, 0x00, 0x00, 0x00, // link type - ethernet
            0x0C, 0x00, 0x00, 0x00, // 12 seconds
            0x20, 0xA1, 0x07, 0x00, // 500,000 microseconds
            0x04, 0x00, 0x00, 0x00, // 4 bytes
            0x03, 0x00, 0x00, 0x00, // 3 bytes
            0xDE, 0xAD, 0xBE, 0xEF, // captured bytes
        ];
        assert_eq!(v.len(), 44);
        let c = Cursor::new(v);
        let (mut reader, _) = open_pcap(c).expect("the synthetic capture should be supported");
        let record = next_record(&mut reader)
            .expect("reading the inconsistent record should succeed")
            .expect("the record should exist");
        assert_eq!(record.reported_length, 3);
        assert_eq!(record.bytes.len(), 4);
        assert_eq!(record.bytes, &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(record.timestamp.seconds, 12);
        assert_eq!(record.timestamp.nanoseconds, 500_000_000);
        assert_eq!(record.diagnostics.len(), 1);
        assert!(matches!(
            record.diagnostics[0],
            PacketDiagnostic::ReportedLengthSmallerThanCaptured
        ));
        assert!(
            next_record(&mut reader)
                .expect("checking for another record should succeed")
                .is_none()
        );
    }

    #[test]
    fn capture_fitting_exact_limits_is_complete() {
        let v = ethernet_microseconds_one_packet();
        let c = Cursor::new(v);
        let limits = LoadLimits {
            max_packets: 1,
            max_captured_bytes: 4,
        };
        let capture = load_capture(c, limits, || false).expect("accepted capture");
        assert_eq!(capture.records.len(), 1);
        assert_eq!(capture.records[0].bytes.len(), 4);
        assert_eq!(capture.records[0].reported_length, 10);
        assert!(matches!(capture.stop, LoadStop::Complete,));
        assert!(matches!(
            capture.metadata.timestamp_precision,
            TimestampPrecision::Microseconds,
        ));
    }

    #[test]
    fn read_error_preserves_previously_loaded_records() {
        let mut v = ethernet_microseconds_one_packet();
        let mut damaged_record = v[24..].to_vec();
        damaged_record.pop();
        v.extend_from_slice(&damaged_record);
        let c = Cursor::new(v);
        let limits = LoadLimits {
            max_packets: 10,
            max_captured_bytes: 100,
        };
        let capture = load_capture(c, limits, || false).expect("accepted capture");
        assert_eq!(capture.records.len(), 1);
        assert_eq!(capture.records[0].bytes, &[0xDE, 0xAD, 0xBE, 0xEF]);
        match capture.stop {
            LoadStop::ReadError(CaptureError::Reader(PcapReadError::Io(error))) => {
                assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
            }
            other => panic!("expected an incomplete-record read error, got {other:?}"),
        }
    }

    #[test]
    fn packet_limit_preserves_loaded_prefix() {
        let mut v = ethernet_microseconds_one_packet();
        let second_record = v[24..].to_vec();
        v.extend_from_slice(&second_record);
        let c = Cursor::new(v);
        let limits = LoadLimits {
            max_packets: 1,
            max_captured_bytes: 100,
        };
        let capture = load_capture(c, limits, || false).expect("accepted capture");
        assert_eq!(capture.records.len(), 1);
        assert_eq!(capture.records[0].bytes, &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(matches!(capture.stop, LoadStop::PacketLimit,));
    }

    #[test]
    fn cancellation_preserves_loaded_prefix() {
        let mut bytes = ethernet_microseconds_one_packet();
        let second_record = bytes[24..].to_vec();
        bytes.extend_from_slice(&second_record);

        let (mut reader, metadata) = open_pcap(Cursor::new(bytes)).expect("accepted capture");
        let limits = LoadLimits {
            max_packets: 10,
            max_captured_bytes: 100,
        };

        let mut checks = 0;
        let mut reads = 0;
        let capture = super::collect_capture(
            metadata,
            limits,
            || {
                checks += 1;
                checks > 1
            },
            |_| {
                reads += 1;
                next_record(&mut reader)
            },
        );

        assert!(matches!(capture.stop, LoadStop::Cancelled));
        assert_eq!(reads, 1);
        assert_eq!(capture.records.len(), 1);
        assert_eq!(capture.packet_facts.len(), 1);
        assert_eq!(
            capture.records[0].bytes.as_slice(),
            &[0xDE, 0xAD, 0xBE, 0xEF]
        )
    }

    #[test]
    fn cancellation_before_collection_returns_no_capture() {
        let mut checks = 0;
        let result = load_capture(
            Cursor::new(ethernet_microseconds_one_packet()),
            LoadLimits {
                max_packets: 10,
                max_captured_bytes: 100,
            },
            || {
                checks += 1;
                checks == 2
            },
        );

        assert!(matches!(result, Err(CaptureError::Cancelled)))
    }

    #[test]
    fn byte_limit_preserves_loaded_prefix() {
        let mut v = ethernet_microseconds_one_packet();
        let second_record = v[24..].to_vec();
        v.extend_from_slice(&second_record);
        let c = Cursor::new(v);
        let limits = LoadLimits {
            max_packets: 10,
            max_captured_bytes: 7,
        };
        let capture = load_capture(c, limits, || false).expect("accepted capture");
        assert_eq!(capture.records.len(), 1);
        assert_eq!(capture.records[0].bytes, &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(matches!(capture.stop, LoadStop::ByteLimit,));
    }

    #[test]
    fn rejects_capture_prefix_shorter_than_four_bytes() {
        for input in [&[][..], &[0x0A, 0x0D, 0x0D][..]] {
            let result = load_capture(
                input,
                LoadLimits {
                    max_packets: 1,
                    max_captured_bytes: 64,
                },
                || false,
            );

            assert!(
                matches!(
                    result,
                    Err(CaptureError::Reader(PcapReadError::Io(error)))
                        if error.kind() == std::io::ErrorKind::UnexpectedEof
                ),
                "expected UnexpectedEof for a {}-byte prefix",
                input.len(),
            );
        }
    }

    #[test]
    fn rejects_truncated_pcapng_section_header() {
        let input: &[u8] = &[0x0A, 0x0D, 0x0D, 0x0A];
        let result = load_capture(
            input,
            LoadLimits {
                max_packets: 1,
                max_captured_bytes: 64,
            },
            || false,
        );

        assert!(matches!(result, Err(CaptureError::PcapNgReader(_))))
    }

    #[test]
    fn rejects_pcapng_without_an_interface() {
        use pcap_file::pcapng::PcapNgWriter;

        let fixture = PcapNgWriter::new(Vec::new())
            .expect("write section header")
            .into_inner();
        let result = load_capture(
            fixture.as_slice(),
            LoadLimits {
                max_packets: 1,
                max_captured_bytes: 64,
            },
            || false,
        );

        assert!(matches!(
            result,
            Err(CaptureError::Header(HeaderError::ExpectedPcapNgInterface))
        ));
    }

    #[test]
    fn rejects_pcapng_with_unsupported_link_type() {
        use pcap_file::DataLink;
        use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
        use pcap_file::pcapng::{Block, PcapNgWriter};

        let mut writer = PcapNgWriter::new(Vec::new()).expect("write section header");
        let interface = InterfaceDescriptionBlock::new(DataLink::RAW, 65_535);
        writer
            .write_block(&Block::InterfaceDescription(interface))
            .expect("write RAW interface");
        let fixture = writer.into_inner();
        let result = load_capture(
            fixture.as_slice(),
            LoadLimits {
                max_packets: 1,
                max_captured_bytes: 64,
            },
            || false,
        );

        assert!(matches!(
            result,
            Err(CaptureError::Header(HeaderError::UnsupportedLinkType))
        ));
    }

    #[test]
    fn cancellation_during_trailing_pcapng_metadata_preserves_loaded_prefix() {
        struct CancelOnMetadata<'a> {
            remaining: &'a [u8],
            cancelled: &'a Cell<bool>,
            read_after_cancel: &'a Cell<bool>,
        }

        impl Read for CancelOnMetadata<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.cancelled.get() && !buf.is_empty() {
                    self.read_after_cancel.set(true);
                }
                let size = self.remaining.read(buf)?;
                if size != 0 && self.remaining.is_empty() {
                    self.cancelled.set(true);
                }
                Ok(size)
            }
        }

        let mut writer = PcapNgWriter::new(Vec::new()).expect("write section header");
        let interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65_535);
        writer
            .write_block(&Block::InterfaceDescription(interface))
            .expect("write Ethernet interface");
        let frame = [0x11; 60];
        writer
            .write_block(&Block::EnhancedPacket(EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_secs(12),
                original_len: 60,
                data: Cow::Borrowed(&frame),
                options: Vec::new(),
            }))
            .expect("write enhanced packet");
        let metadata_start = writer.get_ref().len();
        writer
            .write_block(&Block::InterfaceStatistics(InterfaceStatisticsBlock {
                interface_id: 0,
                timestamp: Duration::from_secs(13),
                options: Vec::new(),
            }))
            .expect("write trailing interface statistics");

        let fixture = writer.into_inner();
        let (prefix, metadata) = fixture.split_at(metadata_start);
        let cancelled = Cell::new(false);
        let read_after_cancel = Cell::new(false);
        let input = prefix.chain(CancelOnMetadata {
            remaining: metadata,
            cancelled: &cancelled,
            read_after_cancel: &read_after_cancel,
        });
        let capture = load_capture(
            input,
            LoadLimits {
                max_packets: 2,
                max_captured_bytes: 120,
            },
            || cancelled.get(),
        )
        .expect("open Ethernet PCAPNG");

        assert!(
            matches!(capture.stop, LoadStop::Cancelled),
            "{:?}",
            capture.stop
        );
        assert_eq!(capture.records.len(), 1);
        assert_eq!(capture.records[0].bytes.as_slice(), &frame);
        assert!(!read_after_cancel.get());
    }

    #[test]
    fn loads_pcapng_packets_from_multiple_interfaces() {
        let mut writer = PcapNgWriter::new(Vec::new()).expect("write section header");
        for _ in 0..2 {
            let interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65_535);
            writer
                .write_block(&Block::InterfaceDescription(interface))
                .expect("write Ethernet interface");
        }

        let packets = [
            (0, 0x11, Duration::new(12, 125_000_000)),
            (1, 0x22, Duration::new(13, 450_000_000)),
        ];
        for (interface_id, marker, timestamp) in packets {
            let frame = [marker; 60];
            writer
                .write_block(&Block::EnhancedPacket(EnhancedPacketBlock {
                    interface_id,
                    timestamp,
                    original_len: 60,
                    data: Cow::Borrowed(&frame),
                    options: Vec::new(),
                }))
                .expect("write enhanced packet");
        }

        let fixture = writer.into_inner();
        let capture = load_capture(
            fixture.as_slice(),
            LoadLimits {
                max_packets: 2,
                max_captured_bytes: 120,
            },
            || false,
        )
        .expect("open Ethernet PCAPNG");

        assert!(
            matches!(capture.stop, LoadStop::Complete),
            "{:?}",
            capture.stop
        );
        assert_eq!(capture.records.len(), packets.len());
        for (record, (_, marker, timestamp)) in capture.records.iter().zip(packets) {
            assert_eq!(record.bytes.as_slice(), &[marker; 60]);
            assert_eq!(record.timestamp.seconds, timestamp.as_secs());
            assert_eq!(record.timestamp.nanoseconds, timestamp.subsec_nanos());
        }
    }

    #[test]
    fn loads_pcapng_interfaces_with_mixed_timestamp_precision() {
        let mut writer = PcapNgWriter::new(Vec::new()).expect("write section header");
        let precise_timestamp = Duration::new(2, 123_456_789);
        let packets = [
            (0, InterfaceTsResolution::MICRO, Duration::from_secs(1)),
            (1, InterfaceTsResolution::NANO, precise_timestamp),
            (2, InterfaceTsResolution::MICRO, Duration::from_secs(3)),
        ];

        let frame = [0x11; 60];
        for (interface_id, resolution, timestamp) in packets {
            let mut interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65_535);
            interface
                .options
                .push(InterfaceDescriptionOption::IfTsResol(resolution));
            writer
                .write_block(&Block::InterfaceDescription(interface))
                .expect("write Ethernet interface");
            writer
                .write_block(&Block::EnhancedPacket(EnhancedPacketBlock {
                    interface_id,
                    timestamp,
                    original_len: 60,
                    data: Cow::Borrowed(&frame),
                    options: Vec::new(),
                }))
                .expect("write enhanced packet");
        }

        let fixture = writer.into_inner();
        let capture = load_capture(
            fixture.as_slice(),
            LoadLimits {
                max_packets: packets.len(),
                max_captured_bytes: packets.len() * frame.len(),
            },
            || false,
        )
        .expect("open Ethernet PCAPNG");

        assert!(
            matches!(capture.stop, LoadStop::Complete),
            "{:?}",
            capture.stop
        );
        assert_eq!(capture.records.len(), packets.len());
        assert!(matches!(
            capture.metadata.timestamp_precision,
            TimestampPrecision::Nanoseconds
        ));
        for (record, (_, _, timestamp)) in capture.records.iter().zip(packets) {
            assert_eq!(record.timestamp.seconds, timestamp.as_secs());
            assert_eq!(record.timestamp.nanoseconds, timestamp.subsec_nanos());
        }
    }

    #[test]
    fn loads_pcapng_packets_across_sections() {
        let sections = [
            (Endianness::Little, 0x11, Duration::new(12, 125_000_000)),
            (Endianness::Big, 0x22, Duration::new(13, 450_000_000)),
        ];
        let mut fixture = Vec::new();
        for (endianness, marker, timestamp) in sections {
            let mut writer = PcapNgWriter::with_endianness(&mut fixture, endianness)
                .expect("write section header");
            let interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65_535);
            writer
                .write_block(&Block::InterfaceDescription(interface))
                .expect("write Ethernet interface");
            let frame = [marker; 60];
            writer
                .write_block(&Block::EnhancedPacket(EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp,
                    original_len: 60,
                    data: Cow::Borrowed(&frame),
                    options: Vec::new(),
                }))
                .expect("write enhanced packet");
        }

        let capture = load_capture(
            fixture.as_slice(),
            LoadLimits {
                max_packets: 2,
                max_captured_bytes: 120,
            },
            || false,
        )
        .expect("open Ethernet PCAPNG");

        assert!(
            matches!(capture.stop, LoadStop::Complete),
            "{:?}",
            capture.stop
        );
        assert_eq!(capture.records.len(), sections.len());
        for (record, (_, marker, timestamp)) in capture.records.iter().zip(sections) {
            assert_eq!(record.bytes.as_slice(), &[marker; 60]);
            assert_eq!(record.timestamp.seconds, timestamp.as_secs());
            assert_eq!(record.timestamp.nanoseconds, timestamp.subsec_nanos());
        }
    }

    #[test]
    fn loads_pcapng_packet_after_custom_blocks() {
        let mut writer = PcapNgWriter::new(Vec::new()).expect("write section header");
        let interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65_535);
        writer
            .write_block(&Block::InterfaceDescription(interface))
            .expect("write Ethernet interface");

        for block in [
            Block::CustomCopiable(CustomBlock {
                pen: 32_473,
                payload: Cow::Borrowed(b"copy"),
            }),
            Block::CustomNonCopiable(CustomBlock {
                pen: 32_473,
                payload: Cow::Borrowed(b"skip"),
            }),
        ] {
            writer.write_block(&block).expect("write Custom block");
        }

        let frame = [0; 60];
        let packet = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_secs(12),
            original_len: 60,
            data: Cow::Borrowed(&frame),
            options: Vec::new(),
        };
        writer
            .write_block(&Block::EnhancedPacket(packet))
            .expect("write enhanced packet");

        let fixture = writer.into_inner();
        let capture = load_capture(
            fixture.as_slice(),
            LoadLimits {
                max_packets: 2,
                max_captured_bytes: 128,
            },
            || false,
        )
        .expect("open Ethernet PCAPNG");

        assert!(
            matches!(capture.stop, LoadStop::Complete),
            "{:?}",
            capture.stop
        );
        assert_eq!(capture.records.len(), 1);
        assert_eq!(capture.records[0].bytes.as_slice(), &frame);
    }

    #[test]
    fn loads_pcapng_with_one_ethernet_packet() {
        use pcap_file::DataLink;
        use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
        use pcap_file::pcapng::{Block, PcapNgWriter};
        use std::{borrow::Cow, time::Duration};

        let mut writer = PcapNgWriter::new(Vec::new()).expect("write section header");
        let mut interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65_535);
        interface
            .options
            .push(InterfaceDescriptionOption::IfTsResol(
                InterfaceTsResolution::NANO,
            ));
        writer
            .write_block(&Block::InterfaceDescription(interface))
            .expect("write Ethernet interface");
        let captured = [0u8; 15];
        let packet = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::new(12, 345_678_901),
            original_len: 60,
            data: Cow::Borrowed(&captured),
            options: Vec::new(),
        };
        writer
            .write_block(&Block::EnhancedPacket(packet))
            .expect("write enhanced packet");

        let fixture = writer.into_inner();
        let capture = load_capture(
            fixture.as_slice(),
            LoadLimits {
                max_packets: 1,
                max_captured_bytes: 64,
            },
            || false,
        )
        .expect("load one-packet PCAPNG");
        assert_eq!(capture.records.len(), 1);
        let record = &capture.records[0];
        assert_eq!(record.timestamp.seconds, 12);
        assert_eq!(record.timestamp.nanoseconds, 345_678_901);
        assert_eq!(record.reported_length, 60);
        assert_eq!(record.bytes.as_slice(), &captured);
        assert!(matches!(capture.stop, LoadStop::Complete));
        assert!(matches!(
            capture.metadata.timestamp_precision,
            TimestampPrecision::Nanoseconds
        ));
    }
}
