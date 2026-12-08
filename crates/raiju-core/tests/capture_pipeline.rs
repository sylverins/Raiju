use pcap_file::pcap::{PcapPacket, PcapWriter};
use raiju_core::{
    LoadLimits, LoadStop, load_capture, matching_packet_indices, parse_display_filter,
};
use std::time::Duration;

fn udp_frame(destination_ip: [u8; 4], destination_port: u16) -> [u8; 60] {
    let mut frame = [0; 60];
    let (ethernet, payload) = frame.split_at_mut(14);
    let (ipv4, payload) = payload.split_at_mut(20);
    let udp = &mut payload[..8];

    ethernet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    ipv4[0] = 0x45;
    ipv4[2..4].copy_from_slice(&28u16.to_be_bytes());
    ipv4[8] = 64;
    ipv4[9] = 17;
    ipv4[12..16].copy_from_slice(&[192, 0, 2, 1]);
    ipv4[16..20].copy_from_slice(&destination_ip);

    udp[0..2].copy_from_slice(&12345u16.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&8u16.to_be_bytes());

    frame
}

#[test]
fn filters_loaded_packets_by_destination_address_and_port() {
    let frames = [
        udp_frame([192, 0, 2, 20], 5353),
        udp_frame([192, 0, 2, 10], 5353),
        udp_frame([192, 0, 2, 10], 5354),
        udp_frame([192, 0, 2, 10], 5353),
    ];

    let mut writer = PcapWriter::new(Vec::new()).expect("write PCAP header");
    for frame in &frames {
        let packet = PcapPacket::new(Duration::ZERO, frame.len() as u32, &frame[..])
            .expect("build PCAP packet");
        writer.write_packet(&packet).expect("write PCAP packet");
    }
    let pcap = writer.into_inner();
    let capture = load_capture(
        pcap.as_slice(),
        LoadLimits {
            max_packets: 16,
            max_captured_bytes: 4096,
        },
        || false,
    )
    .expect("load synthetic PCAP");

    assert!(matches!(capture.stop, LoadStop::Complete));
    assert_eq!(capture.records.len(), frames.len());

    let predicates = parse_display_filter("udp.dstport == 5353 and ip.dst == 192.0.2.10")
        .expect("parse display filter");
    assert_eq!(
        matching_packet_indices(&capture.packet_facts, &predicates),
        vec![1, 3],
    );
}
