use crate::{
    EthernetPayload, Icmpv4Echo, Ipv4Header, Ipv4Transport, parse_ethernet_frame,
    parse_ethernet_payload, parse_ipv4_transport,
};

#[derive(Debug, PartialEq, Eq)]
pub enum PacketEndpoints {
    Ipv4 {
        source: [u8; 4],
        destination: [u8; 4],
    },
    Ethernet {
        source: [u8; 6],
        destination: [u8; 6],
    },
    Ipv6 {
        source: std::net::Ipv6Addr,
        destination: std::net::Ipv6Addr,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum PacketProtocol {
    Ethernet,
    Arp,
    Ipv4,
    Tcp,
    Udp,
    Icmpv4,
    Ipv6,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TransportPorts {
    pub source: u16,
    pub destination: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub enum IcmpEchoKind {
    Request,
    Reply,
}

#[derive(Debug, PartialEq, Eq)]
pub struct IcmpEchoFacts {
    pub kind: IcmpEchoKind,
    pub identifier: u16,
    pub sequence: u16,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ArpFacts {
    pub operation: u16,
    pub sender_mac: [u8; 6],
}

#[derive(Debug, PartialEq, Eq)]
pub struct PacketFacts {
    pub protocol: PacketProtocol,
    pub endpoints: PacketEndpoints,
    pub ports: Option<TransportPorts>,
    pub icmp_echo: Option<IcmpEchoFacts>,
    pub arp: Option<ArpFacts>,
    pub ipv4_fragment_offset_bytes: Option<u16>,
}

pub fn decode_packet_facts(frame: &[u8]) -> Option<PacketFacts> {
    let ethernet_frame = parse_ethernet_frame(frame).ok()?;
    let payload_type_or_length = ethernet_frame.payload_type_or_length();
    let payload = frame.get(ethernet_frame.payload_range)?;
    let ethernet = ethernet_frame.header;

    let network_endpoints = match parse_ethernet_payload(payload_type_or_length, payload) {
        Some(EthernetPayload::Ipv4(Ok(ipv4))) => {
            let (protocol, ports, icmp_echo) = ipv4_transport_facts(&ipv4, payload);
            Some(PacketFacts {
                protocol,
                endpoints: PacketEndpoints::Ipv4 {
                    source: ipv4.source,
                    destination: ipv4.destination,
                },
                ports,
                icmp_echo,
                arp: None,
                ipv4_fragment_offset_bytes: ipv4.is_fragmented().then(|| ipv4.fragment_offset * 8),
            })
        }
        Some(EthernetPayload::Arp(Ok(arp))) => Some(PacketFacts {
            protocol: PacketProtocol::Arp,
            endpoints: PacketEndpoints::Ipv4 {
                source: arp.sender_ip,
                destination: arp.target_ip,
            },
            ports: None,
            icmp_echo: None,
            arp: Some(ArpFacts {
                operation: arp.operation,
                sender_mac: arp.sender_mac,
            }),
            ipv4_fragment_offset_bytes: None,
        }),
        Some(EthernetPayload::Ipv6(Ok(ipv6))) => Some(PacketFacts {
            protocol: PacketProtocol::Ipv6,
            endpoints: PacketEndpoints::Ipv6 {
                source: ipv6.source,
                destination: ipv6.destination,
            },
            ports: None,
            icmp_echo: None,
            arp: None,
            ipv4_fragment_offset_bytes: None,
        }),
        _ => None,
    };

    network_endpoints.or(Some(PacketFacts {
        protocol: PacketProtocol::Ethernet,
        endpoints: PacketEndpoints::Ethernet {
            source: ethernet.source,
            destination: ethernet.destination,
        },
        ports: None,
        icmp_echo: None,
        arp: None,
        ipv4_fragment_offset_bytes: None,
    }))
}

fn ipv4_transport_facts(
    ipv4: &Ipv4Header,
    ipv4_bytes: &[u8],
) -> (
    PacketProtocol,
    Option<TransportPorts>,
    Option<IcmpEchoFacts>,
) {
    let Some((_, transport)) = parse_ipv4_transport(ipv4, ipv4_bytes) else {
        return (PacketProtocol::Ipv4, None, None);
    };

    match transport {
        Ipv4Transport::Tcp(Ok(tcp)) => (
            PacketProtocol::Tcp,
            Some(TransportPorts {
                source: tcp.source_port,
                destination: tcp.destination_port,
            }),
            None,
        ),
        Ipv4Transport::Udp(Ok(udp)) => (
            PacketProtocol::Udp,
            Some(TransportPorts {
                source: udp.source_port,
                destination: udp.destination_port,
            }),
            None,
        ),
        Ipv4Transport::Icmpv4(Ok(icmp)) => {
            let icmp_echo = match icmp.echo {
                Icmpv4Echo::Complete {
                    identifier,
                    sequence,
                } => Some(IcmpEchoFacts {
                    kind: if icmp.message_type == 8 {
                        IcmpEchoKind::Request
                    } else {
                        IcmpEchoKind::Reply
                    },
                    identifier,
                    sequence,
                }),
                Icmpv4Echo::NotEcho | Icmpv4Echo::Truncated => None,
            };
            (PacketProtocol::Icmpv4, None, icmp_echo)
        }
        _ => (PacketProtocol::Ipv4, None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn falls_back_to_mac_addresses_when_ipv4_header_is_truncated() {
        let destination = [0x02, 0, 0, 0, 0, 1];
        let source = [0x02, 0, 0, 0, 0, 2];
        let mut frame = [0u8; 14];

        frame[0..6].copy_from_slice(&destination);
        frame[6..12].copy_from_slice(&source);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);

        assert_eq!(
            decode_packet_facts(&frame),
            Some(PacketFacts {
                protocol: PacketProtocol::Ethernet,
                endpoints: PacketEndpoints::Ethernet {
                    source,
                    destination
                },
                ports: None,
                icmp_echo: None,
                arp: None,
                ipv4_fragment_offset_bytes: None,
            }),
        )
    }

    #[test]
    fn does_not_classify_ipv4_fragments_as_tcp() {
        let destination = [0x02, 0, 0, 0, 0, 1];
        let source = [0x02, 0, 0, 0, 0, 2];
        let mut frame = [0u8; 58]; // 14 Ethernet + 20 IPv4 + 24 IPv4 payload
        let source_port = 4000u16;
        let destination_port = 443u16;

        frame[0..6].copy_from_slice(&destination);
        frame[6..12].copy_from_slice(&source);
        frame[12..14].copy_from_slice(&[0x08, 0x00]); // EtherType: IPv4
        frame[14] = 0x45; // IPv4, 20-byte header
        frame[16..18].copy_from_slice(&44u16.to_be_bytes()); // IPv4 total length
        frame[23] = 6; // IPv4 protocol: TCP
        frame[34..36].copy_from_slice(&source_port.to_be_bytes());
        frame[36..38].copy_from_slice(&destination_port.to_be_bytes());
        frame[46] = 0x50; // TCP Data Offset: 20-byte header

        let facts = decode_packet_facts(&frame).unwrap();

        assert_eq!(facts.protocol, PacketProtocol::Tcp);
        assert_eq!(
            facts.ports,
            Some(TransportPorts {
                source: source_port,
                destination: destination_port
            })
        );
        frame[20] = 0x20;
        let fragmented = decode_packet_facts(&frame).expect("IPv4 header is still valid");
        assert_eq!(fragmented.protocol, PacketProtocol::Ipv4);
        assert_eq!(fragmented.ports, None);
    }
}
