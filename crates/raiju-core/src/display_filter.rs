use crate::{PacketEndpoints, PacketFacts, PacketProtocol};

#[derive(Clone, Copy)]
pub enum ProtocolPredicate {
    Eth,
    Arp,
    Ip,
    Icmp,
    Udp,
    Tcp,
}

#[derive(Debug)]
pub enum FilterParseError {
    ExpectedProtocol,
    ExpectedAnd,
    ExpectedEquals,
    ExpectedIpv4Address,
    ExpectedPort,
}

impl std::fmt::Display for FilterParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ExpectedProtocol => "Enter a supported protocol or field, such as udp or ip.dst.",
            Self::ExpectedAnd => "Use one condition per filter chip.",
            Self::ExpectedEquals => "Use == between the field and value, e.g. udp.dstport == 2000.",
            Self::ExpectedIpv4Address => "Enter an IPv4 address, such as 192.0.2.10.",
            Self::ExpectedPort => "Enter a port number from 0 to 65535.",
        })
    }
}

#[derive(Clone, Copy)]
pub enum EndpointField {
    Source,
    Destination,
    Either,
}

#[derive(Clone, Copy)]
pub enum PortProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy)]
pub enum FilterPredicate {
    Protocol(ProtocolPredicate),
    Ipv4Address {
        field: EndpointField,
        address: [u8; 4],
    },
    Port {
        protocol: PortProtocol,
        field: EndpointField,
        port: u16,
    },
}

const FILTER_NAMES: &[&str] = &[
    "eth",
    "arp",
    "ip",
    "icmp",
    "tcp",
    "udp",
    "ip.addr",
    "ip.src",
    "ip.dst",
    "tcp.port",
    "tcp.srcport",
    "tcp.dstport",
    "udp.port",
    "udp.srcport",
    "udp.dstport",
];

pub fn suggest_filter_names(prefix: &str) -> Vec<&'static str> {
    if prefix.is_empty() {
        return Vec::new();
    }

    FILTER_NAMES
        .iter()
        .copied()
        .filter(|name| name.starts_with(prefix))
        .collect()
}

pub fn parse_protocol_predicate(text: &str) -> Option<ProtocolPredicate> {
    match text.trim() {
        "eth" => Some(ProtocolPredicate::Eth),
        "ip" => Some(ProtocolPredicate::Ip),
        "arp" => Some(ProtocolPredicate::Arp),
        "icmp" => Some(ProtocolPredicate::Icmp),
        "udp" => Some(ProtocolPredicate::Udp),
        "tcp" => Some(ProtocolPredicate::Tcp),
        _ => None,
    }
}

fn parse_port_field(word: &str) -> Option<(PortProtocol, EndpointField)> {
    match word {
        "tcp.srcport" => Some((PortProtocol::Tcp, EndpointField::Source)),
        "tcp.dstport" => Some((PortProtocol::Tcp, EndpointField::Destination)),
        "tcp.port" => Some((PortProtocol::Tcp, EndpointField::Either)),
        "udp.srcport" => Some((PortProtocol::Udp, EndpointField::Source)),
        "udp.dstport" => Some((PortProtocol::Udp, EndpointField::Destination)),
        "udp.port" => Some((PortProtocol::Udp, EndpointField::Either)),
        _ => None,
    }
}

fn parse_predicate(
    first: &str,
    words: &mut std::str::SplitWhitespace<'_>,
) -> Result<FilterPredicate, FilterParseError> {
    if let Some(protocol) = parse_protocol_predicate(first) {
        return Ok(FilterPredicate::Protocol(protocol));
    }

    if let Some((protocol, field)) = parse_port_field(first) {
        if words.next() != Some("==") {
            return Err(FilterParseError::ExpectedEquals);
        }

        let port_text = words.next().ok_or(FilterParseError::ExpectedPort)?;

        if !port_text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(FilterParseError::ExpectedPort);
        }

        let port = port_text
            .parse::<u16>()
            .map_err(|_| FilterParseError::ExpectedPort)?;

        return Ok(FilterPredicate::Port {
            protocol,
            field,
            port,
        });
    }

    let field = match first {
        "ip.src" => EndpointField::Source,
        "ip.dst" => EndpointField::Destination,
        "ip.addr" => EndpointField::Either,
        _ => return Err(FilterParseError::ExpectedProtocol),
    };

    if words.next() != Some("==") {
        return Err(FilterParseError::ExpectedEquals);
    }

    let word = words.next().ok_or(FilterParseError::ExpectedIpv4Address)?;

    let address = word
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| FilterParseError::ExpectedIpv4Address)?;

    Ok(FilterPredicate::Ipv4Address {
        field,
        address: address.octets(),
    })
}

pub fn parse_display_filter(text: &str) -> Result<Vec<FilterPredicate>, FilterParseError> {
    let mut words = text.split_whitespace();
    let mut predicates = Vec::new();

    let Some(first) = words.next() else {
        return Ok(predicates);
    };

    predicates.push(parse_predicate(first, &mut words)?);

    while let Some(word) = words.next() {
        if word != "and" {
            return Err(FilterParseError::ExpectedAnd);
        }

        let next_word = words.next().ok_or(FilterParseError::ExpectedProtocol)?;
        predicates.push(parse_predicate(next_word, &mut words)?);
    }

    Ok(predicates)
}

pub fn matches_protocol(facts: Option<&PacketFacts>, predicate: ProtocolPredicate) -> bool {
    let Some(facts) = facts else {
        return false;
    };

    match predicate {
        ProtocolPredicate::Eth => true,
        ProtocolPredicate::Tcp => facts.protocol == PacketProtocol::Tcp,
        ProtocolPredicate::Arp => facts.protocol == PacketProtocol::Arp,
        ProtocolPredicate::Ip => matches!(
            facts.protocol,
            PacketProtocol::Ipv4
                | PacketProtocol::Tcp
                | PacketProtocol::Udp
                | PacketProtocol::Icmpv4
        ),
        ProtocolPredicate::Icmp => facts.protocol == PacketProtocol::Icmpv4,
        ProtocolPredicate::Udp => facts.protocol == PacketProtocol::Udp,
    }
}

fn matches_ipv4_address(
    facts: Option<&PacketFacts>,
    field: EndpointField,
    address: [u8; 4],
) -> bool {
    if !matches_protocol(facts, ProtocolPredicate::Ip) {
        return false;
    }

    let Some(PacketEndpoints::Ipv4 {
        source,
        destination,
    }) = facts.map(|facts| &facts.endpoints)
    else {
        return false;
    };

    match field {
        EndpointField::Source => *source == address,
        EndpointField::Destination => *destination == address,
        EndpointField::Either => *destination == address || *source == address,
    }
}

pub fn matches_transport_port(
    facts: Option<&PacketFacts>,
    protocol: PortProtocol,
    field: EndpointField,
    port: u16,
) -> bool {
    let Some(facts) = facts else {
        return false;
    };

    let expected_protocol = match protocol {
        PortProtocol::Tcp => PacketProtocol::Tcp,
        PortProtocol::Udp => PacketProtocol::Udp,
    };

    if facts.protocol != expected_protocol {
        return false;
    }

    let Some(ports) = facts.ports.as_ref() else {
        return false;
    };

    match field {
        EndpointField::Source => ports.source == port,
        EndpointField::Destination => ports.destination == port,
        EndpointField::Either => ports.source == port || ports.destination == port,
    }
}

pub fn matching_packet_indices(
    packet_facts: &[Option<PacketFacts>],
    predicates: &[FilterPredicate],
) -> Vec<usize> {
    let mut indices = Vec::new();

    for (index, facts) in packet_facts.iter().enumerate() {
        if predicates.iter().copied().all(|predicate| match predicate {
            FilterPredicate::Protocol(protocol) => matches_protocol(facts.as_ref(), protocol),
            FilterPredicate::Ipv4Address { field, address } => {
                matches_ipv4_address(facts.as_ref(), field, address)
            }
            FilterPredicate::Port {
                protocol,
                field,
                port,
            } => matches_transport_port(facts.as_ref(), protocol, field, port),
        }) {
            indices.push(index);
        }
    }

    indices
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_filter_matches_tcp_but_not_arp() {
        use crate::PacketEndpoints;

        let tcp = PacketFacts {
            protocol: PacketProtocol::Tcp,
            endpoints: PacketEndpoints::Ipv4 {
                source: [192, 0, 2, 1],
                destination: [192, 0, 2, 2],
            },
            ports: Some(crate::TransportPorts {
                source: 4000,
                destination: 443,
            }),
            icmp_echo: None,
            arp: None,
            ipv4_fragment_offset_bytes: None,
        };

        assert!(matches_protocol(Some(&tcp), ProtocolPredicate::Ip));

        let arp = PacketFacts {
            protocol: PacketProtocol::Arp,
            endpoints: PacketEndpoints::Ipv4 {
                source: [192, 0, 2, 1],
                destination: [192, 0, 2, 2],
            },
            ports: None,
            icmp_echo: None,
            arp: None,
            ipv4_fragment_offset_bytes: None,
        };

        assert!(!matches_protocol(Some(&arp), ProtocolPredicate::Ip));

        let address = [192, 0, 2, 2];

        assert!(matches_ipv4_address(
            Some(&tcp),
            EndpointField::Either,
            address,
        ));
        assert!(!matches_ipv4_address(
            Some(&arp),
            EndpointField::Either,
            address,
        ));

        let packets = [None, Some(tcp), Some(arp)];
        assert_eq!(
            matching_packet_indices(
                &packets,
                &[FilterPredicate::Protocol(ProtocolPredicate::Ip)]
            ),
            vec![1],
        );

        let tcp_port_filter = parse_display_filter("tcp.port == 443").expect(
            "valid TCP port
            filter",
        );
        assert_eq!(matching_packet_indices(&packets, &tcp_port_filter), vec![1]);

        let udp_port_filter = parse_display_filter("udp.port == 443").expect(
            "valid UDP port
            filter",
        );
        assert!(matching_packet_indices(&packets, &udp_port_filter).is_empty());

        let address_filter =
            parse_display_filter("ip.addr == 192.0.2.2").expect("valid IPv4 address filter");

        assert_eq!(matching_packet_indices(&packets, &address_filter), vec![1]);

        let matches = matching_packet_indices(
            &packets,
            &[
                FilterPredicate::Protocol(ProtocolPredicate::Ip),
                FilterPredicate::Protocol(ProtocolPredicate::Arp),
            ],
        );
        assert!(matches.is_empty());
    }

    #[test]
    fn parses_protocol_filters_and_rejects_invalid_syntax() {
        let predicates = parse_display_filter("udp and ip").expect("valid conjunction");
        assert!(matches!(
            predicates.as_slice(),
            [
                FilterPredicate::Protocol(ProtocolPredicate::Udp),
                FilterPredicate::Protocol(ProtocolPredicate::Ip),
            ]
        ));
        assert!(matches!(
            parse_display_filter("udp and"),
            Err(FilterParseError::ExpectedProtocol)
        ));

        let predicates = parse_display_filter(" tcp ").expect("valid protocol with whitespace");
        assert!(matches!(
            predicates.as_slice(),
            [FilterPredicate::Protocol(ProtocolPredicate::Tcp)]
        ));

        assert!(matches!(
            parse_display_filter("tcpnonsense"),
            Err(FilterParseError::ExpectedProtocol)
        ));
    }

    #[test]
    fn suggested_filter_names_produce_valid_chips() {
        for &name in FILTER_NAMES {
            let condition = if name.starts_with("ip.") {
                format!("{name} == 192.0.2.1")
            } else if name.contains('.') {
                format!("{name} == 80")
            } else {
                name.to_owned()
            };

            let predicates = parse_display_filter(&condition).unwrap_or_else(|error| {
                panic!("Suggestion {name:?} produced {condition:?}: {error:?}")
            });

            assert_eq!(predicates.len(), 1, "{condition:?} must make one chip");
        }
    }
}
