use super::scrollbar::ScrollbarTarget;
use super::{DetailSection, Workspace, format_mac};
use gpui::{Context, Div, Stateful, div, prelude::*, px};
use raiju_core::{
    ArpParseError, DnsAnswer, DnsHeader, DnsNameData, DnsParseError, DnsQuestion, EthernetFrame,
    EthernetFrameError, EthernetIpv4Arp, Icmpv4Echo, Icmpv4Header, Icmpv4ParseError, Ipv4Header,
    Ipv4ParseError, Ipv6Header, Ipv6ParseError, PacketDiagnostic, PacketRecord, TcpHeader,
    TcpParseError, UdpDatagramStatus, UdpHeader, UdpParseError, parse_dns_txt_rdata,
};

type ParsedDns<'a> = (
    DnsHeader,
    Result<Vec<DnsQuestion>, DnsParseError>,
    Result<Vec<DnsAnswer<'a>>, DnsParseError>,
);

impl Workspace {
    pub(super) fn render_packet_details_pane(
        &self,
        content: Div,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        div()
            .id("packet-details-pane")
            .flex()
            .flex_col()
            .w(self.details_pane_width)
            .max_w(gpui::relative(0.45))
            .flex_shrink_0()
            .min_h_0()
            .overflow_hidden()
            .child(
                self.render_scrollable_pane(
                    div()
                        .id("packet-details-viewport")
                        .flex()
                        .flex_col()
                        .items_start()
                        .flex_1()
                        .min_h_0()
                        .min_w_0()
                        .overflow_scroll()
                        .restrict_scroll_to_axis()
                        .track_scroll(&self.packet_details_scroll)
                        .child(content),
                    ScrollbarTarget::PacketDetails,
                    ScrollbarTarget::PacketDetailsVertical,
                    px(0.0),
                    cx,
                ),
            )
    }

    pub(super) fn render_frame_section(
        &self,
        record: &PacketRecord,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        self.render_detail_section(
            DetailSection::Frame,
            "details-frame",
            "Frame",
            cx,
            |_, _| {
                div()
                    .flex()
                    .flex_col()
                    .child(format!("Capture length: {} bytes", record.bytes.len()))
                    .child(format!("Reported length: {} bytes", record.reported_length))
                    .children(
                        record
                            .diagnostics
                            .iter()
                            .map(|diagnostic| match diagnostic {
                                PacketDiagnostic::ReportedLengthSmallerThanCaptured => {
                                    "Warning: reported length is smaller than capture length"
                                }
                            }),
                    )
            },
        )
    }

    pub(super) fn render_ethernet_section(
        &self,
        result: Result<EthernetFrame, EthernetFrameError>,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        self.render_detail_section(
            DetailSection::Ethernet,
            "details-ethernet",
            "Ethernet",
            cx,
            |this, cx| match result {
                Ok(EthernetFrame { header, vlan, .. }) => div()
                    .flex()
                    .flex_col()
                    .child(this.highlightable_field(
                        "ethernet-destination",
                        format!("Destination: {}", format_mac(header.destination)),
                        0..6,
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "ethernet-source",
                        format!("Source: {}", format_mac(header.source)),
                        6..12,
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "ethernet-type-length",
                        format!("Type/Length: 0x{:04x}", header.type_or_length),
                        12..14,
                        cx,
                    ))
                    .children(vlan.map(|tag| {
                        div()
                            .flex()
                            .flex_col()
                            .child(this.highlightable_field(
                                "ethernet-vlan-id",
                                format!("VLAN ID: {}", tag.id),
                                14..16,
                                cx,
                            ))
                            .child(this.highlightable_field(
                                "ethernet-vlan-inner-type-length",
                                format!("Inner Type/Length: 0x{:04x}", tag.inner_type_or_length),
                                16..18,
                                cx,
                            ))
                    })),
                Err(EthernetFrameError::TruncatedHeader) => {
                    div().child("Ethernet header is incomplete.")
                }
                Err(EthernetFrameError::TruncatedVlanTag) => div().child("VLAN tag is incomplete."),
            },
        )
    }

    pub(super) fn render_arp_section(
        &self,
        arp_start: usize,
        result: Result<EthernetIpv4Arp, ArpParseError>,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        self.render_detail_section(
            DetailSection::Arp,
            "details-arp",
            "ARP",
            cx,
            move |this, cx| match result {
                Ok(arp) => {
                    let label = match arp.operation {
                        1 => "ARP: Request".to_owned(),
                        2 => "ARP: Reply".to_owned(),
                        other => format!("ARP: Operation {other}"),
                    };

                    let sender_ip = std::net::Ipv4Addr::from(arp.sender_ip);
                    let target_ip = std::net::Ipv4Addr::from(arp.target_ip);

                    div()
                        .flex()
                        .flex_col()
                        .child(this.highlightable_field(
                            "arp-operation",
                            label,
                            arp_start + 6..arp_start + 8,
                            cx,
                        ))
                        .child(this.highlightable_field(
                            "arp-sender-mac",
                            format!("Sender MAC: {}", format_mac(arp.sender_mac)),
                            arp_start + 8..arp_start + 14,
                            cx,
                        ))
                        .child(this.highlightable_field(
                            "arp-sender-ip",
                            format!("Sender IPv4: {sender_ip}"),
                            arp_start + 14..arp_start + 18,
                            cx,
                        ))
                        .child(this.highlightable_field(
                            "arp-target-mac",
                            format!("Target MAC: {}", format_mac(arp.target_mac)),
                            arp_start + 18..arp_start + 24,
                            cx,
                        ))
                        .child(this.highlightable_field(
                            "arp-target-ip",
                            format!("Target IPv4: {target_ip}"),
                            arp_start + 24..arp_start + 28,
                            cx,
                        ))
                }
                Err(ArpParseError::Truncated) => div().child("ARP: Incomplete message"),
                Err(ArpParseError::UnsupportedAddressFormat) => {
                    div().child("ARP: Unsupported address format")
                }
            },
        )
    }

    pub(super) fn render_ipv4_section(
        &self,
        ipv4_start: usize,
        result: Result<Ipv4Header, Ipv4ParseError>,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        self.render_detail_section(
            DetailSection::Ipv4,
            "details-ipv4",
            "IPv4",
            cx,
            move |this, cx| match result {
                Ok(ipv4) => {
                    let source = std::net::Ipv4Addr::from(ipv4.source);
                    let destination = std::net::Ipv4Addr::from(ipv4.destination);

                    div()
                        .flex()
                        .flex_col()
                        .child(this.highlightable_field(
                            "ipv4-source",
                            format!("Source IPv4: {source}"),
                            ipv4_start + 12..ipv4_start + 16,
                            cx,
                        ))
                        .child(this.highlightable_field(
                            "ipv4-destination",
                            format!("Destination IPv4: {destination}"),
                            ipv4_start + 16..ipv4_start + 20,
                            cx,
                        ))
                        .child(this.highlightable_field(
                            "ipv4-header-length",
                            format!("Header Length: {} bytes", ipv4.header_len),
                            ipv4_start..ipv4_start + 1,
                            cx,
                        ))
                        .child(this.highlightable_field(
                            "ipv4-total-length",
                            format!("Total Length: {} bytes", ipv4.total_len),
                            ipv4_start + 2..ipv4_start + 4,
                            cx,
                        ))
                        .child(this.highlightable_field(
                            "ipv4-fragment-offset",
                            format!("Fragment Offset: {} bytes", ipv4.fragment_offset * 8),
                            ipv4_start + 6..ipv4_start + 8,
                            cx,
                        ))
                        .child(this.highlightable_field(
                            "ipv4-fragment-flags",
                            format!(
                                "Fragment Flags: DF={}, MF={}",
                                ipv4.dont_fragment, ipv4.more_fragments
                            ),
                            ipv4_start + 6..ipv4_start + 7,
                            cx,
                        ))
                        .child(this.highlightable_field(
                            "ipv4-protocol",
                            format!("Protocol: {}", ipv4.protocol),
                            ipv4_start + 9..ipv4_start + 10,
                            cx,
                        ))
                }
                Err(Ipv4ParseError::Truncated) => div().child("IPv4: Incomplete header"),
                Err(_) => div().child("IPv4: Invalid header"),
            },
        )
    }

    pub(super) fn render_ipv6_section(
        &self,
        ipv6_start: usize,
        result: Result<Ipv6Header, Ipv6ParseError>,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        self.render_detail_section(
            DetailSection::Ipv6,
            "details-ipv6",
            "IPv6",
            cx,
            move |this, cx| match result {
                Ok(ipv6) => div()
                    .flex()
                    .flex_col()
                    .child(this.highlightable_field(
                        "ipv6-source",
                        format!("Source IPv6: {}", ipv6.source),
                        ipv6_start + 8..ipv6_start + 24,
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "ipv6-destination",
                        format!("Destination IPv6: {}", ipv6.destination),
                        ipv6_start + 24..ipv6_start + 40,
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "ipv6-payload-length",
                        format!("Payload Length: {}", ipv6.payload_len),
                        ipv6_start + 4..ipv6_start + 6,
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "ipv6-next-header",
                        format!("Next Header: {}", ipv6.next_header),
                        ipv6_start + 6..ipv6_start + 7,
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "ipv6-hop-limit",
                        format!("Hop Limit: {}", ipv6.hop_limit),
                        ipv6_start + 7..ipv6_start + 8,
                        cx,
                    )),
                Err(Ipv6ParseError::Truncated) => div().child("IPv6: Incomplete header"),
                Err(_) => div().child("IPv6: Invalid header"),
            },
        )
    }

    pub(super) fn render_udp_section(
        &self,
        udp_start: usize,
        result: Result<(UdpHeader, UdpDatagramStatus, Option<ParsedDns<'_>>), UdpParseError>,
        cx: &Context<Self>,
    ) -> Div {
        match result {
            Ok((udp, status, dns)) => div()
                .flex()
                .flex_col()
                .child(self.render_detail_section(
                    DetailSection::Udp,
                    "details-udp",
                    "UDP",
                    cx,
                    |this, cx| {
                        div()
                            .flex()
                            .flex_col()
                            .children(match status {
                                UdpDatagramStatus::Complete => None,
                                UdpDatagramStatus::Truncated => Some("Payload not fully captured"),
                                UdpDatagramStatus::ExceedsIpv4Payload => {
                                    Some("Length exceeds IPv4 payload")
                                }
                            })
                            .child(this.highlightable_field(
                                "udp-source-port",
                                format!("Source Port: {}", udp.source_port),
                                udp_start..udp_start + 2,
                                cx,
                            ))
                            .child(this.highlightable_field(
                                "udp-destination-port",
                                format!("Destination Port: {}", udp.destination_port),
                                (udp_start + 2)..(udp_start + 4),
                                cx,
                            ))
                            .child(this.highlightable_field(
                                "udp-length",
                                format!("Length: {}", udp.length),
                                (udp_start + 4)..(udp_start + 6),
                                cx,
                            ))
                            .child(this.highlightable_field(
                                "udp-checksum",
                                format!("Checksum: 0x{:04X}", udp.checksum),
                                (udp_start + 6)..(udp_start + 8),
                                cx,
                            ))
                    },
                ))
                .children(dns.map(|(header, questions, answers)| {
                    self.render_dns_section(udp_start + 8, header, questions, answers, cx)
                })),
            Err(UdpParseError::Truncated) => div().child("UDP: Incomplete header"),
            Err(UdpParseError::InvalidLength) => div().child("UDP: Invalid length"),
        }
    }

    pub(super) fn render_icmpv4_section(
        &self,
        icmp_start: usize,
        result: Result<Icmpv4Header, Icmpv4ParseError>,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        self.render_detail_section(
            DetailSection::Icmpv4,
            "details-icmpv4",
            "ICMPv4",
            cx,
            move |this, cx| match result {
                Ok(icmp) => div()
                    .flex()
                    .flex_col()
                    .child(this.highlightable_field(
                        "icmpv4-type",
                        format!("Type: {}", icmp.message_type),
                        icmp_start..icmp_start + 1,
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "icmpv4-code",
                        format!("Code: {}", icmp.code),
                        (icmp_start + 1)..(icmp_start + 2),
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "icmpv4-checksum",
                        format!("Checksum: 0x{:04X}", icmp.checksum),
                        (icmp_start + 2)..(icmp_start + 4),
                        cx,
                    ))
                    .children(match icmp.echo {
                        Icmpv4Echo::NotEcho => None,
                        Icmpv4Echo::Truncated => {
                            Some(div().child("ICMPv4: Incomplete Echo header"))
                        }
                        Icmpv4Echo::Complete {
                            identifier,
                            sequence,
                        } => {
                            let rows = div()
                                .flex()
                                .flex_col()
                                .child(this.highlightable_field(
                                    "icmpv4-identifier",
                                    format!("Identifier: {}", identifier),
                                    (icmp_start + 4)..(icmp_start + 6),
                                    cx,
                                ))
                                .child(this.highlightable_field(
                                    "icmpv4-sequence",
                                    format!("Sequence: {}", sequence),
                                    (icmp_start + 6)..(icmp_start + 8),
                                    cx,
                                ));
                            Some(rows)
                        }
                    }),
                Err(Icmpv4ParseError::Truncated) => div().child("ICMP: Incomplete header"),
            },
        )
    }

    pub(super) fn render_tcp_section(
        &self,
        tcp_start: usize,
        result: Result<TcpHeader, TcpParseError>,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        self.render_detail_section(
            DetailSection::Tcp,
            "details-tcp",
            "TCP",
            cx,
            move |this, cx| match result {
                Ok(tcp) => div()
                    .flex()
                    .flex_col()
                    .child(this.highlightable_field(
                        "tcp-source-port",
                        format!("Source Port: {}", tcp.source_port),
                        tcp_start..(tcp_start + 2),
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "tcp-destination-port",
                        format!("Destination Port: {}", tcp.destination_port),
                        (tcp_start + 2)..(tcp_start + 4),
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "tcp-sequence-number",
                        format!("Sequence Number: {}", tcp.sequence_number),
                        (tcp_start + 4)..(tcp_start + 8),
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "tcp-acknowledgment-number",
                        format!("Acknowledgment Number: {}", tcp.acknowledgment_number),
                        (tcp_start + 8)..(tcp_start + 12),
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "tcp-header-length",
                        format!("Header Length: {}", tcp.header_len),
                        (tcp_start + 12)..(tcp_start + 13),
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "tcp-flags",
                        format!("Flags: 0x{:02X}", tcp.flags),
                        (tcp_start + 13)..(tcp_start + 14),
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "tcp-window",
                        format!("Window: {}", tcp.window),
                        (tcp_start + 14)..(tcp_start + 16),
                        cx,
                    ))
                    .child(this.highlightable_field(
                        "tcp-checksum",
                        format!("Checksum: 0x{:04X}", tcp.checksum),
                        (tcp_start + 16)..(tcp_start + 18),
                        cx,
                    )),
                Err(TcpParseError::Truncated) => div().child("TCP: Incomplete header"),
                Err(TcpParseError::InvalidHeaderLength) => {
                    div().child("TCP: Invalid header length")
                }
            },
        )
    }

    fn render_dns_section(
        &self,
        dns_start: usize,
        header: DnsHeader,
        questions: Result<Vec<DnsQuestion>, DnsParseError>,
        answers: Result<Vec<DnsAnswer<'_>>, DnsParseError>,
        cx: &Context<Self>,
    ) -> impl IntoElement {
        self.render_detail_section(
            DetailSection::Dns,
            "details-dns",
            "Domain Name System",
            cx,
            move |this, cx| {
                div()
                    .flex()
                    .flex_col()
                    .child(if header.is_response() {
                        "DNS Response"
                    } else {
                        "DNS Query"
                    })
                    .child(this.highlightable_field(
                        "dns-transaction-id",
                        format!("Transaction ID 0x{:04x}", header.transaction_id),
                        dns_start..dns_start + 2,
                        cx,
                    ))
                    .children(header.is_response().then(|| {
                        let code = header.response_code();
                        let name = match code {
                            0 => Some("NOERROR"),
                            1 => Some("FORMERR"),
                            2 => Some("SERVFAIL"),
                            3 => Some("NXDOMAIN"),
                            4 => Some("NOTIMP"),
                            5 => Some("REFUSED"),
                            _ => None,
                        };
                        let label = match name {
                            Some(name) => format!("Response code: {name} ({code})"),
                            None => format!("Response code: {code}"),
                        };
                        this.highlightable_field(
                            "dns-response-code",
                            label,
                            dns_start + 2..dns_start + 4,
                            cx,
                        )
                    }))
                    .when(header.question_count > 0, |view| {
                        let title = format!("Questions ({})", header.question_count);
                        view.child(this.render_detail_section(
                            DetailSection::DnsQuestions,
                            "details-dns-questions",
                            &title,
                            cx,
                            |_, _| match questions {
                                Ok(questions) => div().flex().flex_col().children(
                                    questions.into_iter().map(|question| {
                                        format!(
                                            "{} — Type: {} - Class: {}",
                                            format_dns_name(&question.labels),
                                            question.qtype,
                                            question.qclass,
                                        )
                                    }),
                                ),
                                Err(_) => div().child("DNS questions could not be decoded"),
                            },
                        ))
                    })
                    .children(match answers {
                        Ok(answers) if !answers.is_empty() => {
                            Some(this.render_dns_answers(answers, cx))
                        }
                        Ok(_) => None,
                        Err(_) => Some(div().child("DNS answers could not be decoded")),
                    })
            },
        )
    }

    fn render_dns_answers(
        &self,
        answers: Vec<raiju_core::DnsAnswer<'_>>,
        cx: &Context<Self>,
    ) -> gpui::Div {
        let title = format!("Answers ({})", answers.len());
        div().child(self.render_detail_section(
            DetailSection::DnsAnswers,
            "details-dns-answers",
            &title,
            cx,
            move |this, cx| {
                div()
                    .flex()
                    .flex_col()
                    .children(answers.into_iter().enumerate().map(|(index, answer)| {
                        let title = format!("{}. {}", index + 1, format_dns_name(&answer.labels),);

                        div().child(this.render_detail_section(
                            DetailSection::DnsAnswer(index),
                            ("dns-answer", index),
                            &title,
                            cx,
                            move |_, _| render_dns_answer_body(&answer),
                        ))
                    }))
            },
        ))
    }
}

fn render_dns_answer_body(answer: &DnsAnswer<'_>) -> Div {
    div()
        .flex()
        .flex_col()
        .child(format!(
            "Type: {} - Class: {} - TTL: {} s",
            answer.record_type, answer.class, answer.ttl
        ))
        .when(answer.record_type == 16, |view| {
            match parse_dns_txt_rdata(answer.rdata) {
                Ok(strings) => view.children(
                    strings
                        .into_iter()
                        .enumerate()
                        .map(|(index, text)| format!("TXT {}: {}", index + 1, text.escape_ascii())),
                ),
                Err(_) => view.child("TXT data could not be decoded"),
            }
        })
        .children(match &answer.name_data {
            Ok(Some(DnsNameData::Target(labels))) => {
                let label = if answer.record_type == 2 {
                    "Name server"
                } else {
                    "Target"
                };
                Some(div().child(format!("{label}: {}", format_dns_name(labels))))
            }
            Ok(Some(DnsNameData::MailExchange {
                preference,
                exchange,
            })) => Some(
                div()
                    .flex()
                    .flex_col()
                    .child(format!("Preference: {preference}"))
                    .child(format!("Mail exchange: {}", format_dns_name(exchange))),
            ),
            Ok(None) => None,
            Err(DnsParseError::InvalidMxData) => Some(div().child("MX data could not be decoded")),
            Err(_) => Some(div().child("Target name could not be decoded")),
        })
        .children(match answer.ip_address() {
            Ok(Some(address)) => Some(div().child(format!("Address: {address}"))),
            Ok(None) => None,
            Err(_) => Some(div().child("Address data has the wrong length")),
        })
}

fn format_dns_name(labels: &[Vec<u8>]) -> String {
    if labels.is_empty() {
        return ".".to_owned();
    }

    let mut name = String::new();
    for (index, label) in labels.iter().enumerate() {
        if index > 0 {
            name.push('.');
        }

        for &byte in label {
            if (0x21..=0x7e).contains(&byte) && !matches!(byte, b'.' | b'\\') {
                name.push(char::from(byte));
            } else {
                name.push_str(&format!("\\{byte:03}"));
            }
        }
    }

    name
}
