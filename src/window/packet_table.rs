use super::scrollbar::ScrollbarTarget;
use super::{DetailSection, PacketColumn, ResizePreview, Workspace, format_mac};
use crate::packet_time;
use gpui::{Context, Div, Pixels, Stateful, UniformList, div, prelude::*, px, rgb, uniform_list};
use raiju_core::{IcmpEchoKind, PacketEndpoints, PacketFacts, PacketProtocol};

impl Workspace {
    pub(super) fn render_packet_table(
        &self,
        packet_count: usize,
        rem_size: Pixels,
        cx: &mut Context<Self>,
    ) -> [Div; 2] {
        let table_min_width = self.packet_table_min_width(rem_size);
        let headings = self.render_packet_table_headings(cx);
        let viewport = self.render_packet_table_viewport(packet_count, table_min_width, cx);

        let header = div()
            .w_full()
            .h(px(28.0))
            .flex_shrink_0()
            .overflow_hidden()
            .border_t_1()
            .border_b_1()
            .border_color(rgb(crate::theme::BORDER))
            .child(
                headings
                    .relative()
                    .left(self.packet_table_scroll.offset().x)
                    .w_full()
                    .min_w(table_min_width)
                    .h_full(),
            );

        let body = self.render_scrollable_pane(
            viewport,
            ScrollbarTarget::PacketTable,
            ScrollbarTarget::PacketTableVertical,
            px(0.0),
            cx,
        );

        [header, body]
    }

    fn render_packet_table_headings(&self, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .items_center()
            .flex_shrink_0()
            .px_2()
            .child(self.render_resizable_column_heading(PacketColumn::Number, cx))
            .child(self.render_resizable_column_heading(PacketColumn::Time, cx))
            .child(self.render_resizable_column_heading(PacketColumn::Source, cx))
            .child(self.render_resizable_column_heading(PacketColumn::Destination, cx))
            .child(self.render_resizable_column_heading(PacketColumn::Protocol, cx))
            .child(self.render_resizable_column_heading(PacketColumn::Length, cx))
            .child(div().flex_1().min_w_0().px_2().truncate().child("Summary"))
    }

    fn render_packet_table_viewport(
        &self,
        packet_count: usize,
        table_min_width: Pixels,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let packet_list = self.render_packet_list(packet_count, cx);

        div()
            .id("packet-table-viewport")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .overflow_x_scroll()
            .restrict_scroll_to_axis()
            .track_scroll(&self.packet_table_scroll)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .min_w(table_min_width)
                    .child(packet_list),
            )
    }

    fn packet_table_min_width(&self, rem_size: Pixels) -> Pixels {
        let number_width = self.packet_column_widths.number;
        let time_width = self.packet_column_widths.time;
        let length_width = self.packet_column_widths.length;
        let source_width = self.packet_column_widths.source;
        let destination_width = self.packet_column_widths.destination;
        let protocol_width = self.packet_column_widths.protocol;

        number_width
            + time_width
            + source_width
            + destination_width
            + protocol_width
            + length_width
            + px(160.0)
            + rem_size
    }

    fn render_packet_list(&self, packet_count: usize, cx: &mut Context<Self>) -> UniformList {
        let number_width = self.packet_column_widths.number;
        let time_width = self.packet_column_widths.time;
        let source_width = self.packet_column_widths.source;
        let destination_width = self.packet_column_widths.destination;
        let protocol_width = self.packet_column_widths.protocol;
        let length_width = self.packet_column_widths.length;

        let mut packet_list = uniform_list(
            "packet-list",
            packet_count,
            cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                let mut items = Vec::new();
                let Some(capture) = this.capture.as_ref() else {
                    return Vec::new();
                };
                let Some(first_record) = capture.records.first() else {
                    return items;
                };
                let precision = this
                    .time_display_precision
                    .resolve(capture.metadata.timestamp_precision);
                for row_index in range {
                    let packet_index = match &this.visible_packet_indices {
                        Some(indices) => {
                            let Some(&index) = indices.get(row_index) else {
                                continue;
                            };
                            index
                        }
                        None => row_index,
                    };
                    let Some(record) = capture.records.get(packet_index) else {
                        continue;
                    };
                    let time = packet_time::format_relative_time(
                        &record.timestamp,
                        &first_record.timestamp,
                        &precision,
                    );
                    let facts = capture
                        .packet_facts
                        .get(packet_index)
                        .and_then(Option::as_ref);
                    let summary = format_packet_summary(facts);
                    let protocol = facts
                        .map(|facts| protocol_label(&facts.protocol))
                        .unwrap_or("—");
                    let (source, destination) =
                        format_endpoints(facts.map(|facts| &facts.endpoints));
                    items.push(
                        div()
                            .id(packet_index)
                            .flex()
                            .items_center()
                            .h(px(28.0))
                            .px_2()
                            .child(
                                div()
                                    .w(number_width)
                                    .flex_shrink_0()
                                    .px_2()
                                    .truncate()
                                    .child({ packet_index + 1 }.to_string()),
                            )
                            .child(
                                div()
                                    .w(time_width)
                                    .px_2()
                                    .flex_shrink_0()
                                    .truncate()
                                    .child(time),
                            )
                            .child(
                                div()
                                    .w(source_width)
                                    .px_2()
                                    .flex_shrink_0()
                                    .truncate()
                                    .child(source),
                            )
                            .child(
                                div()
                                    .w(destination_width)
                                    .px_2()
                                    .flex_shrink_0()
                                    .truncate()
                                    .child(destination),
                            )
                            .child(
                                div()
                                    .w(protocol_width)
                                    .px_2()
                                    .flex_shrink_0()
                                    .truncate()
                                    .child(protocol),
                            )
                            .child(
                                div()
                                    .w(length_width)
                                    .px_2()
                                    .flex_shrink_0()
                                    .truncate()
                                    .child(record.reported_length.to_string()),
                            )
                            .child(div().flex_1().min_w_0().px_2().truncate().child(summary))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.selected_packet_index != Some(packet_index) {
                                    this.open_details.retain(|section| {
                                        !matches!(section, DetailSection::DnsAnswer(_))
                                    });
                                }
                                this.selected_packet_index = Some(packet_index);
                                this.pinned_byte_range = None;
                                this.hovered_byte_range = None;
                                cx.notify();
                            }))
                            .bg(if this.selected_packet_index == Some(packet_index) {
                                rgb(crate::theme::SELECTION_BACKGROUND)
                            } else {
                                rgb(crate::theme::BACKGROUND)
                            }),
                    )
                }

                items
            }),
        )
        .track_scroll(&self.packet_list_scroll)
        .flex_1()
        .min_h_0();
        packet_list.style().restrict_scroll_to_axis = Some(true);

        packet_list
    }

    fn render_resizable_column_heading(
        &self,
        column: PacketColumn,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (width, label, id) = match column {
            PacketColumn::Number => (
                self.packet_column_widths.number,
                "No.",
                "resize-number-column",
            ),
            PacketColumn::Time => (
                self.packet_column_widths.time,
                "Time (s)",
                "resize-time-column",
            ),
            PacketColumn::Source => (
                self.packet_column_widths.source,
                "Source",
                "resize-source-column",
            ),
            PacketColumn::Destination => (
                self.packet_column_widths.destination,
                "Destination",
                "resize-destination-column",
            ),
            PacketColumn::Protocol => (
                self.packet_column_widths.protocol,
                "Protocol",
                "resize-protocol-column",
            ),
            PacketColumn::Length => (
                self.packet_column_widths.length,
                "Length",
                "resize-length-column",
            ),
        };

        div()
            .relative()
            .w(width)
            .h_full()
            .flex_shrink_0()
            .flex()
            .items_center()
            .px_2()
            .child(label)
            .child(
                div()
                    .id(id)
                    .absolute()
                    .right_0()
                    .top_0()
                    .bottom_0()
                    .w(px(6.0))
                    .border_r(px(1.0))
                    .border_color(rgb(crate::theme::BORDER))
                    .hover(|style| style.border_color(rgb(crate::theme::MUTED_TEXT)))
                    .cursor_col_resize()
                    .on_drag(column, |_, _, _, cx| cx.new(|_| ResizePreview)),
            )
            .on_drag_move(
                cx.listener(move |this, e: &gpui::DragMoveEvent<PacketColumn>, _, cx| {
                    if *e.drag(cx) != column {
                        return;
                    }

                    let width = (e.event.position.x - e.bounds.left()).clamp(px(72.0), px(480.0));
                    match column {
                        PacketColumn::Number => this.packet_column_widths.number = width,
                        PacketColumn::Time => this.packet_column_widths.time = width,
                        PacketColumn::Source => this.packet_column_widths.source = width,
                        PacketColumn::Destination => this.packet_column_widths.destination = width,
                        PacketColumn::Protocol => this.packet_column_widths.protocol = width,
                        PacketColumn::Length => this.packet_column_widths.length = width,
                    }
                    cx.notify();
                }),
            )
    }
}

pub(super) fn format_endpoints(endpoints: Option<&PacketEndpoints>) -> (String, String) {
    match endpoints {
        Some(PacketEndpoints::Ipv4 {
            source,
            destination,
        }) => (
            std::net::Ipv4Addr::from(*source).to_string(),
            std::net::Ipv4Addr::from(*destination).to_string(),
        ),
        Some(PacketEndpoints::Ethernet {
            source,
            destination,
        }) => (format_mac(*source), format_mac(*destination)),
        Some(PacketEndpoints::Ipv6 {
            source,
            destination,
        }) => (source.to_string(), destination.to_string()),
        None => ("_".to_owned(), "_".to_owned()),
    }
}

pub(super) fn protocol_label(protocol: &PacketProtocol) -> &'static str {
    match protocol {
        PacketProtocol::Ethernet => "Ethernet",
        PacketProtocol::Arp => "ARP",
        PacketProtocol::Ipv4 => "IPv4",
        PacketProtocol::Tcp => "TCP",
        PacketProtocol::Udp => "UDP",
        PacketProtocol::Icmpv4 => "ICMPv4",
        PacketProtocol::Ipv6 => "IPv6",
    }
}

pub(super) fn format_packet_summary(facts: Option<&PacketFacts>) -> String {
    let Some(facts) = facts else {
        return "_".to_owned();
    };

    if let Some(ports) = &facts.ports {
        return format!("{} -> {}", ports.source, ports.destination);
    }

    if let Some(echo) = &facts.icmp_echo {
        let label = match echo.kind {
            IcmpEchoKind::Request => "Echo Request",
            IcmpEchoKind::Reply => "Echo Reply",
        };

        return format!("{label}, id={}, seq={}", echo.identifier, echo.sequence);
    }

    if let (
        Some(arp),
        PacketEndpoints::Ipv4 {
            source,
            destination,
        },
    ) = (&facts.arp, &facts.endpoints)
    {
        let sender_ip = std::net::Ipv4Addr::from(*source);
        let target_ip = std::net::Ipv4Addr::from(*destination);

        return match arp.operation {
            1 => format!("Who has {target_ip}? Tell {sender_ip}"),
            2 => format!("{sender_ip} is at {}", format_mac(arp.sender_mac)),
            operation => format!("Operation {operation}"),
        };
    }

    if let Some(offset_bytes) = facts.ipv4_fragment_offset_bytes {
        return format!("Fragment, offset={offset_bytes} B; payload not decoded");
    }

    "_".to_owned()
}
