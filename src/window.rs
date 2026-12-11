use crate::{
    collapsible, filter_input, header, menu::HeaderMenu, packet_time::TimeDisplayPrecision,
    status_bar, welcome, window_frame,
};
use gpui::{
    Context, Corners, Decorations, ElementId, FocusHandle, MouseButton, PathPromptOptions, Pixels,
    ResizeEdge, SharedString, Tiling, Window, actions, deferred, div, prelude::*, px, rgb,
};
use raiju_core::{
    CaptureError, EthernetPayload, FilterPredicate, Ipv4Transport, LoadLimits, LoadStop,
    LoadedCapture, PacketRecord, UdpDatagramStatus, load_capture, matching_packet_indices,
    parse_display_filter, parse_dns_answers, parse_dns_header, parse_dns_questions,
    parse_ethernet_frame, parse_ethernet_payload, parse_ipv4_transport,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::{cell::Cell, fs::File, path::PathBuf, rc::Rc};

mod byte_view;
mod packet_details;
mod packet_table;
mod scrollbar;

use scrollbar::ScrollbarTarget;

actions!(
    raiju,
    [
        OpenCapture,
        CloseHeaderMenu,
        ApplyDisplayFilter,
        ClearDisplayFilter,
        CancelCaptureLoad,
        TogglePacketBytes,
        TogglePacketDetails,
    ]
);

#[derive(Clone, PartialEq, gpui::Action)]
#[action(namespace = raiju, no_json)]
pub(crate) struct ToggleHeaderMenu(pub(crate) HeaderMenu);

#[derive(Clone, PartialEq, gpui::Action)]
#[action(namespace = raiju, no_json)]
pub(crate) struct SetTimeDisplayPrecision(pub(crate) TimeDisplayPrecision);

pub(super) struct Workspace {
    status: SharedString,
    selected_path: Option<PathBuf>,
    capture: Option<LoadedCapture>,
    is_opening: bool,
    selected_packet_index: Option<usize>,
    pinned_byte_range: Option<std::ops::Range<usize>>,
    hovered_byte_range: Option<std::ops::Range<usize>>,
    focus_handle: FocusHandle,
    header_menu: Option<HeaderMenu>,
    byte_pane_height: Pixels,
    details_pane_width: Pixels,
    show_packet_bytes: bool,
    show_packet_details: bool,
    packet_column_widths: PacketColumnWidths,
    time_display_precision: TimeDisplayPrecision,
    titlebar_move_pending: Rc<Cell<bool>>,
    visible_packet_indices: Option<Vec<usize>>,
    filter_error: Option<String>,
    filter_chips: Vec<FilterChip>,
    filter_input: gpui::Entity<filter_input::FilterInput>,
    filter_request_id: u64,
    packet_table_scroll: gpui::ScrollHandle,
    scrollbar_thumb_grab: Option<Pixels>,
    hovered_scrollbar: Option<ScrollbarTarget>,
    packet_list_scroll: gpui::UniformListScrollHandle,
    packet_bytes_scroll: gpui::UniformListScrollHandle,
    packet_details_scroll: gpui::ScrollHandle,
    load_cancel: Option<Arc<AtomicBool>>,
    open_details: std::collections::HashSet<DetailSection>,
}

struct FilterChip {
    label: String,
    predicate: FilterPredicate,
}

struct PacketColumnWidths {
    number: Pixels,
    time: Pixels,
    source: Pixels,
    destination: Pixels,
    protocol: Pixels,
    length: Pixels,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PacketColumn {
    Number,
    Time,
    Source,
    Destination,
    Protocol,
    Length,
}

struct BytePaneDrag;
struct ResizePreview;
struct DetailsPaneDrag;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum DetailSection {
    Frame,
    Ethernet,
    Vlan,
    Arp,
    Ipv4,
    Ipv6,
    Icmpv4,
    Tcp,
    Udp,
    Dns,
    DnsQuestions,
    DnsAnswers,
    DnsAnswer(usize),
}

fn format_mac([a, b, c, d, e, f]: [u8; 6]) -> String {
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

impl Render for ResizePreview {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
    }
}

impl Workspace {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus_handle = cx.focus_handle();
        window.focus(&focus_handle, cx);
        let filter_input = cx.new(|cx| filter_input::FilterInput::new(window, cx));
        cx.subscribe(
            &filter_input,
            |this: &mut Workspace, _, _: &filter_input::FilterDraftChanged, cx| {
                this.filter_error = None;
                cx.notify();
            },
        )
        .detach();

        Self {
            status: "".into(),
            selected_path: None,
            capture: None,
            is_opening: false,
            selected_packet_index: None,
            pinned_byte_range: None,
            hovered_byte_range: None,
            focus_handle,
            header_menu: None,
            byte_pane_height: px(220.0),
            packet_column_widths: PacketColumnWidths {
                number: px(72.0),
                time: px(128.0),
                source: px(160.0),
                destination: px(160.0),
                protocol: px(84.0),
                length: px(96.0),
            },
            time_display_precision: TimeDisplayPrecision::Automatic,
            details_pane_width: px(260.0),
            show_packet_bytes: true,
            show_packet_details: true,
            titlebar_move_pending: Rc::new(Cell::new(false)),
            visible_packet_indices: None,
            filter_error: None,
            filter_chips: Vec::new(),
            filter_input,
            filter_request_id: 0,
            packet_table_scroll: gpui::ScrollHandle::new(),
            scrollbar_thumb_grab: None,
            hovered_scrollbar: None,
            packet_list_scroll: gpui::UniformListScrollHandle::new(),
            packet_bytes_scroll: gpui::UniformListScrollHandle::new(),
            packet_details_scroll: gpui::ScrollHandle::new(),
            load_cancel: None,
            open_details: std::collections::HashSet::new(),
        }
    }

    fn request_open(&mut self, cx: &mut Context<Self>) {
        if self.is_opening {
            return;
        }
        self.is_opening = true;
        cx.notify();
        let picker = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open Capture".into()),
        });
        cx.spawn(async move |view, cx| {
            let result = picker.await;

            let _ = view.update(cx, |this, cx| match result {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.into_iter().next() {
                        this.start_loading(path, cx);
                    } else {
                        this.is_opening = false;
                        cx.notify();
                    }
                }
                Ok(Ok(None)) => {
                    this.is_opening = false;
                    cx.notify();
                }
                Ok(Err(error)) => {
                    this.is_opening = false;
                    this.status = format!("Could not open file picker: {error}").into();
                    cx.notify();
                }
                Err(error) => {
                    this.is_opening = false;
                    this.status = format!("Could not receive file picker response: {error}").into();
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn on_open_capture(&mut self, _: &OpenCapture, _window: &mut Window, cx: &mut Context<Self>) {
        self.header_menu = None;
        cx.notify();
        self.request_open(cx);
    }

    fn on_toggle_header_menu(
        &mut self,
        action: &ToggleHeaderMenu,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        use HeaderMenu::{TimeDisplayFormat, View};

        self.header_menu = match (self.header_menu, action.0) {
            (Some(TimeDisplayFormat), TimeDisplayFormat) => Some(View),
            (Some(TimeDisplayFormat), View) => None,
            (Some(open), target) if open == target => None,
            (_, target) => Some(target),
        };
        cx.notify();
    }

    fn on_close_header_menu(
        &mut self,
        _: &CloseHeaderMenu,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.header_menu = None;
        cx.notify();
    }

    fn on_cancel_capture_load(
        &mut self,
        _: &CancelCaptureLoad,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(cancel) = &self.load_cancel {
            cancel.store(true, Ordering::Relaxed);
            self.status = "Cancelling...".into();
            cx.notify();
        }
    }

    fn start_loading(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.status = "Loading capture...".into();
        cx.notify();
        let cancel = Arc::new(AtomicBool::new(false));
        self.load_cancel = Some(Arc::clone(&cancel));

        let worker_path = path.clone();
        let worker = cx.background_executor().spawn(async move {
            let file = File::open(&worker_path)
                .map_err(|error| format!("Could not open file: {error}"))?;

            load_capture(
                file,
                LoadLimits {
                    max_packets: 100_000,
                    max_captured_bytes: 64 * 1024 * 1024,
                },
                || cancel.load(Ordering::Relaxed),
            )
            .map_err(|error| match error {
                CaptureError::Cancelled => "Loading cancelled.".to_owned(),
                _ => "Could not read the capture header.".to_owned(),
            })
        });
        cx.spawn(async move |view, cx| {
            let result = worker.await;

            let _ = view.update(cx, |this, cx| {
                this.is_opening = false;
                this.load_cancel = None;

                match result {
                    Ok(capture) => {
                        this.status = "".into();
                        this.capture = Some(capture);
                        this.selected_path = Some(path);
                        this.selected_packet_index = None;
                        this.pinned_byte_range = None;
                        this.hovered_byte_range = None;
                        this.visible_packet_indices = None;
                        this.filter_error = None;
                        this.filter_chips.clear();
                        this.filter_request_id = this.filter_request_id.wrapping_add(1);
                    }
                    Err(error) => {
                        this.status = if this.capture.is_some() {
                            format!("{error} The previous capture is still open.").into()
                        } else {
                            error.into()
                        };
                    }
                }

                cx.notify();
            });
        })
        .detach();
    }

    fn highlightable_field(
        &self,
        id: impl Into<ElementId>,
        label: String,
        range: std::ops::Range<usize>,
        cx: &Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let is_selected = self.pinned_byte_range.as_ref() == Some(&range);
        let hover_range = range.clone();

        div()
            .id(id)
            .cursor_pointer()
            .rounded_sm()
            .px_1()
            .when(is_selected, |field| {
                field.bg(rgb(crate::theme::SELECTION_BACKGROUND))
            })
            .when(!is_selected, |field| {
                field.hover(|style| style.bg(rgb(crate::theme::FIELD_PREVIEW_BACKGROUND)))
            })
            .child(label)
            .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                if *hovered {
                    this.hovered_byte_range = Some(hover_range.clone());
                } else if this.hovered_byte_range.as_ref() == Some(&hover_range) {
                    this.hovered_byte_range = None;
                }
                cx.notify();
            }))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.pinned_byte_range = if this.pinned_byte_range.as_ref() == Some(&range) {
                    None
                } else {
                    Some(range.clone())
                };
                cx.notify();
            }))
    }

    fn apply_filter_draft(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let label = self.filter_input.read(cx).draft().trim().to_owned();
        if label.is_empty() {
            return;
        }

        let predicate = match parse_display_filter(&label) {
            Ok(predicates) if predicates.len() == 1 => predicates[0],
            Ok(_) => {
                self.filter_error = Some("Enter one condition per filter chip".into());
                cx.notify();
                return;
            }
            Err(error) => {
                self.filter_error = Some(error.to_string());
                cx.notify();
                return;
            }
        };

        self.filter_chips.push(FilterChip { label, predicate });
        self.filter_input
            .update(cx, |input, cx| input.clear(window, cx));
        self.apply_filter_chips(cx);
    }

    fn apply_filter_chips(&mut self, cx: &mut Context<Self>) {
        let Some(capture) = self.capture.as_ref() else {
            return;
        };

        self.filter_request_id = self.filter_request_id.wrapping_add(1);
        let request_id = self.filter_request_id;

        let predicates: Vec<_> = self
            .filter_chips
            .iter()
            .map(|chip| chip.predicate)
            .collect();

        self.filter_error = None;

        if predicates.is_empty() {
            self.commit_filter_result(None, cx);
            return;
        }

        let packet_facts = capture.packet_facts.clone();
        let worker = cx
            .background_executor()
            .spawn(async move { matching_packet_indices(&packet_facts, &predicates) });

        cx.spawn(async move |view, cx| {
            let indices = worker.await;
            let _ = view.update(cx, |this, cx| {
                if this.filter_request_id == request_id {
                    this.commit_filter_result(Some(indices), cx);
                }
            });
        })
        .detach();

        cx.notify();
    }

    fn commit_filter_result(&mut self, visible: Option<Vec<usize>>, cx: &mut Context<Self>) {
        if let (Some(selected), Some(indices)) = (self.selected_packet_index, visible.as_ref()) {
            if indices.binary_search(&selected).is_err() {
                self.selected_packet_index = None;
                self.pinned_byte_range = None;
                self.hovered_byte_range = None;
            }
        }

        self.visible_packet_indices = visible;
        cx.notify();
    }

    fn selected_record(&self) -> Option<&PacketRecord> {
        let capture = self.capture.as_ref()?;
        let index = self.selected_packet_index?;
        capture.records.get(index)
    }

    fn selected_bytes(&self) -> Option<&[u8]> {
        self.selected_record().map(|record| record.bytes.as_slice())
    }

    fn render_detail_section<E: IntoElement>(
        &self,
        section: DetailSection,
        id: impl Into<gpui::ElementId>,
        title: &str,
        cx: &Context<Self>,
        body: impl FnOnce(&Self, &Context<Self>) -> E,
    ) -> impl IntoElement {
        let open = self.open_details.contains(&section);
        let toggle = cx.listener(move |this, _, _, cx| {
            if !this.open_details.remove(&section) {
                this.open_details.insert(section);
            }
            this.hovered_byte_range = None;
            cx.notify();
        });

        collapsible::collapsible_section(id, title, open, toggle, || body(self, cx))
    }
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let total_packet_count = self
            .capture
            .as_ref()
            .map_or(0, |capture| capture.records.len());
        let packet_count = self
            .visible_packet_indices
            .as_ref()
            .map_or(total_packet_count, Vec::len);
        let selected_bytes = self.selected_bytes();
        let has_selection = selected_bytes.is_some();
        let selected_ethernet = selected_bytes.map(parse_ethernet_frame);
        let ethernet_payload = selected_ethernet.as_ref().and_then(|result| {
            let frame = result.as_ref().ok()?;
            let start = frame.payload_range.start;
            let payload = selected_bytes?.get(frame.payload_range.clone())?;
            Some((start, payload))
        });
        let selected_payload = selected_ethernet.as_ref().and_then(|result| {
            let frame = result.as_ref().ok()?;
            let (_, bytes) = ethernet_payload?;
            parse_ethernet_payload(frame.payload_type_or_length(), bytes)
        });
        let (selected_arp, selected_ipv4, selected_ipv6) = match selected_payload {
            Some(EthernetPayload::Arp(result)) => (Some(result), None, None),
            Some(EthernetPayload::Ipv4(result)) => (None, Some(result), None),
            Some(EthernetPayload::Ipv6(result)) => (None, None, Some(result)),
            None => (None, None, None),
        };
        let (selected_udp, selected_icmpv4, selected_tcp) = selected_ipv4
            .as_ref()
            .and_then(|result| {
                let ipv4 = result.as_ref().ok()?;
                let (ipv4_start, ipv4_bytes) = ethernet_payload?;
                let (range, transport) = parse_ipv4_transport(ipv4, ipv4_bytes)?;
                let start = ipv4_start + range.start;

                Some(match transport {
                    Ipv4Transport::Udp(result) => {
                        let payload = ipv4_bytes.get(range)?;
                        let declared_len = usize::from(ipv4.total_len) - ipv4.header_len;
                        let result = result.map(|udp| {
                            let status = udp.datagram_status(declared_len, payload.len());

                            let dns = if status == UdpDatagramStatus::Complete
                                && (udp.source_port == 53 || udp.destination_port == 53)
                            {
                                udp.complete_payload(payload).and_then(|message| {
                                    let header = parse_dns_header(message).ok()?;
                                    let questions = parse_dns_questions(message);
                                    let answers = if questions.is_ok() && header.answer_count > 0 {
                                        parse_dns_answers(message)
                                    } else {
                                        Ok(Vec::new())
                                    };
                                    Some((header, questions, answers))
                                })
                            } else {
                                None
                            };

                            (udp, status, dns)
                        });
                        (Some((start, result)), None, None)
                    }
                    Ipv4Transport::Icmpv4(result) => (None, Some((start, result)), None),
                    Ipv4Transport::Tcp(result) => (None, None, Some((start, result))),
                })
            })
            .unwrap_or_default();
        let filename = self
            .selected_path
            .as_ref()
            .and_then(|path| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "No capture open".to_string());

        let incomplete_reason = self
            .capture
            .as_ref()
            .and_then(|capture| match &capture.stop {
                LoadStop::Complete => None,
                LoadStop::PacketLimit => Some("Incomplete: packet limit reached".to_owned()),
                LoadStop::ByteLimit => Some("Incomplete: byte limit reached".to_owned()),
                LoadStop::ReadError(_) => {
                    Some("Incomplete: stopped while reading packets.".to_owned())
                }
                LoadStop::Cancelled => Some("Incomplete: loading cancelled".to_owned()),
            });

        let packet_count_label = self.capture.as_ref().map(|capture| {
            let mut label = format!("Packets: {total_packet_count}");

            if !matches!(&capture.stop, LoadStop::Complete) {
                label.push_str(" loaded");
            }

            if self.visible_packet_indices.is_some() {
                label.push_str(&format!(" · Displayed: {packet_count}"));
                if total_packet_count > 0 {
                    let percent = 100.0 * packet_count as f64 / total_packet_count as f64;
                    label.push_str(&format!(" ({percent:.1}%)"));
                }
            }

            label
        });
        let (has_client_decorations, tiling) = match window.window_decorations() {
            Decorations::Client { tiling } => (true, tiling),
            Decorations::Server => (false, Tiling::default()),
        };

        let draw_client_frame = has_client_decorations && !window.is_maximized();

        let radius_for = |first_edge_tiled: bool, second_edge_tiled: bool| {
            if !draw_client_frame || first_edge_tiled || second_edge_tiled {
                px(0.0)
            } else {
                px(window_frame::CORNER_RADIUS)
            }
        };

        let corner_radii = Corners {
            top_left: radius_for(tiling.top, tiling.left),
            top_right: radius_for(tiling.top, tiling.right),
            bottom_left: radius_for(tiling.bottom, tiling.left),
            bottom_right: radius_for(tiling.bottom, tiling.right),
        };

        let border_width = px(window_frame::BORDER_WIDTH);
        let inner_radii = corner_radii.map(|&radius| {
            if radius > border_width {
                radius - border_width
            } else {
                px(0.0)
            }
        });

        let body = div()
            .id("workspace")
            .relative()
            .key_context(match self.header_menu {
                Some(HeaderMenu::File) => "Workspace MenuOpen FileMenu",
                Some(_) => "Workspace MenuOpen",
                None => "Workspace",
            })
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|this, _: &ApplyDisplayFilter, window, cx| {
                this.apply_filter_draft(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ClearDisplayFilter, window, cx| {
                this.filter_input
                    .update(cx, |input, cx| input.clear(window, cx));
                this.filter_chips.clear();
                this.apply_filter_chips(cx);
            }))
            .on_action(cx.listener(Self::on_open_capture))
            .on_action(cx.listener(Self::on_toggle_header_menu))
            .on_action(cx.listener(Self::on_close_header_menu))
            .on_action(
                cx.listener(|this, action: &SetTimeDisplayPrecision, _, cx| {
                    this.time_display_precision = action.0;
                    this.header_menu = None;
                    cx.notify();
                }),
            )
            .on_action(cx.listener(Self::on_cancel_capture_load))
            .on_action(cx.listener(|this, _: &TogglePacketBytes, _, cx| {
                this.show_packet_bytes = !this.show_packet_bytes;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &TogglePacketDetails, _, cx| {
                this.show_packet_details = !this.show_packet_details;
                cx.notify();
            }))
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(crate::theme::BACKGROUND))
            .when(draw_client_frame, |body| {
                let width = px(window_frame::BORDER_WIDTH);

                body.border_color(rgb(0x404040))
                    .rounded_tl(corner_radii.top_left)
                    .rounded_tr(corner_radii.top_right)
                    .rounded_bl(corner_radii.bottom_left)
                    .rounded_br(corner_radii.bottom_right)
                    .when(!tiling.top, |body| body.border_t(width))
                    .when(!tiling.bottom, |body| body.border_b(width))
                    .when(!tiling.left, |body| body.border_l(width))
                    .when(!tiling.right, |body| body.border_r(width))
            })
            .text_color(rgb(crate::theme::TEXT))
            .text_sm()
            .child(header::render_header(
                self.is_opening,
                self.header_menu,
                self.time_display_precision,
                window.is_maximized(),
                inner_radii,
                window.rem_size(),
                Rc::clone(&self.titlebar_move_pending),
                has_client_decorations,
            ))
            .when(self.capture.is_some(), |body| {
                let details_content = div()
                    .flex()
                    .flex_col()
                    .flex_shrink_0()
                    .min_w_full()
                    .whitespace_nowrap()
                    .px_2()
                    .py_1()
                    .children(
                        self.selected_record()
                            .map(|record| self.render_frame_section(record, cx)),
                    )
                    .children(
                        selected_ethernet.map(|result| self.render_ethernet_section(result, cx)),
                    )
                    .children(ethernet_payload.and_then(|(arp_start, _)| {
                        selected_arp.map(|result| self.render_arp_section(arp_start, result, cx))
                    }))
                    .children(ethernet_payload.and_then(|(ipv4_start, _)| {
                        selected_ipv4.map(|result| self.render_ipv4_section(ipv4_start, result, cx))
                    }))
                    .children(ethernet_payload.and_then(|(ipv6_start, _)| {
                        selected_ipv6.map(|result| self.render_ipv6_section(ipv6_start, result, cx))
                    }))
                    .children(
                        selected_udp.map(|(udp_start, result)| {
                            self.render_udp_section(udp_start, result, cx)
                        }),
                    )
                    .children(selected_icmpv4.map(|(icmp_start, result)| {
                        self.render_icmpv4_section(icmp_start, result, cx)
                    }))
                    .children(
                        selected_tcp.map(|(tcp_start, result)| {
                            self.render_tcp_section(tcp_start, result, cx)
                        }),
                    );
                let details = self.render_packet_details_pane(details_content, cx);
                let byte_divider = div()
                    .relative()
                    .w_full()
                    .h(px(1.0))
                    .flex_shrink_0()
                    .bg(rgb(crate::theme::BORDER))
                    .child(
                        div()
                            .id("byte-pane-divider")
                            .absolute()
                            .top(px(-1.5))
                            .left_0()
                            .right_0()
                            .h(px(4.0))
                            .cursor_row_resize()
                            .on_drag(BytePaneDrag, |_, _, _, cx| cx.new(|_| ResizePreview)),
                    );
                let packet_bytes = self.render_packet_bytes(cx);
                let left = div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .on_drag_move(cx.listener(
                        |this, e: &gpui::DragMoveEvent<BytePaneDrag>, _window, cx| {
                            let requested_height = e.bounds.bottom() - e.event.position.y - px(0.5);
                            let max_height = e.bounds.size.height * 0.5;
                            let min_height = px(48.0).min(max_height);

                            this.byte_pane_height = requested_height.clamp(min_height, max_height);
                            cx.notify();
                        },
                    ))
                    .child(div().px_2().py_1().child(self.filter_input.clone()))
                    .when(!self.filter_chips.is_empty(), |pane| {
                        pane.child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_1()
                                .px_2()
                                .pb_1()
                                .children(self.filter_chips.iter().enumerate().map(
                                    |(index, chip)| {
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1()
                                            .px_2()
                                            .py_0p5()
                                            .text_xs()
                                            .rounded_sm()
                                            .bg(rgb(crate::theme::SELECTION_BACKGROUND))
                                            .child(chip.label.clone())
                                            .child(
                                                div()
                                                    .id(("remove-filter-chip", index))
                                                    .cursor_pointer()
                                                    .child("×")
                                                    .on_click(cx.listener(
                                                        move |this, _, _, cx| {
                                                            if index < this.filter_chips.len() {
                                                                this.filter_chips.remove(index);
                                                                this.apply_filter_chips(cx);
                                                            }
                                                        },
                                                    )),
                                            )
                                    },
                                )),
                        )
                    })
                    .children(self.filter_error.as_ref().map(|message| {
                        div()
                            .flex_shrink_0()
                            .px_2()
                            .text_sm()
                            .child(message.clone())
                    }))
                    .children(self.render_packet_table(packet_count, window.rem_size(), cx))
                    .when(has_selection && self.show_packet_bytes, |left| {
                        left.child(byte_divider).child(
                            div()
                                .id("capture-bottom-pane")
                                .flex()
                                .flex_col()
                                .h(self.byte_pane_height)
                                .max_h(gpui::relative(0.5))
                                .flex_shrink_0()
                                .overflow_hidden()
                                .child(self.render_scrollable_pane(
                                    packet_bytes,
                                    ScrollbarTarget::PacketBytes,
                                    ScrollbarTarget::PacketBytesVertical,
                                    px(0.0),
                                    cx,
                                )),
                        )
                    });
                body.child(
                    div()
                        .id("packet-panes")
                        .flex()
                        .flex_1()
                        .min_h_0()
                        .on_drag_move(cx.listener(
                            |this, e: &gpui::DragMoveEvent<DetailsPaneDrag>, _window, cx| {
                                let requested_width =
                                    e.bounds.right() - e.event.position.x - px(0.5);
                                let max_width = e.bounds.size.width * 0.45;
                                let min_width = px(160.0).min(max_width);

                                this.details_pane_width =
                                    requested_width.clamp(min_width, max_width);
                                cx.notify();
                            },
                        ))
                        .child(left)
                        .when(has_selection && self.show_packet_details, |panes| {
                            panes
                                .child(
                                    div()
                                        .relative()
                                        .h_full()
                                        .w(px(1.0))
                                        .flex_shrink_0()
                                        .bg(rgb(crate::theme::BORDER))
                                        .child(
                                            div()
                                                .id("details-pane-divider")
                                                .absolute()
                                                .left(px(-1.5))
                                                .top_0()
                                                .bottom_0()
                                                .w(px(4.0))
                                                .cursor_col_resize()
                                                .on_drag(DetailsPaneDrag, |_, _, _, cx| {
                                                    cx.new(|_| ResizePreview)
                                                }),
                                        ),
                                )
                                .child(details)
                        }),
                )
            })
            .when(self.capture.is_none(), |body| {
                body.child(welcome::render_welcome())
            })
            .child(status_bar::render_status_bar(
                filename,
                packet_count_label,
                incomplete_reason,
                self.status.clone(),
                self.load_cancel.is_some(),
                self.capture
                    .as_ref()
                    .map(|_| status_bar::PacketPaneControls {
                        has_selection,
                        bytes_visible: self.show_packet_bytes,
                        details_visible: self.show_packet_details,
                    }),
                inner_radii,
            ))
            .when(self.header_menu.is_some(), |root| {
                root.child(
                    deferred(
                        div()
                            .id("menu-dismiss-layer")
                            .absolute()
                            .top(header::header_height(window.rem_size()))
                            .left_0()
                            .right_0()
                            .bottom_0()
                            .occlude()
                            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                                cx.stop_propagation();
                                window.dispatch_action(Box::new(CloseHeaderMenu), cx);
                            }),
                    )
                    .priority(1),
                )
            });

        let frame_inset = if draw_client_frame {
            px(window_frame::DECORATION_MARGIN)
        } else {
            px(0.0)
        };

        window.set_client_inset(frame_inset);
        window.set_client_corner_radii(corner_radii);

        div()
            .id("window-frame")
            .relative()
            .size_full()
            .child(body)
            .when(draw_client_frame, |root| {
                root.when(!tiling.top, |root| root.pt(frame_inset))
                    .when(!tiling.bottom, |root| root.pb(frame_inset))
                    .when(!tiling.left, |root| root.pl(frame_inset))
                    .when(!tiling.right, |root| root.pr(frame_inset))
                    .children(
                        [
                            ResizeEdge::Top,
                            ResizeEdge::Bottom,
                            ResizeEdge::Left,
                            ResizeEdge::Right,
                            ResizeEdge::TopLeft,
                            ResizeEdge::TopRight,
                            ResizeEdge::BottomLeft,
                            ResizeEdge::BottomRight,
                        ]
                        .into_iter()
                        .filter(|edge| match edge {
                            ResizeEdge::Top => !tiling.top,
                            ResizeEdge::Bottom => !tiling.bottom,
                            ResizeEdge::Left => !tiling.left,
                            ResizeEdge::Right => !tiling.right,
                            ResizeEdge::TopLeft => !tiling.top && !tiling.left,
                            ResizeEdge::TopRight => !tiling.top && !tiling.right,
                            ResizeEdge::BottomLeft => !tiling.bottom && !tiling.left,
                            ResizeEdge::BottomRight => !tiling.bottom && !tiling.right,
                        })
                        .map(window_frame::render_resize_handle),
                    )
            })
    }
}
