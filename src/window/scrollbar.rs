use super::{ResizePreview, Workspace};
use gpui::{Bounds, Context, Div, MouseButton, Pixels, div, prelude::*, px, rgb, size};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ScrollbarTarget {
    PacketTable,
    PacketBytes,
    PacketDetails,
    PacketTableVertical,
    PacketBytesVertical,
    PacketDetailsVertical,
}

impl ScrollbarTarget {
    fn axis(self) -> ScrollbarAxis {
        match self {
            Self::PacketBytesVertical | Self::PacketDetailsVertical | Self::PacketTableVertical => {
                ScrollbarAxis::Vertical
            }
            _ => ScrollbarAxis::Horizontal,
        }
    }
}

const SCROLLBAR_THICKNESS: f32 = 14.0;

#[derive(Clone, Copy)]
enum ScrollbarAxis {
    Horizontal,
    Vertical,
}

impl ScrollbarAxis {
    fn coordinate(self, point: gpui::Point<Pixels>) -> Pixels {
        match self {
            Self::Horizontal => point.x,
            Self::Vertical => point.y,
        }
    }

    fn length(self, bounds: Bounds<Pixels>) -> Pixels {
        match self {
            Self::Horizontal => bounds.size.width,
            Self::Vertical => bounds.size.height,
        }
    }

    fn with_coordinate(self, point: gpui::Point<Pixels>, value: Pixels) -> gpui::Point<Pixels> {
        match self {
            Self::Horizontal => gpui::point(value, point.y),
            Self::Vertical => gpui::point(point.x, value),
        }
    }

    fn track_length(self, viewport: Bounds<Pixels>) -> Pixels {
        match self {
            Self::Horizontal => self.length(viewport),
            Self::Vertical => self.length(viewport) + px(SCROLLBAR_THICKNESS),
        }
    }
}

impl Workspace {
    pub(super) fn render_scrollable_pane(
        &self,
        viewport: impl IntoElement,
        horizontal: ScrollbarTarget,
        vertical: ScrollbarTarget,
        vertical_top_inset: Pixels,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .child(viewport)
                    .child(self.render_scrollbar(horizontal, cx)),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .w(px(SCROLLBAR_THICKNESS))
                    .flex_shrink_0()
                    .min_h_0()
                    .when(vertical_top_inset > px(0.0), |rail| {
                        rail.child(
                            div()
                                .h(vertical_top_inset)
                                .flex_shrink_0()
                                .bg(rgb(crate::theme::SCROLLBAR_TRACK)),
                        )
                    })
                    .child(self.render_scrollbar(vertical, cx)),
            )
    }

    fn scroll_handle_for(&self, target: ScrollbarTarget) -> gpui::ScrollHandle {
        match target {
            ScrollbarTarget::PacketTable => self.packet_table_scroll.clone(),
            ScrollbarTarget::PacketBytes | ScrollbarTarget::PacketBytesVertical => {
                self.packet_bytes_scroll.0.borrow().base_handle.clone()
            }

            ScrollbarTarget::PacketDetails | ScrollbarTarget::PacketDetailsVertical => {
                self.packet_details_scroll.clone()
            }
            ScrollbarTarget::PacketTableVertical => {
                self.packet_list_scroll.0.borrow().base_handle.clone()
            }
        }
    }

    fn scrollbar_thumb_length(
        track_length: Pixels,
        viewport_length: Pixels,
        max_scroll: Pixels,
    ) -> Pixels {
        let visible_fraction = viewport_length / (viewport_length + max_scroll);
        (track_length * visible_fraction)
            .max(px(24.0))
            .min(track_length)
    }

    fn scroll_to_track_position(
        &self,
        target: ScrollbarTarget,
        pointer: Pixels,
        grab_offset: Pixels,
        cx: &mut Context<Self>,
    ) {
        let axis = target.axis();
        let handle = self.scroll_handle_for(target);
        let track = handle.bounds();
        let track_length = axis.track_length(track);
        let max_scroll = axis.coordinate(handle.max_offset());

        if max_scroll <= px(0.0) || track_length <= px(0.0) {
            return;
        }

        let thumb_length =
            Self::scrollbar_thumb_length(track_length, axis.length(track), max_scroll);
        let travel = track_length - thumb_length;
        if travel <= px(0.0) {
            return;
        }

        let thumb_start = pointer - axis.coordinate(track.origin) - grab_offset;
        let fraction = (thumb_start / travel).clamp(0.0, 1.0);
        handle.set_offset(axis.with_coordinate(handle.offset(), -max_scroll * fraction));
        cx.notify();
    }

    fn press_scrollbar(
        &mut self,
        target: ScrollbarTarget,
        pointer: Pixels,
        cx: &mut Context<Self>,
    ) {
        self.scrollbar_thumb_grab = None;

        let axis = target.axis();
        let handle = self.scroll_handle_for(target);
        let track = handle.bounds();
        let length = axis.track_length(track);
        let max_scroll = axis.coordinate(handle.max_offset());

        if max_scroll <= px(0.0) || length <= px(0.0) {
            return;
        }

        let thumb_length = Self::scrollbar_thumb_length(length, axis.length(track), max_scroll);
        let travel = length - thumb_length;
        if travel <= px(0.0) {
            return;
        }

        let pointer_in_track = pointer - axis.coordinate(track.origin);
        let fraction = (-axis.coordinate(handle.offset()) / max_scroll).clamp(0.0, 1.0);
        let grab_offset = pointer_in_track - travel * fraction;

        if grab_offset >= px(0.0) && grab_offset <= thumb_length {
            self.scrollbar_thumb_grab = Some(grab_offset);
            return;
        }

        self.scroll_to_track_position(target, pointer, thumb_length * 0.5, cx);
        let fraction = (-axis.coordinate(handle.offset()) / max_scroll).clamp(0.0, 1.0);
        self.scrollbar_thumb_grab =
            Some((pointer_in_track - travel * fraction).clamp(px(0.0), thumb_length));
    }

    fn render_scrollbar(
        &self,
        target: ScrollbarTarget,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let handle = self.scroll_handle_for(target);
        let axis = target.axis();
        let thumb_color = if self.hovered_scrollbar == Some(target) {
            crate::theme::SCROLLBAR_THUMB_HOVER
        } else {
            crate::theme::SCROLLBAR_THUMB
        };

        div()
            .id(match target {
                ScrollbarTarget::PacketTable => "packet-table-scrollbar",
                ScrollbarTarget::PacketBytes => "packet-bytes-scrollbar",
                ScrollbarTarget::PacketDetails => "packet-details-scrollbar",
                ScrollbarTarget::PacketTableVertical => "packet-table-scrollbar-y",
                ScrollbarTarget::PacketBytesVertical => "packet-bytes-scrollbar-y",
                ScrollbarTarget::PacketDetailsVertical => "packet-details-scrollbar-y",
            })
            .when(matches!(axis, ScrollbarAxis::Horizontal), |bar| {
                bar.w_full().h(px(SCROLLBAR_THICKNESS))
            })
            .when(matches!(axis, ScrollbarAxis::Vertical), |bar| {
                bar.w(px(SCROLLBAR_THICKNESS)).flex_1().min_h_0()
            })
            .flex_shrink_0()
            .on_hover(cx.listener(move |this, hovered: &bool, _, cx| {
                if *hovered {
                    this.hovered_scrollbar = Some(target);
                } else if this.hovered_scrollbar == Some(target) {
                    this.hovered_scrollbar = None;
                }
                cx.notify();
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                    this.press_scrollbar(target, axis.coordinate(event.position), cx);
                }),
            )
            .on_drag(target, |_, _, _, cx| cx.new(|_| ResizePreview))
            .on_drag_move(cx.listener(
                move |this, event: &gpui::DragMoveEvent<ScrollbarTarget>, _, cx| {
                    if *event.drag(cx) != target {
                        return;
                    }
                    if let Some(grab_offset) = this.scrollbar_thumb_grab {
                        this.scroll_to_track_position(
                            target,
                            axis.coordinate(event.event.position),
                            grab_offset,
                            cx,
                        );
                    }
                },
            ))
            .child(
                gpui::canvas(
                    |_, _, _| {},
                    move |bounds, _, window, _| {
                        let max_scroll = axis.coordinate(handle.max_offset());
                        let length = axis.length(bounds);
                        if max_scroll <= px(0.0) || length <= px(0.0) {
                            return;
                        }
                        let thumb_length = Self::scrollbar_thumb_length(
                            length,
                            axis.length(handle.bounds()),
                            max_scroll,
                        );
                        let fraction =
                            (-axis.coordinate(handle.offset()) / max_scroll).clamp(0.0, 1.0);
                        let start =
                            axis.coordinate(bounds.origin) + (length - thumb_length) * fraction;
                        let thumb = match axis {
                            ScrollbarAxis::Horizontal => Bounds::new(
                                gpui::point(start, bounds.top()),
                                size(thumb_length, bounds.size.height),
                            ),
                            ScrollbarAxis::Vertical => Bounds::new(
                                gpui::point(bounds.left(), start),
                                size(bounds.size.width, thumb_length),
                            ),
                        };

                        window.paint_quad(gpui::fill(bounds, rgb(crate::theme::SCROLLBAR_TRACK)));
                        window.paint_quad(gpui::fill(thumb, rgb(thumb_color)));
                    },
                )
                .size_full(),
            )
    }
}
