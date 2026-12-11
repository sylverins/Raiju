use crate::window::{CancelCaptureLoad, TogglePacketBytes, TogglePacketDetails};
use gpui::{
    Action, BoxShadow, Context, Corners, Pixels, Role, SharedString, Window, div, prelude::*, px,
    rgb,
};

pub(crate) struct PacketPaneControls {
    pub has_selection: bool,
    pub bytes_visible: bool,
    pub details_visible: bool,
}

pub(crate) fn render_status_bar(
    filename: String,
    packet_count_label: Option<String>,
    incomplete_reason: Option<String>,
    status: SharedString,
    can_cancel_loading: bool,
    pane_controls: Option<PacketPaneControls>,
    inner_radii: Corners<Pixels>,
) -> impl IntoElement {
    div()
        .p_1()
        .flex_shrink_0()
        .text_xs()
        .bg(rgb(crate::theme::BACKGROUND))
        .border_color(rgb(crate::theme::BORDER))
        .border_t(px(1.0))
        .rounded_bl(inner_radii.bottom_left)
        .rounded_br(inner_radii.bottom_right)
        .flex()
        .items_center()
        .gap_2()
        .child(
            div()
                .min_w_0()
                .max_w(gpui::relative(0.35))
                .truncate()
                .child(filename),
        )
        .children(packet_count_label.map(|label| {
            div()
                .flex()
                .items_center()
                .gap_2()
                .flex_shrink_0()
                .child(separator())
                .child(label)
        }))
        .children(incomplete_reason.map(|reason| div().child(reason)))
        .when(status.is_empty() && pane_controls.is_some(), |bar| {
            bar.child(div().flex_1())
        })
        .when(!status.is_empty(), |footer| {
            footer.child(div().flex_1().min_w_0().text_right().child(status))
        })
        .when(can_cancel_loading, |footer| {
            footer.child(
                div()
                    .id("cancel-loading")
                    .flex_shrink_0()
                    .px_2()
                    .py_1()
                    .bg(rgb(0x303030))
                    .child("Cancel Loading")
                    .on_click(|_, window, cx| {
                        window.dispatch_action(Box::new(CancelCaptureLoad), cx);
                    }),
            )
        })
        .children(pane_controls.map(|panes| {
            div()
                .flex()
                .items_center()
                .gap_1()
                .flex_shrink_0()
                .child(pane_button(
                    "toggle-packet-bytes",
                    include_bytes!("../assets/icons/layout-bottombar.svg"),
                    if panes.bytes_visible {
                        "Hide Packet Bytes"
                    } else {
                        "Show Packet Bytes"
                    },
                    panes.bytes_visible,
                    panes.has_selection,
                    TogglePacketBytes,
                ))
                .child(pane_button(
                    "toggle-packet-details",
                    include_bytes!("../assets/icons/layout-sidebar-right.svg"),
                    if panes.details_visible {
                        "Hide Packet Details"
                    } else {
                        "Show Packet Details"
                    },
                    panes.details_visible,
                    panes.has_selection,
                    TogglePacketDetails,
                ))
        }))
}

fn separator() -> impl IntoElement {
    div().w_px().h_4().flex_shrink_0().bg(rgb(0x505050))
}

fn pane_button(
    id: &'static str,
    icon: &'static [u8],
    label: &'static str,
    active: bool,
    enabled: bool,
    action: impl Action,
) -> impl IntoElement {
    let label = if enabled {
        label
    } else {
        "Select a packet first"
    };

    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label)
        .flex()
        .items_center()
        .justify_center()
        .size(px(22.0))
        .rounded_sm()
        .when(!enabled, |button| button.opacity(0.45))
        .child(
            gpui::svg()
                .data(icon)
                .size(px(14.0))
                .text_color(rgb(if active && enabled {
                    crate::theme::INPUT_FOCUS_BORDER
                } else {
                    crate::theme::TEXT
                })),
        )
        .tooltip(move |_, cx| cx.new(|_| PaneTooltip(label)).into())
        .when(enabled, |button| {
            button
                .cursor_pointer()
                .hover(|style| style.bg(rgb(crate::theme::BUTTON_HOVER)))
                .on_click(move |_, window, cx| {
                    window.dispatch_action(action.boxed_clone(), cx);
                })
        })
}

struct PaneTooltip(&'static str);

impl Render for PaneTooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div().pl_2().pt_2p5().child(
            div()
                .px_2()
                .py_1()
                .rounded_lg()
                .border_1()
                .border_color(rgb(crate::theme::BORDER))
                .bg(rgb(crate::theme::MENU_BACKGROUND))
                .shadow(vec![
                    BoxShadow::new(px(0.0), px(2.0), gpui::hsla(0.0, 0.0, 0.0, 0.12))
                        .blur_radius(px(3.0)),
                    BoxShadow::new(px(0.0), px(1.0), gpui::hsla(0.0, 0.0, 0.0, 0.06)),
                ])
                .text_color(rgb(crate::theme::TEXT))
                .text_sm()
                .child(div().max_w_72().child(self.0)),
        )
    }
}
