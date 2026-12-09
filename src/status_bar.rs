use gpui::{Corners, Pixels, SharedString, div, prelude::*, px, rgb};

use crate::window::CancelCaptureLoad;

pub(crate) fn render_status_bar(
    filename: String,
    packet_count_label: Option<String>,
    incomplete_reason: Option<String>,
    status: SharedString,
    can_cancel_loading: bool,
    inner_radii: Corners<Pixels>,
) -> impl IntoElement {
    div()
        .px_3()
        .py_1()
        .flex_shrink_0()
        .text_sm()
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
                .child(div().w(px(1.0)).h(px(12.0)).bg(rgb(0x505050)))
                .child(label)
        }))
        .children(incomplete_reason.map(|reason| div().child(reason)))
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
}
