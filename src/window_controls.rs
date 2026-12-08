use gpui::{MouseButton, div, prelude::*, rgb};

pub(crate) fn render_window_controls(is_maximized: bool) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .on_mouse_down(MouseButton::Left, |_, _, cx| {
            cx.stop_propagation();
        })
        .child(
            div()
                .id("minimize_window")
                .p_1()
                .child("−")
                .hover(|style| style.bg(rgb(0x404040)))
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    window.minimize_window();
                }),
        )
        .child(
            div()
                .id("zoom_window")
                .p_1()
                .child(if is_maximized { "❐" } else { "□" })
                .hover(|style| style.bg(rgb(0x404040)))
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    window.zoom_window();
                }),
        )
        .child(
            div()
                .id("remove_window")
                .p_1()
                .child("×")
                .hover(|style| style.bg(rgb(0x404040)))
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    window.remove_window();
                }),
        )
}
