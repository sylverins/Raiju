use crate::{theme, window::OpenCapture};
use gpui::{div, prelude::*, px, rgb};

pub(crate) fn render_file_menu(is_opening: bool) -> impl IntoElement {
    div()
        .id("file-menu")
        .occlude()
        .w(px(200.0))
        .p_1()
        .rounded_lg()
        .shadow_lg()
        .border_1()
        .border_color(rgb(theme::BORDER))
        .bg(rgb(theme::MENU_BACKGROUND))
        .child(
            div()
                .id("file-menu-open-capture")
                .flex()
                .items_center()
                .justify_between()
                .px_2()
                .py_1()
                .rounded_md()
                .opacity(if is_opening { 0.5 } else { 1.0 })
                .when(!is_opening, |control| {
                    control.hover(|style| style.bg(rgb(theme::BUTTON_HOVER)))
                })
                .child("Open…")
                .child(
                    div()
                        .text_color(rgb(theme::MUTED_TEXT))
                        .text_xs()
                        .child("Ctrl+O"),
                )
                .on_click(|_, window, cx| {
                    cx.stop_propagation();
                    window.dispatch_action(Box::new(OpenCapture), cx);
                }),
        )
}
