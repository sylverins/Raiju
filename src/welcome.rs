use crate::{theme, window::OpenCapture};
use gpui::{div, prelude::*, px, rgb};

pub(crate) fn render_welcome() -> impl IntoElement {
    div()
        .flex_1()
        .flex()
        .flex_col()
        .items_center()
        .gap_2()
        .child(div().h(gpui::relative(0.25)).flex_shrink_0())
        .child(
            div()
                .flex()
                .flex_col()
                .font_family("Adwaita Mono")
                .text_size(px(11.0))
                .line_height(px(12.0))
                .text_color(rgb(theme::MUTED_TEXT))
                .whitespace_nowrap()
                .children(
                    include_str!("../assets/welcome-art.txt")
                        .lines()
                        .map(|line| div().child(line)),
                ),
        )
        .child(
            div()
                .id("welcome-open-capture")
                .flex()
                .items_center()
                .justify_between()
                .w(px(360.0))
                .px_2()
                .py_1()
                .cursor_pointer()
                .rounded_md()
                .hover(|style| style.bg(rgb(theme::BUTTON_HOVER)))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            gpui::svg()
                                .data(include_bytes!("../assets/icons/folder-open.svg"))
                                .w(px(16.0))
                                .h(px(16.0))
                                .text_color(rgb(theme::MUTED_TEXT)),
                        )
                        .child("Open Capture..."),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(theme::MUTED_TEXT))
                        .child("Ctrl+O"),
                )
                .on_click(|_, window, cx| {
                    window.dispatch_action(Box::new(OpenCapture), cx);
                }),
        )
}
