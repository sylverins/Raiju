use gpui::{App, ClickEvent, ElementId, Window, div, prelude::*, px, rgb};

pub(crate) fn collapsible_section<E: IntoElement>(
    id: impl Into<ElementId>,
    title: &str,
    open: bool,
    on_toggle: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    body: impl FnOnce() -> E,
) -> impl IntoElement {
    let chevron: &[u8] = if open {
        include_bytes!("../assets/icons/chevron-down.svg")
    } else {
        include_bytes!("../assets/icons/chevron-right.svg")
    };

    div()
        .flex()
        .flex_col()
        .child(
            div()
                .id(id)
                .cursor_pointer()
                .flex()
                .items_center()
                .gap_1()
                .child(
                    gpui::svg()
                        .data(chevron)
                        .w(px(12.0))
                        .h(px(12.0))
                        .flex_shrink_0()
                        .text_color(rgb(crate::theme::MUTED_TEXT)),
                )
                .child(title.to_owned())
                .on_click(on_toggle),
        )
        .when(open, |section| {
            section.child(div().pl(px(16.0)).child(body()))
        })
}
