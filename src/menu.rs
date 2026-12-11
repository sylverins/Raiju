use crate::{
    packet_time::TimeDisplayPrecision,
    theme,
    window::{OpenCapture, SetTimeDisplayPrecision, ToggleHeaderMenu},
};
use gpui::{Action, Anchor, Div, Stateful, anchored, deferred, div, prelude::*, px, rgb};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderMenu {
    File,
    View,
    TimeDisplayFormat,
}

fn menu_surface(id: &'static str) -> Stateful<Div> {
    div()
        .id(id)
        .occlude()
        .min_w(px(202.0))
        .p_1()
        .text_sm()
        .line_height(gpui::relative(1.618))
        .whitespace_nowrap()
        .rounded_lg()
        .shadow_lg()
        .border_1()
        .border_color(rgb(theme::BORDER))
        .bg(rgb(theme::MENU_BACKGROUND))
}

fn menu_row(id: &'static str) -> Stateful<Div> {
    div().id(id).flex().items_center().px_1p5().rounded_sm()
}

pub(crate) fn render_menu_trigger(
    id: &'static str,
    label: &'static str,
    open: bool,
    action: impl Action,
    popup: impl IntoElement,
) -> impl IntoElement {
    div()
        .id(id)
        .relative()
        .flex()
        .items_center()
        .h(gpui::rems(1.375))
        .px_1()
        .rounded_sm()
        .hover(|style| style.bg(rgb(theme::BUTTON_HOVER)))
        .child(div().text_xs().child(label))
        .when(open, |trigger| trigger.bg(rgb(theme::BUTTON_HOVER)))
        .on_click(move |_, window, cx| {
            cx.stop_propagation();
            window.dispatch_action(action.boxed_clone(), cx);
        })
        .when(open, |trigger| {
            trigger.child(
                div().absolute().left_0().top(gpui::relative(1.0)).child(
                    deferred(
                        anchored()
                            .anchor(Anchor::TopLeft)
                            .snap_to_window_with_margin(px(8.0))
                            .child(popup),
                    )
                    .priority(2),
                ),
            )
        })
}

pub(crate) fn render_view_menu(
    time_format_open: bool,
    precision: TimeDisplayPrecision,
) -> impl IntoElement {
    menu_surface("view-menu").child(
        menu_row("time-display-format-trigger")
            .relative()
            .justify_between()
            .gap_4()
            .hover(|style| style.bg(rgb(theme::BUTTON_HOVER)))
            .child("Time Display Format")
            .child("›")
            .on_click(|_, window, cx| {
                cx.stop_propagation();
                window.dispatch_action(
                    Box::new(ToggleHeaderMenu(HeaderMenu::TimeDisplayFormat)),
                    cx,
                );
            })
            .when(time_format_open, |row| {
                row.child(
                    div().absolute().left(gpui::relative(1.0)).top_0().child(
                        deferred(
                            anchored()
                                .anchor(Anchor::TopLeft)
                                .snap_to_window_with_margin(px(8.0))
                                .child(render_time_display_menu(precision)),
                        )
                        .priority(3),
                    ),
                )
            }),
    )
}

fn render_time_display_menu(active: TimeDisplayPrecision) -> impl IntoElement {
    use TimeDisplayPrecision::{Automatic, Microseconds, Nanoseconds};

    menu_surface("time-display-format-menu")
        .child(
            div()
                .px_2()
                .py_1()
                .text_xs()
                .text_color(rgb(theme::MUTED_TEXT))
                .child("Seconds Since First Captured Packet"),
        )
        .children(
            [
                ("time-auto", "Automatic (capture precision)", Automatic),
                ("time-micros", "Microseconds", Microseconds),
                ("time-nanos", "Nanoseconds", Nanoseconds),
            ]
            .into_iter()
            .map(|(id, label, precision)| {
                let checkmark = if active == precision { "✓" } else { "" };
                menu_row(id)
                    .gap_1()
                    .hover(|style| style.bg(rgb(theme::BUTTON_HOVER)))
                    .child(div().w(px(16.0)).child(checkmark))
                    .child(label)
                    .on_click(move |_, window, cx| {
                        cx.stop_propagation();

                        window.dispatch_action(Box::new(SetTimeDisplayPrecision(precision)), cx);
                    })
            }),
        )
}

pub(crate) fn render_file_menu(is_opening: bool) -> impl IntoElement {
    menu_surface("file-menu").child(
        menu_row("file-menu-open-capture")
            .justify_between()
            .gap_4()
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
