use crate::{
    packet_time::TimeDisplayPrecision,
    theme,
    window::{OpenCapture, SetTimeDisplayPrecision, ToggleHeaderMenu},
};
use gpui::{Action, Anchor, Div, Pixels, Stateful, anchored, deferred, div, prelude::*, px, rgb};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderMenu {
    File,
    View,
    TimeDisplayFormat,
}

fn menu_surface(id: &'static str, width: Pixels) -> Stateful<Div> {
    div()
        .id(id)
        .occlude()
        .w(width)
        .p_1()
        .rounded_lg()
        .shadow_lg()
        .border_1()
        .border_color(rgb(theme::BORDER))
        .bg(rgb(theme::MENU_BACKGROUND))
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
        .px_1()
        .py_0p5()
        .rounded_md()
        .hover(|style| style.bg(rgb(theme::BUTTON_HOVER)))
        .child(label)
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
    menu_surface("view-menu", px(220.0)).child(
        div()
            .id("time-display-format-trigger")
            .relative()
            .flex()
            .items_center()
            .justify_between()
            .px_2()
            .py_1()
            .rounded_md()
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

    menu_surface("time-display-format-menu", px(248.0))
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
                div()
                    .id(id)
                    .flex()
                    .items_center()
                    .gap_1()
                    .px_2()
                    .py_1()
                    .rounded_md()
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
    menu_surface("file-menu", px(200.0)).child(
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
