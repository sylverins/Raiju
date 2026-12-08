use std::{cell::Cell, rc::Rc};

use gpui::{Anchor, Corners, MouseButton, Pixels, anchored, deferred, div, prelude::*, px, rgb};

use crate::window::ToggleFileMenu;

pub(crate) fn render_header(
    is_opening: bool,
    file_menu_open: bool,
    is_maximized: bool,
    inner_radii: Corners<Pixels>,
    rem_size: Pixels,
    titlebar_move_pending: Rc<Cell<bool>>,
    has_client_decorations: bool,
) -> impl IntoElement {
    let height = (1.75 * rem_size).max(px(34.0));
    let pending_on_press = Rc::clone(&titlebar_move_pending);
    let pending_on_move = Rc::clone(&titlebar_move_pending);
    let pending_on_release = Rc::clone(&titlebar_move_pending);

    div()
        .id("application-header")
        .flex()
        .h(height)
        .items_center()
        .gap_3()
        .px_3()
        .flex_shrink_0()
        .bg(rgb(crate::theme::BACKGROUND))
        .border_b(px(1.0))
        .border_color(rgb(crate::theme::BORDER))
        .rounded_tl(inner_radii.top_left)
        .rounded_tr(inner_radii.top_right)
        .child(
            div()
                .id("file-menu-trigger")
                .relative()
                .px_1()
                .py_0p5()
                .rounded_md()
                .hover(|style| style.bg(rgb(crate::theme::BUTTON_HOVER)))
                .child("File")
                .when(file_menu_open, |control| {
                    control.bg(rgb(crate::theme::BUTTON_HOVER))
                })
                .on_click(|_, window, cx| {
                    window.dispatch_action(Box::new(ToggleFileMenu), cx);
                })
                .when(file_menu_open, |trigger| {
                    trigger.child(
                        div().absolute().left_0().top(gpui::relative(1.0)).child(
                            deferred(
                                anchored()
                                    .anchor(Anchor::TopLeft)
                                    .snap_to_window_with_margin(px(8.0))
                                    .child(crate::menu::render_file_menu(is_opening)),
                            )
                            .priority(2),
                        ),
                    )
                }),
        )
        .when(has_client_decorations, |header| {
            header
                .child(
                    div()
                        .id("header-drag-region")
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                            pending_on_press.set(true);
                            cx.stop_propagation();
                        })
                        .on_mouse_move(move |event, window, _| {
                            if event.pressed_button == Some(MouseButton::Left)
                                && pending_on_move.replace(false)
                            {
                                window.start_window_move();
                            }
                        })
                        .on_mouse_up(MouseButton::Left, move |_, _, _| {
                            pending_on_release.set(false);
                        })
                        .on_mouse_up_out(MouseButton::Left, move |_, _, _| {
                            titlebar_move_pending.set(false);
                        })
                        .on_click(|event, window, _| {
                            if event.click_count() == 2
                                && window.is_resizable()
                                && !window.is_fullscreen()
                            {
                                window.zoom_window();
                            }
                        }),
                )
                .child(crate::window_controls::render_window_controls(is_maximized))
        })
}
