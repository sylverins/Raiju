use crate::packet_time::TimeDisplayPrecision;
use crate::window::CloseHeaderMenu;
use crate::{menu::HeaderMenu, window::ToggleHeaderMenu};
use gpui::{Corners, MouseButton, Pixels, div, prelude::*, px, rgb};
use std::{cell::Cell, rc::Rc};

pub(crate) fn header_height(rem_size: Pixels) -> Pixels {
    (1.75 * rem_size).max(px(34.0))
}

pub(crate) fn render_header(
    is_opening: bool,
    header_menu: Option<HeaderMenu>,
    time_display_precision: TimeDisplayPrecision,
    is_maximized: bool,
    inner_radii: Corners<Pixels>,
    rem_size: Pixels,
    titlebar_move_pending: Rc<Cell<bool>>,
    has_client_decorations: bool,
) -> impl IntoElement {
    let height = header_height(rem_size);
    let pending_on_press = Rc::clone(&titlebar_move_pending);
    let pending_on_move = Rc::clone(&titlebar_move_pending);
    let pending_on_release = Rc::clone(&titlebar_move_pending);

    div()
        .id("application-header")
        .flex()
        .h(height)
        .items_center()
        .gap_1()
        .pl_2()
        .pr_3()
        .flex_shrink_0()
        .bg(rgb(crate::theme::BACKGROUND))
        .border_b(px(1.0))
        .border_color(rgb(crate::theme::BORDER))
        .rounded_tl(inner_radii.top_left)
        .rounded_tr(inner_radii.top_right)
        .child(crate::menu::render_menu_trigger(
            "file-menu-trigger",
            "File",
            header_menu == Some(HeaderMenu::File),
            ToggleHeaderMenu(HeaderMenu::File),
            crate::menu::render_file_menu(is_opening),
        ))
        .when(header_menu.is_some(), |header| {
            header.on_click(|_, window, cx| {
                window.dispatch_action(Box::new(CloseHeaderMenu), cx);
            })
        })
        .child(crate::menu::render_menu_trigger(
            "view-menu-trigger",
            "View",
            matches!(
                header_menu,
                Some(HeaderMenu::View | HeaderMenu::TimeDisplayFormat)
            ),
            ToggleHeaderMenu(HeaderMenu::View),
            crate::menu::render_view_menu(
                header_menu == Some(HeaderMenu::TimeDisplayFormat),
                time_display_precision,
            ),
        ))
        .when(has_client_decorations, |header| {
            header
                .child(
                    div()
                        .id("header-drag-region")
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            cx.stop_propagation();
                            if header_menu.is_some() {
                                window.dispatch_action(Box::new(CloseHeaderMenu), cx);
                                return;
                            }
                            pending_on_press.set(true);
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
