use gpui::{
    App, Bounds, WindowBackgroundAppearance, WindowBounds, WindowDecorations, WindowOptions,
    prelude::*, px, size,
};
use gpui_platform::application;
use window::Workspace;

mod collapsible;
mod filter_input;
mod header;
mod keymap;
mod menu;
mod packet_time;
mod status_bar;
mod theme;
mod welcome;
mod window;
mod window_controls;
mod window_frame;

fn main() {
    application().run(|cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1100.0), px(700.0)), cx);
        keymap::bind_defaults(cx);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        cx.open_window(
            WindowOptions {
                window_background: WindowBackgroundAppearance::Transparent,
                window_decorations: Some(WindowDecorations::Server),
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(760.0), px(520.0))),
                ..Default::default()
            },
            |window, cx| {
                window.set_window_title("Raiju");
                cx.new(|cx| Workspace::new(window, cx))
            },
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
