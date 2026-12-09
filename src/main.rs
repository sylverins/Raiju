use gpui::{
    App, Bounds, KeyBinding, WindowBackgroundAppearance, WindowBounds, WindowDecorations,
    WindowOptions, prelude::*, px, size,
};
use gpui_platform::application;
use window::{ApplyDisplayFilter, CloseFileMenu, OpenCapture, ToggleFileMenu, Workspace};

mod collapsible;
mod filter_input;
mod header;
mod menu;
mod packet_time;
mod theme;
mod welcome;
mod window;
mod window_controls;
mod window_frame;

fn main() {
    application().run(|cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1100.0), px(700.0)), cx);

        cx.bind_keys([
            KeyBinding::new("ctrl-o", OpenCapture, Some("Workspace")),
            KeyBinding::new("alt-f", ToggleFileMenu, Some("Workspace")),
            KeyBinding::new("escape", CloseFileMenu, Some("Workspace && FileMenu")),
            KeyBinding::new("enter", OpenCapture, Some("Workspace && FileMenu")),
            KeyBinding::new(
                "backspace",
                filter_input::FilterBackspace,
                Some("FilterInput"),
            ),
            KeyBinding::new("delete", filter_input::FilterDelete, Some("FilterInput")),
            KeyBinding::new(
                "tab",
                filter_input::FilterAcceptSuggestion,
                Some("FilterInput"),
            ),
            KeyBinding::new(
                "escape",
                filter_input::FilterDismissSuggestions,
                Some("(Workspace && !FileMenu) > FilterInput"),
            ),
            KeyBinding::new(
                "up",
                filter_input::FilterPreviousSuggestion,
                Some("FilterInput"),
            ),
            KeyBinding::new(
                "down",
                filter_input::FilterNextSuggestion,
                Some("FilterInput"),
            ),
            KeyBinding::new(
                "enter",
                ApplyDisplayFilter,
                Some("(Workspace && !FileMenu) > FilterInput"),
            ),
            KeyBinding::new("ctrl-v", filter_input::FilterPaste, Some("FilterInput")),
            KeyBinding::new("ctrl-c", filter_input::FilterCopy, Some("FilterInput")),
            KeyBinding::new("ctrl-x", filter_input::FilterCut, Some("FilterInput")),
            KeyBinding::new("ctrl-a", filter_input::FilterSelectAll, Some("FilterInput")),
            KeyBinding::new("left", filter_input::FilterLeft, Some("FilterInput")),
            KeyBinding::new("right", filter_input::FilterRight, Some("FilterInput")),
            KeyBinding::new(
                "shift-left",
                filter_input::FilterSelectLeft,
                Some("FilterInput"),
            ),
            KeyBinding::new(
                "shift-right",
                filter_input::FilterSelectRight,
                Some("FilterInput"),
            ),
            KeyBinding::new("home", filter_input::FilterHome, Some("FilterInput")),
            KeyBinding::new("end", filter_input::FilterEnd, Some("FilterInput")),
        ]);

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
