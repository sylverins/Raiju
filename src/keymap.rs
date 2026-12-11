use gpui::{App, KeyBinding};

use crate::{
    filter_input,
    window::{ApplyDisplayFilter, CloseHeaderMenu, OpenCapture, ToggleHeaderMenu},
};

pub(crate) fn bind_defaults(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-o", OpenCapture, Some("Workspace")),
        KeyBinding::new(
            "alt-f",
            ToggleHeaderMenu(crate::menu::HeaderMenu::File),
            Some("Workspace"),
        ),
        KeyBinding::new("escape", CloseHeaderMenu, Some("Workspace && MenuOpen")),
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
            Some("(Workspace && !MenuOpen) > FilterInput"),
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
            Some("(Workspace && !MenuOpen) > FilterInput"),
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
}
