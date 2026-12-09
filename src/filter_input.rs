use gpui::{
    Action, Bounds, ClipboardItem, Context, ElementInputHandler, EntityInputHandler, EventEmitter,
    FocusHandle, MouseButton, Pixels, Point, Role, ShapedLine, SharedString, Subscription, Task,
    TextAlign, TextRun, UTF16Selection, Window, actions, canvas, deferred, div, fill, point,
    prelude::*, px, relative, rgb, size,
};
use std::ops::Range;
use std::time::Duration;

actions!(
    filter_input,
    [
        FilterBackspace,
        FilterDelete,
        FilterAcceptSuggestion,
        FilterDismissSuggestions,
        FilterPreviousSuggestion,
        FilterNextSuggestion,
        FilterPaste,
        FilterLeft,
        FilterRight,
        FilterSelectLeft,
        FilterSelectRight,
        FilterHome,
        FilterEnd,
        FilterSelectAll,
        FilterCopy,
        FilterCut,
    ]
);

pub(crate) struct FilterInput {
    draft: String,
    caret: usize,
    anchor: usize,
    focus_handle: FocusHandle,
    painted_line: Option<(ShapedLine, Pixels)>,
    selecting_with_mouse: bool,
    suggestion_index: usize,
    suggestions_dismissed: bool,
    caret_visible: bool,
    caret_blink_task: Option<Task<()>>,
    _focus_subscriptions: [Subscription; 2],
}

pub(crate) struct FilterDraftChanged;

impl EventEmitter<FilterDraftChanged> for FilterInput {}

impl FilterInput {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus_handle = cx.focus_handle();
        let on_focus = cx.on_focus(&focus_handle, window, |this, window, cx| {
            this.restart_caret_blink(window, cx);
            cx.notify();
        });
        let on_blur = cx.on_blur(&focus_handle, window, |this, _, cx| {
            this.caret_blink_task = None;
            this.caret_visible = false;
            cx.notify();
        });

        Self {
            draft: "".into(),
            caret: 0,
            anchor: 0,
            focus_handle: cx.focus_handle(),
            painted_line: None,
            selecting_with_mouse: false,
            suggestion_index: 0,
            suggestions_dismissed: false,
            caret_visible: false,
            caret_blink_task: None,
            _focus_subscriptions: [on_focus, on_blur],
        }
    }

    fn restart_caret_blink(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.caret_blink_task = None;
        self.caret_visible = self.focus_handle.is_focused(window);
        if !self.caret_visible {
            return;
        }

        let executor = cx.background_executor().clone();
        self.caret_blink_task = Some(cx.spawn(async move |input, cx| {
            loop {
                executor.timer(Duration::from_millis(500)).await;
                if input
                    .update(cx, |input, cx| {
                        input.caret_visible = !input.caret_visible;
                        cx.notify();
                    })
                    .is_err()
                {
                    break;
                }
            }
        }))
    }

    pub(crate) fn draft(&self) -> &str {
        &self.draft
    }

    pub(crate) fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let end = self.draft.len();
        self.replace_draft_range(0..end, "", window, cx);
    }

    fn replace_draft_range(
        &mut self,
        range: Range<usize>,
        text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if range.is_empty() && text.is_empty() {
            return;
        }

        let single_line = text.replace("\r\n", " ").replace(['\r', '\n'], " ");
        let insertion_start = range.start;
        self.draft.replace_range(range, &single_line);
        self.painted_line = None;
        self.suggestion_index = 0;
        self.suggestions_dismissed = false;
        self.caret = insertion_start + single_line.len();
        self.anchor = self.caret;
        self.restart_caret_blink(window, cx);
        window.notify_text_input_changed(&self.focus_handle);
        cx.emit(FilterDraftChanged);
        cx.notify();
    }

    fn selection(&self) -> Range<usize> {
        self.anchor.min(self.caret)..self.anchor.max(self.caret)
    }

    fn previous_caret_offset(&self) -> usize {
        self.draft[..self.caret]
            .char_indices()
            .next_back()
            .map_or(0, |(offset, _)| offset)
    }

    fn next_caret_offset(&self) -> usize {
        self.draft[self.caret..]
            .chars()
            .next()
            .map_or(self.caret, |ch| self.caret + ch.len_utf8())
    }

    fn extend_selection(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        if self.caret != offset {
            self.caret = offset;
            self.restart_caret_blink(window, cx);
            window.notify_text_selection_changed(&self.focus_handle);
            cx.notify();
        }
    }

    fn move_caret(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        let selection_changed = self.caret != offset || self.anchor != offset;
        self.caret = offset;
        self.anchor = offset;
        self.restart_caret_blink(window, cx);
        if selection_changed {
            window.notify_text_selection_changed(&self.focus_handle);
        }
        cx.notify();
    }

    fn caret_at_x(&self, x: Pixels) -> Option<usize> {
        if self.draft.is_empty() {
            return None;
        }
        let (line, origin_x) = self.painted_line.as_ref()?;
        Some(line.closest_index_for_x(x - *origin_x))
    }

    fn finish_mouse_selection(
        &mut self,
        _: &gpui::MouseUpEvent,
        _: &mut Window,
        _: &mut Context<Self>,
    ) {
        self.selecting_with_mouse = false;
    }

    fn on_select_all(&mut self, _: &FilterSelectAll, window: &mut Window, cx: &mut Context<Self>) {
        self.anchor = 0;
        self.caret = self.draft.len();
        self.restart_caret_blink(window, cx);
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn on_backspace(&mut self, _: &FilterBackspace, window: &mut Window, cx: &mut Context<Self>) {
        let selection = self.selection();
        if !selection.is_empty() {
            self.replace_draft_range(selection, "", window, cx);
            return;
        }
        let caret = self.caret;
        if let Some((start, _)) = self.draft[..caret].char_indices().next_back() {
            self.replace_draft_range(start..caret, "", window, cx);
        }
    }

    fn on_delete(&mut self, _: &FilterDelete, window: &mut Window, cx: &mut Context<Self>) {
        let selection = self.selection();
        let range = if selection.is_empty() {
            self.caret..self.next_caret_offset()
        } else {
            selection
        };
        self.replace_draft_range(range, "", window, cx);
    }

    fn on_paste(&mut self, _: &FilterPaste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.replace_draft_range(self.selection(), &text, window, cx);
        }
    }

    fn on_copy(&mut self, _: &FilterCopy, _: &mut Window, cx: &mut Context<Self>) {
        let selection = self.selection();
        if !selection.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(self.draft[selection].to_owned()));
        }
    }

    fn on_cut(&mut self, _: &FilterCut, window: &mut Window, cx: &mut Context<Self>) {
        let selection = self.selection();
        if !selection.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.draft[selection.clone()].to_owned(),
            ));
            self.replace_draft_range(selection, "", window, cx);
        }
    }

    fn suggestions(&self, window: &Window) -> Vec<&'static str> {
        if self.suggestions_dismissed {
            return Vec::new();
        }
        let prefix = self.draft.trim_start();
        if self.focus_handle.is_focused(window)
            && self.caret == self.draft.len()
            && self.selection().is_empty()
            && !prefix.chars().any(char::is_whitespace)
        {
            raiju_core::suggest_filter_names(prefix)
        } else {
            Vec::new()
        }
    }

    fn accept_suggestion(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let completion = if name.contains('.') {
            format!("{name} == ")
        } else {
            format!("{name} ")
        };
        window.focus(&self.focus_handle, cx);
        self.replace_draft_range(0..self.draft.len(), &completion, window, cx);
    }

    fn on_dismiss_suggestions(
        &mut self,
        _: &FilterDismissSuggestions,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.suggestions(window).is_empty() {
            cx.propagate();
            return;
        }
        self.suggestions_dismissed = true;
        cx.notify();
    }

    fn move_suggestion(&mut self, forward: bool, window: &Window, cx: &mut Context<Self>) {
        let count = self.suggestions(window).len();
        if count == 0 {
            cx.propagate();
            return;
        }

        self.suggestion_index = if forward {
            (self.suggestion_index + 1) % count
        } else {
            (self.suggestion_index + count - 1) % count
        };
        cx.notify();
    }

    fn on_accept_suggestion(
        &mut self,
        _: &FilterAcceptSuggestion,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(name) = self.suggestions(window).get(self.suggestion_index).copied() {
            self.accept_suggestion(name, window, cx);
        } else {
            cx.propagate();
        }
    }
}

impl Render for FilterInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let is_empty = self.draft.is_empty();
        let label: SharedString = if is_empty {
            "Display filter...".into()
        } else {
            self.draft.clone().into()
        };
        let input = cx.entity();
        let focus_handle = self.focus_handle.clone();
        let caret = self.caret;
        let caret_visible = self.caret_visible;
        let selection = self.selection();
        let line_height = window.line_height();
        let suggestions = self.suggestions(window);
        let text_line = canvas(
            |_, _, _| {},
            move |bounds, _, window, cx| {
                let focused = focus_handle.is_focused(window);
                window.handle_input(
                    &focus_handle,
                    ElementInputHandler::new(bounds, input.clone()),
                    cx,
                );

                let style = window.text_style();
                let run = TextRun {
                    len: label.len(),
                    font: style.font(),
                    color: if is_empty {
                        rgb(0x9a9a9a).into()
                    } else {
                        style.color
                    },
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                let font_size = style.font_size.to_pixels(window.rem_size());
                let line = window
                    .text_system()
                    .shape_line(label, font_size, &[run], None);

                let caret_width = px(1.0);
                let caret_x = line.x_for_index(caret);
                let right_edge = (bounds.size.width - caret_width).max(px(0.0));
                let scroll_x = (caret_x - right_edge).max(px(0.0));
                let origin = point(bounds.left() - scroll_x, bounds.top());

                if focused && !selection.is_empty() {
                    let start = line.x_for_index(selection.start);
                    let end = line.x_for_index(selection.end);
                    window.paint_quad(fill(
                        Bounds::new(
                            point(origin.x + start.min(end), origin.y),
                            size((end - start).abs(), line_height),
                        ),
                        rgb(crate::theme::SELECTION_BACKGROUND),
                    ));
                }

                let _ = line.paint(origin, line_height, TextAlign::Left, None, window, cx);

                if focused && caret_visible {
                    window.paint_quad(fill(
                        Bounds::new(
                            point(origin.x + caret_x, origin.y),
                            size(caret_width, line_height),
                        ),
                        rgb(0xffffff),
                    ));
                }
                input.update(cx, |input, _cx| input.painted_line = Some((line, origin.x)));
            },
        )
        .w_full()
        .h(line_height);

        let input = div()
            .id("display-filter-input")
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .py_1()
            .rounded_md()
            .border_1()
            .border_color(rgb(0x454545))
            .bg(rgb(0x181818))
            .overflow_hidden()
            .key_context("FilterInput")
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(Self::on_backspace))
            .on_action(cx.listener(Self::on_delete))
            .on_action(cx.listener(Self::on_accept_suggestion))
            .on_action(cx.listener(Self::on_dismiss_suggestions))
            .on_action(
                cx.listener(|this, _: &FilterPreviousSuggestion, window, cx| {
                    this.move_suggestion(false, window, cx);
                }),
            )
            .on_action(cx.listener(|this, _: &FilterNextSuggestion, window, cx| {
                this.move_suggestion(true, window, cx);
            }))
            .on_action(cx.listener(Self::on_paste))
            .on_action(cx.listener(Self::on_copy))
            .on_action(cx.listener(Self::on_cut))
            .on_action(cx.listener(Self::on_select_all))
            .on_action(cx.listener(|this, _: &FilterLeft, window, cx| {
                let selection = this.selection();
                let offset = if selection.is_empty() {
                    this.previous_caret_offset()
                } else {
                    selection.start
                };
                this.move_caret(offset, window, cx);
            }))
            .on_action(cx.listener(|this, _: &FilterRight, window, cx| {
                let selection = this.selection();
                let offset = if selection.is_empty() {
                    this.next_caret_offset()
                } else {
                    selection.end
                };
                this.move_caret(offset, window, cx);
            }))
            .on_action(cx.listener(|this, _: &FilterSelectLeft, window, cx| {
                this.extend_selection(this.previous_caret_offset(), window, cx);
            }))
            .on_action(cx.listener(|this, _: &FilterSelectRight, window, cx| {
                this.extend_selection(this.next_caret_offset(), window, cx);
            }))
            .on_action(cx.listener(|this, _: &FilterHome, window, cx| {
                this.move_caret(0, window, cx);
            }))
            .on_action(cx.listener(|this, _: &FilterEnd, window, cx| {
                this.move_caret(this.draft.len(), window, cx);
            }))
            .focus(|style| style.border_color(rgb(crate::theme::INPUT_FOCUS_BORDER)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, event: &gpui::MouseDownEvent, window, cx| {
                            window.focus(&this.focus_handle, cx);

                            let offset = this.caret_at_x(event.position.x);
                            this.move_caret(offset.unwrap_or(this.caret), window, cx);
                            this.selecting_with_mouse = offset.is_some();
                        }),
                    )
                    .on_mouse_move(
                        cx.listener(|this, event: &gpui::MouseMoveEvent, window, cx| {
                            if !this.selecting_with_mouse
                                || event.pressed_button != Some(MouseButton::Left)
                            {
                                return;
                            }
                            if let Some(offset) = this.caret_at_x(event.position.x) {
                                this.extend_selection(offset, window, cx);
                            }
                        }),
                    )
                    .on_mouse_up(MouseButton::Left, cx.listener(Self::finish_mouse_selection))
                    .on_mouse_up_out(MouseButton::Left, cx.listener(Self::finish_mouse_selection))
                    .child(text_line),
            )
            .child(filter_icon_button(
                "filter-clear",
                "×",
                "Clear display filter",
                crate::window::ClearDisplayFilter,
            ))
            .child(filter_icon_button(
                "filter-apply",
                "→",
                "Apply display filter (Enter)",
                crate::window::ApplyDisplayFilter,
            ));

        let has_suggestions = !suggestions.is_empty();
        let menu = div()
            .occlude()
            .w_full()
            .p_1()
            .rounded_lg()
            .shadow_lg()
            .border_1()
            .border_color(rgb(crate::theme::BORDER))
            .bg(rgb(crate::theme::MENU_BACKGROUND))
            .children(suggestions.into_iter().enumerate().map(|(index, name)| {
                div()
                    .id(name)
                    .cursor_pointer()
                    .when(index == self.suggestion_index, |row| {
                        row.bg(rgb(crate::theme::SELECTION_BACKGROUND))
                    })
                    .hover(|style| style.bg(rgb(crate::theme::BUTTON_HOVER)))
                    .px_2()
                    .py_0p5()
                    .text_xs()
                    .rounded_md()
                    .child(name)
                    .on_mouse_down(MouseButton::Left, |_, window, _| {
                        window.prevent_default();
                    })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.accept_suggestion(name, window, cx);
                    }))
            }));

        div()
            .relative()
            .child(input)
            .when(has_suggestions, |wrapper| {
                wrapper.child(
                    div()
                        .absolute()
                        .left_0()
                        .right_0()
                        .top(relative(1.0))
                        .child(deferred(menu).priority(1)),
                )
            })
    }
}

impl EntityInputHandler for FilterInput {
    fn text_for_range(
        &mut self,
        _range: Range<usize>,
        _adjusted_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        None
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let selection = self.selection();
        let start = self.draft[..selection.start].encode_utf16().count();
        let end = self.draft[..selection.end].encode_utf16().count();
        Some(UTF16Selection {
            range: start..end,
            reversed: self.caret < self.anchor,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        None
    }
    fn unmark_text(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {}

    fn replace_and_mark_text_in_range(
        &mut self,
        _range: Option<Range<usize>>,
        _new_text: &str,
        _new_selected_range: Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) {
    }

    fn bounds_for_range(
        &mut self,
        _range_utf16: Range<usize>,
        _element_bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        None
    }

    fn character_index_for_point(
        &mut self,
        _point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        None
    }

    fn replace_text_in_range(
        &mut self,
        _range: Option<Range<usize>>,
        text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.replace_draft_range(self.selection(), text, window, cx);
    }
}

fn filter_icon_button(
    id: &'static str,
    icon: &'static str,
    label: &'static str,
    action: impl Action,
) -> impl IntoElement {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label)
        .flex()
        .items_center()
        .justify_center()
        .w(px(26.0))
        .h(px(26.0))
        .flex_shrink_0()
        .rounded_md()
        .cursor_pointer()
        .hover(|button| button.bg(rgb(0x303030)))
        .child(icon)
        .tooltip(move |_, cx| cx.new(|_| FilterControlTooltip(label)).into())
        .on_click(move |_, window, cx| {
            window.dispatch_action(action.boxed_clone(), cx);
        })
}

struct FilterControlTooltip(&'static str);

impl Render for FilterControlTooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px_2()
            .py_1()
            .rounded_md()
            .bg(rgb(0x303030))
            .text_color(rgb(0xffffff))
            .text_sm()
            .child(self.0)
    }
}
