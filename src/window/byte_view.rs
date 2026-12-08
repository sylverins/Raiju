use super::Workspace;
use gpui::{Context, UniformList, div, prelude::*, px, rgb, uniform_list};
use std::ops::Range;

impl Workspace {
    pub(super) fn render_packet_bytes(&self, cx: &mut Context<Self>) -> UniformList {
        let byte_line_count = self
            .selected_bytes()
            .map_or(0, |bytes| bytes.len().div_ceil(16));

        uniform_list(
            "packet-bytes",
            byte_line_count,
            cx.processor(|this, range: std::ops::Range<usize>, _window, _cx| {
                let mut items = Vec::new();

                if let Some(bytes) = this.selected_bytes() {
                    for line_index in range {
                        let start = line_index * 16;
                        let end = (start + 16).min(bytes.len());
                        let text = format_byte_line(start, &bytes[start..end]);
                        let highlights = this
                            .hovered_byte_range
                            .as_ref()
                            .or(this.pinned_byte_range.as_ref())
                            .and_then(|range| {
                                let [hex, ascii] = byte_line_highlight_ranges(start..end, range)?;
                                let background = if this.pinned_byte_range.as_ref() == Some(range) {
                                    crate::theme::SELECTION_BACKGROUND
                                } else {
                                    crate::theme::FIELD_PREVIEW_BACKGROUND
                                };
                                let style = gpui::HighlightStyle {
                                    background_color: Some(rgb(background).into()),
                                    ..Default::default()
                                };

                                Some([(hex, style), (ascii, style)])
                            });
                        items.push(
                            div()
                                .id(line_index)
                                .h(px(24.0))
                                .text_sm()
                                .font_family("Noto Sans Mono")
                                .whitespace_nowrap()
                                .child(
                                    gpui::StyledText::new(text)
                                        .with_highlights(highlights.into_iter().flatten()),
                                ),
                        )
                    }
                }
                items
            }),
        )
        .with_horizontal_sizing_behavior(gpui::ListHorizontalSizingBehavior::Unconstrained)
        .track_scroll(&self.packet_bytes_scroll)
        .flex_1()
        .min_w_0()
    }
}

fn format_byte_line(offset: usize, bytes: &[u8]) -> String {
    let mut hex = String::new();

    for (index, &byte) in bytes.iter().enumerate() {
        if index > 0 {
            hex.push(' ');
        }
        hex.push_str(&format!("{byte:02X}"));
    }

    let mut ascii = String::new();

    for &byte in bytes {
        if (0x20..=0x7E).contains(&byte) {
            ascii.push(char::from(byte));
        } else {
            ascii.push('.');
        }
    }

    format!("{offset:08X}  {hex:<47}  |{ascii}|")
}

fn byte_line_highlight_ranges(
    line: Range<usize>,
    field: &Range<usize>,
) -> Option<[Range<usize>; 2]> {
    let start = line.start;
    let first = field.start.max(start);
    let past_last = field.end.min(line.end);

    if first >= past_last {
        return None;
    }

    let prefix_len = format!("{start:08x}  ").len();
    let from = prefix_len + (first - start) * 3;
    let to = prefix_len + (past_last - start) * 3 - 1;

    let ascii_start = prefix_len + 47 + 3;
    let ascii_from = ascii_start + (first - start);
    let ascii_to = ascii_start + (past_last - start);

    Some([from..to, ascii_from..ascii_to])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_partial_line_with_nonprintable_byte() {
        let line = format_byte_line(16, &[0x41, 0x00, 0x7E]);
        let expected = format!("00000010  41 00 7E{}  |A.~|", " ".repeat(39));
        assert_eq!(line, expected)
    }

    #[test]
    fn clips_highlight_across_a_partial_last_line() {
        let field = 14..18;

        assert_eq!(
            byte_line_highlight_ranges(0..16, &field),
            Some([52..57, 74..76])
        );
        assert_eq!(
            byte_line_highlight_ranges(16..17, &field),
            Some([10..12, 60..61])
        );
    }
}
