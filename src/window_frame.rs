use gpui::{CursorStyle, MouseButton, ResizeEdge, div, prelude::*, px};

pub(crate) const DECORATION_MARGIN: f32 = 10.0;
pub(crate) const BORDER_WIDTH: f32 = 1.0;
pub(crate) const CORNER_RADIUS: f32 = 10.0;

pub(crate) fn render_resize_handle(edge: ResizeEdge) -> impl IntoElement {
    let thickness = px(DECORATION_MARGIN);

    let cursor = match edge {
        ResizeEdge::Left | ResizeEdge::Right => CursorStyle::ResizeLeftRight,
        ResizeEdge::Top | ResizeEdge::Bottom => CursorStyle::ResizeUpDown,
        ResizeEdge::TopLeft | ResizeEdge::BottomRight => CursorStyle::ResizeUpLeftDownRight,
        ResizeEdge::TopRight | ResizeEdge::BottomLeft => CursorStyle::ResizeUpRightDownLeft,
    };

    let handle = div()
        .id(format!("resize-{edge:?}"))
        .absolute()
        .cursor(cursor)
        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
            cx.stop_propagation();
            window.start_window_resize(edge);
        });

    match edge {
        ResizeEdge::Top => handle.top_0().left(thickness).right(thickness).h(thickness),

        ResizeEdge::Bottom => handle
            .bottom_0()
            .left(thickness)
            .right(thickness)
            .h(thickness),

        ResizeEdge::Left => handle
            .top(thickness)
            .left_0()
            .bottom(thickness)
            .w(thickness),

        ResizeEdge::Right => handle
            .top(thickness)
            .right_0()
            .bottom(thickness)
            .w(thickness),

        ResizeEdge::TopLeft => handle.top_0().left_0().w(thickness).h(thickness),

        ResizeEdge::TopRight => handle.top_0().right_0().w(thickness).h(thickness),

        ResizeEdge::BottomLeft => handle.bottom_0().left_0().w(thickness).h(thickness),

        ResizeEdge::BottomRight => handle.bottom_0().right_0().w(thickness).h(thickness),
    }
}
