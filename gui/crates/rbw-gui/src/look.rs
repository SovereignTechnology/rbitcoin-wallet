//! What our widgets draw alike.

use iced::advanced::{renderer, text};
use iced::{Background, Color, Font, Pixels, Point, Rectangle, Size, alignment};

use crate::words::Style;

/// A text as the renderer shapes it.
pub(crate) type Paragraph = <iced::Renderer as text::Renderer>::Paragraph;

/// The height of a line of a table, a menu or a list.
#[must_use]
pub(crate) fn line_height(style: Style) -> f32 {
    (style.size.0 * 1.6).round()
}

/// Fills an area.
pub(crate) fn fill<R: renderer::Renderer>(renderer: &mut R, bounds: Rectangle, color: Color) {
    let quad = renderer::Quad {
        bounds,
        ..renderer::Quad::default()
    };
    renderer.fill_quad(quad, Background::Color(color));
}

/// Draws the outline of an area, as four lines: the painter blends the middle of a frame like any other area, also when
/// nobody sees it.
pub(crate) fn outline<R: renderer::Renderer>(renderer: &mut R, bounds: Rectangle, color: Color) {
    let Rectangle {
        x,
        y,
        width,
        height,
    } = bounds;
    for (x, y, width, height) in [
        (x, y, width, 1.0),
        (x, y + height - 1.0, width, 1.0),
        (x, y, 1.0, height),
        (x + width - 1.0, y, 1.0, height),
    ] {
        let line = Rectangle {
            x,
            y,
            width,
            height,
        };
        fill(renderer, line, color);
    }
}

/// Draws one of the toolkit's icons, such as a check mark, in the middle of an area.
pub(crate) fn icon<R: text::Renderer<Font = Font>>(
    renderer: &mut R,
    icon: char,
    size: f32,
    area: Rectangle,
    color: Color,
) {
    let text = text::Text {
        content: icon.to_string(),
        bounds: area.size(),
        size: Pixels(size),
        line_height: text::LineHeight::default(),
        font: R::ICON_FONT,
        align_x: text::Alignment::Center,
        align_y: alignment::Vertical::Center,
        shaping: text::Shaping::Basic,
        wrapping: text::Wrapping::None,
    };
    renderer.fill_text(text, area.center(), color, area);
}

/// Where a text of this height begins so that it stands in the middle of a line.
pub(crate) fn middle(line: Rectangle, height: f32) -> f32 {
    (line.y + (line.height - height) / 2.0).round()
}

/// Where something of this length begins in a room: at `at` when it ends within the room, else so that it ends at
/// `other`, and never outside.
pub(crate) fn fit(at: f32, other: f32, length: f32, room: f32) -> f32 {
    let at = if at + length <= room {
        at
    } else {
        other - length
    };
    at.min(room - length).max(0.0)
}

/// An area by its corner and its size.
pub(crate) fn area(x: f32, y: f32, width: f32, height: f32) -> Rectangle {
    Rectangle::new(Point::new(x, y), Size::new(width, height))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_does_not_fit_is_turned_around_or_moved_in() {
        assert_eq!(fit(10.0, 10.0, 50.0, 100.0), 10.0);
        assert_eq!(fit(50.0, 50.0, 50.0, 100.0), 50.0);
        // It would end outside, so it ends where it would have begun.
        assert_eq!(fit(80.0, 80.0, 50.0, 100.0), 30.0);
        assert_eq!(fit(80.0, 100.0, 50.0, 100.0), 50.0);
        // There is no room on either side of the pointer.
        assert_eq!(fit(40.0, 40.0, 70.0, 100.0), 0.0);
        // It is longer than the room: its beginning is what is seen.
        assert_eq!(fit(40.0, 40.0, 170.0, 100.0), 0.0);
        assert_eq!(fit(120.0, 160.0, 20.0, 100.0), 80.0);
    }
}
