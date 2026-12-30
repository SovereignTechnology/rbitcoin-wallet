//! The scroll bar of the widgets that lay out only what is in view.

use iced::advanced::renderer;
use iced::{Rectangle, Theme};

use crate::look::{area, fill};

/// How thick one is.
pub(crate) const BAR: f32 = 12.0;
/// The shortest its handle gets.
const HANDLE: f32 = 24.0;

/// A scroll bar: how long it is, how much of all there is in view, and where in it. The last three are in rows, or in
/// pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Bar {
    length: f32,
    view: f32,
    all: f32,
    at: f32,
}

/// What a press on a bar does.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Press {
    /// It takes the handle, so far from its beginning.
    Take(f32),
    /// It goes back a page.
    Back,
    /// It goes on a page.
    On,
}

impl Bar {
    /// A bar, or none when all is in view.
    pub(crate) fn new(length: f32, view: f32, all: f32, at: f32) -> Option<Bar> {
        (all > view).then_some(Bar {
            length,
            view,
            all,
            at,
        })
    }

    /// The length of the handle, and where it begins.
    fn handle(self) -> (f32, f32) {
        let Bar {
            length,
            view,
            all,
            at,
        } = self;
        let handle = (length * view / all).clamp(HANDLE.min(length), length);
        (
            handle,
            (length - handle) * (at / (all - view)).clamp(0.0, 1.0),
        )
    }

    /// The button went down there.
    pub(crate) fn press(self, at: f32) -> Press {
        let (length, from) = self.handle();
        match at - from {
            before if before < 0.0 => Press::Back,
            within if within < length => Press::Take(within),
            _ => Press::On,
        }
    }

    /// The handle that was taken there is moved to here: what is at the beginning of the view then.
    pub(crate) fn drag(self, taken: f32, at: f32) -> f32 {
        let room = (self.length - self.handle().0).max(1.0);
        ((at - taken) / room).clamp(0.0, 1.0) * (self.all - self.view)
    }

    /// Draws it into this area: upright when that is higher than wide.
    pub(crate) fn draw<R: renderer::Renderer>(
        self,
        renderer: &mut R,
        theme: &Theme,
        track: Rectangle,
    ) {
        let palette = theme.extended_palette().background;
        let (length, from) = self.handle();
        let Rectangle {
            x,
            y,
            width,
            height,
        } = track;
        let handle = if height > width {
            area(x + 2.0, y + from, width - 4.0, length)
        } else {
            area(x + from, y + 2.0, length, height - 4.0)
        };
        fill(renderer, track, palette.weakest.color);
        fill(renderer, handle, palette.strong.color);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bar(length: f32, view: f32, all: f32, at: f32) -> Bar {
        Bar::new(length, view, all, at).unwrap()
    }

    #[test]
    fn a_handle_shows_how_much_is_in_view_and_where() {
        assert_eq!(bar(200.0, 10.0, 20.0, 0.0).handle(), (100.0, 0.0));
        assert_eq!(bar(200.0, 10.0, 20.0, 10.0).handle(), (100.0, 100.0));
        assert_eq!(bar(200.0, 10.0, 20.0, 5.0).handle(), (100.0, 50.0));
        // It never gets too short to take, nor longer than its bar.
        let many = bar(200.0, 10.0, 100_000.0, 99_990.0);
        assert_eq!(many.handle(), (24.0, 176.0));
        assert_eq!(bar(10.0, 1.0, 100_000.0, 0.0).handle(), (10.0, 0.0));
        assert_eq!(Bar::new(200.0, 10.0, 10.0, 0.0), None);
    }

    #[test]
    fn a_press_takes_the_handle_or_goes_a_page() {
        let middle = bar(200.0, 10.0, 20.0, 5.0);
        assert_eq!(middle.press(49.0), Press::Back);
        assert_eq!(middle.press(50.0), Press::Take(0.0));
        assert_eq!(middle.press(149.0), Press::Take(99.0));
        assert_eq!(middle.press(150.0), Press::On);
        // Where it was taken stays below the pointer.
        assert_eq!(middle.drag(30.0, 80.0), 5.0);
        assert_eq!(middle.drag(30.0, 90.0), 6.0);
        assert_eq!(middle.drag(30.0, -500.0), 0.0);
        assert_eq!(middle.drag(30.0, 500.0), 10.0);
        // A bar that is all handle does not divide by nothing.
        assert_eq!(bar(10.0, 1.0, 9.0, 0.0).drag(0.0, 1.0), 8.0);
    }
}
