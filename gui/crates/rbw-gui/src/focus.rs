//! Whether a widget has the keyboard, and whether it shows that.

use std::any::Any;

use iced::Rectangle;
use iced::advanced::widget::operation::{Focusable, Operation};

/// Where the keyboard is, as a widget sees it.
///
/// Buttons, tabs and sliders have a frame then, but as in Qt's own style only when a key brought it there: who has just
/// clicked knows where they are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Keyboard {
    #[default]
    Elsewhere,
    /// Here, after a click or because a window opened with it.
    Here,
    /// Here, by the Tab key or because the program put it here.
    Shown,
}

impl Keyboard {
    pub(crate) fn is_here(self) -> bool {
        self != Keyboard::Elsewhere
    }

    pub(crate) fn is_shown(self) -> bool {
        self == Keyboard::Shown
    }

    /// There was a click, on the widget or somewhere else. Says whether something changed.
    pub(crate) fn click(&mut self, here: bool) -> bool {
        let before = *self;
        if !here {
            *self = Keyboard::Elsewhere;
        } else if !self.is_here() {
            *self = Keyboard::Here;
        }
        *self != before
    }

    /// For the widget's `operate`: who gives and takes the keyboard finds it here, and who wants no frame as well.
    pub(crate) fn offer(&mut self, bounds: Rectangle, operation: &mut dyn Operation) {
        operation.focusable(None, bounds, self);
        operation.custom(None, bounds, self);
    }

    /// For [`Operation::custom`]: whether this is a widget with a frame around it.
    pub(crate) fn is_seen(state: &dyn Any) -> bool {
        state.downcast_ref() == Some(&Keyboard::Shown)
    }

    /// For [`Operation::custom`]: takes the frame away, if this is a widget with one.
    pub(crate) fn hide(state: &mut dyn Any) {
        if let Some(keyboard @ Keyboard::Shown) = state.downcast_mut() {
            *keyboard = Keyboard::Here;
        }
    }
}

impl Focusable for Keyboard {
    fn is_focused(&self) -> bool {
        self.is_here()
    }

    fn focus(&mut self) {
        *self = Keyboard::Shown;
    }

    fn unfocus(&mut self) {
        *self = Keyboard::Elsewhere;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_click_shows_no_frame_and_takes_none_away() {
        let mut keyboard = Keyboard::default();
        assert!(!keyboard.click(false) && !keyboard.is_focused());
        assert!(keyboard.click(true) && keyboard.is_focused() && !keyboard.is_shown());
        assert!(!keyboard.click(true));
        keyboard.focus();
        assert!(keyboard.is_focused() && keyboard.is_shown());
        assert!(!keyboard.click(true) && keyboard.is_shown());
        assert!(keyboard.click(false) && !keyboard.is_focused() && !keyboard.is_shown());
        keyboard.focus();
        assert!(Keyboard::is_seen(&keyboard) && !Keyboard::is_seen(&0));
        Keyboard::hide(&mut keyboard);
        assert!(keyboard == Keyboard::Here && !Keyboard::is_seen(&keyboard));
        keyboard.unfocus();
        Keyboard::hide(&mut keyboard);
        assert_eq!(keyboard, Keyboard::Elsewhere);
    }
}
