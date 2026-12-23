//! Keys that are pressed together, as Qt's texts write them: `Ctrl+Shift+C`.

use iced::keyboard::key::Physical;
use iced::keyboard::{Event, Key, Modifiers};

/// Keys pressed together: those that are held, and the sign that is typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keys {
    held: Modifiers,
    sign: char,
}

impl Keys {
    /// Reads them. `None`: there is something else in the text.
    #[must_use]
    pub fn read(text: &str) -> Option<Keys> {
        let mut held = Modifiers::empty();
        let mut rest = text;
        // In `Ctrl++` the last sign is the key.
        while let Some((name, more)) = rest.split_once('+').filter(|(_, more)| !more.is_empty()) {
            held |= match name {
                "Ctrl" => Modifiers::CTRL,
                "Shift" => Modifiers::SHIFT,
                "Alt" => Modifiers::ALT,
                _ => return None,
            };
            rest = more;
        }
        let mut signs = rest.chars();
        let sign = signs.next().filter(|_| signs.next().is_none())?;
        Some(Keys { held, sign })
    }

    /// Whether these are the ones that were just pressed.
    #[must_use]
    pub fn pressed(self, event: &Event) -> bool {
        let Event::KeyPressed {
            key,
            modified_key,
            physical_key,
            modifiers,
            ..
        } = event
        else {
            return false;
        };
        if self.sign.is_alphabetic() {
            return *modifiers == self.held && is_letter(key, *physical_key, self.sign);
        }
        // Whether Shift is needed for this sign is up to the keyboard.
        let shift = Modifiers::SHIFT;
        let typed =
            |key: &Key| matches!(key, Key::Character(typed) if typed.chars().eq([self.sign]));
        modifiers.difference(shift) == self.held.difference(shift)
            && (typed(key) || typed(modified_key))
    }
}

/// Whether the key of this letter was pressed. On a keyboard for another script the key at its place counts too.
#[must_use]
pub fn is_letter(key: &Key, physical_key: Physical, letter: char) -> bool {
    let same = |typed: char| typed.to_lowercase().eq(letter.to_lowercase());
    let mut typed = match key {
        Key::Character(typed) => typed.chars(),
        _ => return false,
    };
    let sign = typed.next().filter(|_| typed.next().is_none());
    sign.is_some_and(same) || key.to_latin(physical_key).is_some_and(same)
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::{Code, Named, NativeCode};
    use iced::keyboard::{Location, key};
    use rbw_gui_core::texts;

    use super::*;

    fn press(key: &str, with_shift: &str, code: Option<Code>, modifiers: Modifiers) -> Event {
        let physical = code.map_or(
            Physical::Unidentified(NativeCode::Unidentified),
            Physical::Code,
        );
        Event::KeyPressed {
            key: Key::Character(key.into()),
            modified_key: Key::Character(with_shift.into()),
            physical_key: physical,
            location: Location::Standard,
            modifiers,
            text: None,
            repeat: false,
        }
    }

    #[test]
    fn keys_are_read_as_qt_writes_them() {
        let keys = |held, sign| Some(Keys { held, sign });
        let (ctrl, shift) = (Modifiers::CTRL, Modifiers::SHIFT);
        for (text, read) in [
            ("Ctrl+I", keys(ctrl, 'I')),
            ("Ctrl+Shift+C", keys(ctrl | shift, 'C')),
            ("Ctrl++", keys(ctrl, '+')),
            ("Ctrl+-", keys(ctrl, '-')),
            ("+", keys(Modifiers::empty(), '+')),
            ("Alt+F", keys(Modifiers::ALT, 'F')),
            ("Ctrl+", None),
            ("Ctrl+Up", None),
            ("Control+C", None),
            ("", None),
        ] {
            assert_eq!(Keys::read(text), read, "{text}");
        }
        // Every text of the program that names keys.
        let named = texts::all().filter(|text| text.source.starts_with("Ctrl+"));
        let unread: Vec<_> = named
            .filter(|text| Keys::read(text.source).is_none())
            .collect();
        assert_eq!(unread, Vec::<&rbw_gui_core::text::Msg>::new());
    }

    #[test]
    fn a_letter_wants_exactly_the_keys_that_are_held() {
        let (ctrl, shift) = (Modifiers::CTRL, Modifiers::SHIFT);
        let keys = Keys::read("Ctrl+C").unwrap();
        assert!(keys.pressed(&press("c", "c", None, ctrl)));
        assert!(!keys.pressed(&press("c", "C", None, ctrl | shift)));
        assert!(!keys.pressed(&press("c", "c", None, Modifiers::empty())));
        assert!(!keys.pressed(&press("v", "v", None, ctrl)));
        assert!(!keys.pressed(&Event::ModifiersChanged(ctrl)));
        let keys = Keys::read("Ctrl+Shift+C").unwrap();
        assert!(keys.pressed(&press("c", "C", None, ctrl | shift)));
        assert!(!keys.pressed(&press("c", "c", None, ctrl)));
        // The same key on a Greek keyboard.
        let greek = press("ψ", "ψ", Some(Code::KeyC), ctrl | shift);
        assert!(keys.pressed(&greek));
    }

    #[test]
    fn a_sign_is_typed_with_shift_or_without_it() {
        let (ctrl, shift) = (Modifiers::CTRL, Modifiers::SHIFT);
        let keys = Keys::read("Ctrl++").unwrap();
        // The number pad, a German keyboard, and an American one.
        assert!(keys.pressed(&press("+", "+", None, ctrl)));
        assert!(keys.pressed(&press("=", "+", None, ctrl | shift)));
        assert!(!keys.pressed(&press("=", "=", None, ctrl)));
        assert!(!keys.pressed(&press("+", "+", None, Modifiers::empty())));
    }

    #[test]
    fn the_letter_of_a_label_may_be_of_any_script() {
        let nowhere = Physical::Unidentified(NativeCode::Unidentified);
        let is = |typed: &str, code: Physical, letter| {
            is_letter(&Key::Character(typed.into()), code, letter)
        };
        assert!(is("x", nowhere, 'X') && is("X", nowhere, 'x'));
        assert!(is("ф", nowhere, 'Ф'));
        // The key of "a" on a Russian keyboard writes "ф".
        assert!(is("ф", key::Physical::Code(Code::KeyA), 'a'));
        assert!(!is("x", nowhere, 'y') && !is("xy", nowhere, 'x'));
        assert!(!is_letter(&Key::Named(Named::Enter), nowhere, 'e'));
    }
}
