//! A button (`QPushButton`, `QToolButton`). The Tab key gets to it, Space presses it, and so do Alt with its letter and
//! the keys it has.

use std::borrow::Cow;

use iced::advanced::{Clipboard, Layout, Shell, Widget, layout, mouse, overlay, renderer, widget};
use iced::keyboard::key::Named;
use iced::keyboard::{self, Key, Modifiers};
use iced::{Element, Event, Length, Padding, Rectangle, Renderer, Size, Theme, Vector, window};
use rbw_gui_core::text::mnemonic;

use crate::caption::Caption;
use crate::focus::Keyboard;
use crate::keys::{Keys, is_letter};
use crate::look::{fill, outline};

/// A button.
#[expect(missing_debug_implementations, reason = "it has other widgets in it")]
pub struct Button<'a, Message> {
    content: Element<'a, Message>,
    letter: Option<char>,
    keys: Vec<Keys>,
    press: Option<Press<'a, Message>>,
    flat: bool,
}

/// What a press of a button says.
enum Press<'a, Message> {
    Always(Message),
    /// It depends on where the button is in the window.
    Place(Box<dyn Fn(Rectangle) -> Message + 'a>),
}

impl<Message: Clone> Press<'_, Message> {
    fn message(&self, bounds: Rectangle) -> Message {
        match self {
            Press::Always(message) => message.clone(),
            Press::Place(message) => message(bounds),
        }
    }
}

impl<'a, Message: 'a> Button<'a, Message> {
    /// A button with a text. Qt's `&` stands before the letter that Alt presses it by.
    #[must_use]
    pub fn new(label: impl Into<Cow<'a, str>>) -> Button<'a, Message> {
        let label = label.into();
        let (text, letter) = mnemonic(&label);
        let letter = letter.and_then(|at| text.chars().nth(at));
        Button {
            letter,
            ..Button::with(Caption::new(label))
        }
    }

    /// A button with something else on it.
    #[must_use]
    pub fn with(content: impl Into<Element<'a, Message>>) -> Button<'a, Message> {
        Button {
            content: content.into(),
            letter: None,
            keys: Vec::new(),
            press: None,
            flat: false,
        }
    }

    /// What it does. Without anything to do it cannot be pressed, and looks so.
    #[must_use]
    pub fn on_press(mut self, message: impl Into<Option<Message>>) -> Button<'a, Message> {
        self.press = message.into().map(Press::Always);
        self
    }

    /// What it does, for something that opens beside it: it says where in the window the button is.
    #[must_use]
    pub fn on_press_at(
        mut self,
        message: impl Fn(Rectangle) -> Message + 'a,
    ) -> Button<'a, Message> {
        self.press = Some(Press::Place(Box::new(message)));
        self
    }

    /// Keys that press it from everywhere in the window, as Qt writes them.
    #[must_use]
    pub fn keys(mut self, keys: &str) -> Button<'a, Message> {
        self.keys.extend(Keys::read(keys));
        self
    }

    /// Without a frame, until the pointer is over it. A click leaves the keyboard where it is.
    #[must_use]
    pub fn flat(mut self) -> Button<'a, Message> {
        self.flat = true;
        self
    }

    fn padding(&self) -> Padding {
        if self.flat {
            Padding::from([2, 4])
        } else {
            Padding::from([2, 12])
        }
    }
}

#[derive(Default)]
struct State {
    keyboard: Keyboard,
    /// The button of the mouse went down on it.
    pressed: bool,
    /// The pointer is over it.
    over: bool,
}

impl<Message: Clone> Button<'_, Message> {
    /// Whether these keys press it.
    fn is_pressed_by(&self, state: &State, event: &keyboard::Event) -> bool {
        let keyboard::Event::KeyPressed {
            key,
            physical_key,
            modifiers,
            repeat,
            ..
        } = event
        else {
            return false;
        };
        // Shift changes nothing about it, as in Qt.
        let is_alone = (*modifiers - Modifiers::SHIFT).is_empty();
        let is_alone = is_alone && state.keyboard.is_here() && !repeat;
        let is_letter =
            |letter| *modifiers == Modifiers::ALT && is_letter(key, *physical_key, letter);
        (is_alone && matches!(key, Key::Named(Named::Space | Named::Enter)))
            || self.letter.is_some_and(is_letter)
            || self.keys.iter().any(|keys| keys.pressed(event))
    }
}

impl<Message: Clone> Widget<Message, Theme, Renderer> for Button<'_, Message> {
    fn tag(&self) -> widget::tree::Tag {
        widget::tree::Tag::of::<State>()
    }

    fn state(&self) -> widget::tree::State {
        widget::tree::State::new(State::default())
    }

    fn children(&self) -> Vec<widget::Tree> {
        vec![widget::Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut widget::Tree) {
        if self.press.is_none() {
            *tree.state.downcast_mut::<State>() = State::default();
        }
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Shrink, Length::Shrink)
    }

    fn layout(
        &mut self,
        tree: &mut widget::Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let padding = self.padding();
        layout::padded(limits, Length::Shrink, Length::Shrink, padding, |limits| {
            let content = self.content.as_widget_mut();
            tree.children
                .first_mut()
                .map_or_else(layout::Node::default, |tree| {
                    content.layout(tree, renderer, limits)
                })
        })
    }

    fn operate(
        &mut self,
        tree: &mut widget::Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        if self.press.is_some() {
            let state = tree.state.downcast_mut::<State>();
            state.keyboard.offer(layout.bounds(), operation);
        }
        if let (Some(tree), Some(layout)) = (tree.children.first_mut(), layout.children().next()) {
            let content = self.content.as_widget_mut();
            content.operate(tree, layout, renderer, operation);
        }
    }

    fn update(
        &mut self,
        tree: &mut widget::Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &Renderer,
        _clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        _viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_mut::<State>();
        let Some(press) = &self.press else {
            return;
        };
        let over = cursor.is_over(layout.bounds());
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(button)) => {
                let is_ours = over && *button == mouse::Button::Left;
                if state.keyboard.click(is_ours && !self.flat) || is_ours {
                    shell.request_redraw();
                }
                state.pressed = is_ours;
                if is_ours {
                    shell.capture_event();
                }
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) if state.pressed => {
                state.pressed = false;
                shell.request_redraw();
                shell.capture_event();
                if over {
                    shell.publish(press.message(layout.bounds()));
                }
            }
            Event::Keyboard(event) if !shell.is_event_captured() => {
                if self.is_pressed_by(state, event) {
                    shell.capture_event();
                    shell.publish(press.message(layout.bounds()));
                }
            }
            Event::Mouse(mouse::Event::CursorMoved { .. } | mouse::Event::CursorLeft)
            | Event::Window(window::Event::RedrawRequested(_))
                if state.over != over =>
            {
                state.over = over;
                shell.request_redraw();
            }
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        _tree: &widget::Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _viewport: &Rectangle,
        _renderer: &Renderer,
    ) -> mouse::Interaction {
        if cursor.is_over(layout.bounds()) {
            mouse::Interaction::Idle
        } else {
            mouse::Interaction::None
        }
    }

    fn draw(
        &self,
        tree: &widget::Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_ref::<State>();
        let (bounds, palette) = (layout.bounds(), theme.extended_palette());
        let ground = match (state.pressed && state.over, state.over) {
            (true, _) => Some(palette.background.strong),
            (false, true) => Some(palette.background.weak),
            (false, false) if self.flat => None,
            (false, false) => Some(palette.background.weaker),
        };
        if let Some(ground) = ground {
            fill(renderer, bounds, ground.color);
        }
        if state.keyboard.is_shown() {
            outline(renderer, bounds, palette.primary.base.color);
        } else if !self.flat {
            outline(renderer, bounds, palette.background.strong.color);
        }
        let color = ground.map_or(style.text_color, |ground| ground.text);
        let text_color = if self.press.is_some() {
            color
        } else {
            color.scale_alpha(0.45)
        };
        let style = renderer::Style { text_color };
        if let (Some(tree), Some(layout)) = (tree.children.first(), layout.children().next()) {
            let content = self.content.as_widget();
            content.draw(tree, renderer, theme, &style, layout, cursor, viewport);
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut widget::Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let (tree, layout) = (tree.children.first_mut()?, layout.children().next()?);
        let content = self.content.as_widget_mut();
        content.overlay(tree, layout, renderer, viewport, translation)
    }
}

impl<'a, Message: Clone + 'a> From<Button<'a, Message>> for Element<'a, Message> {
    fn from(button: Button<'a, Message>) -> Element<'a, Message> {
        Element::new(button)
    }
}

#[cfg(test)]
mod tests {
    use iced::Point;
    use iced::widget::{Space, column};

    use super::*;
    use crate::screen::{Focus, Screen};

    /// A program with three buttons, the last of which has nothing to do.
    #[derive(Default)]
    struct Program {
        pressed: Vec<&'static str>,
    }

    impl Program {
        fn view(&self) -> Element<'_, &'static str> {
            column![
                Button::new("&Reset").on_press("reset"),
                Button::new("Clear")
                    .flat()
                    .keys("Ctrl+L")
                    // It is below the first one.
                    .on_press_at(|at| if at.y > 0.0 { "clear" } else { "elsewhere" }),
                Button::new("&Never").keys("Ctrl+N"),
                Space::new().height(100),
            ]
            .into()
        }

        fn update(&mut self, message: &'static str) {
            self.pressed.push(message);
        }
    }

    fn screen() -> Screen<Program, &'static str> {
        let size = Size::new(200.0, 200.0);
        Screen::new(size, Program::default(), Program::view, Program::update)
    }

    #[test]
    fn a_click_presses_it_where_the_button_is_let_go() {
        let mut screen = screen();
        screen.click_on("Reset");
        screen.click_on("Clear");
        screen.click_on("Never");
        assert_eq!(screen.state.pressed, ["reset", "clear"]);
        // Who has changed their mind goes away before letting go.
        let at = screen.find("Reset").unwrap().center();
        screen.drag(&[at, at + Vector::new(0.0, 100.0)]);
        screen.drag(&[at + Vector::new(0.0, 100.0), at]);
        screen.right_click(at);
        assert_eq!(screen.state.pressed, ["reset", "clear"]);
        // It looks different below the pointer, and pressed.
        screen.point(Point::new(150.0, 150.0));
        let away = screen.paint();
        screen.point(at);
        let over = screen.paint();
        screen.press();
        let pressed = screen.paint();
        assert!(away != over && over != pressed && away != pressed);
        // The keyboard is with it after a click, but only the Tab key shows a frame.
        screen.release();
        screen.point(Point::new(150.0, 150.0));
        assert!(screen.paint() == away);
        screen.operate(&mut Focus(0));
        assert!(screen.paint() != away);
    }

    #[test]
    fn keys_press_it() {
        let mut screen = screen();
        // Nobody has the keyboard, but Alt with the letter does it from everywhere.
        screen.key(Named::Space);
        screen.hold(Modifiers::ALT);
        screen.letter('r');
        screen.letter('n');
        screen.hold(Modifiers::CTRL);
        screen.letter('l');
        screen.letter('n');
        screen.letter('r');
        screen.hold(Modifiers::empty());
        screen.letter('r');
        assert_eq!(screen.state.pressed, ["reset", "clear"]);
        // Tab goes to those that can be pressed.
        screen.operate(&mut Focus(1));
        screen.key(Named::Space);
        screen.key(Named::Enter);
        screen.operate(&mut Focus(2));
        screen.key(Named::Space);
        assert_eq!(screen.state.pressed[2..], ["clear", "clear"]);
        // A click elsewhere takes the keyboard away from it.
        screen.operate(&mut Focus(0));
        screen.click(Point::new(150.0, 150.0));
        screen.key(Named::Space);
        assert_eq!(screen.state.pressed.len(), 4);
    }
}
