//! A slider (`QSlider`). It is where the pointer sets it, and goes by steps with the wheel and by the keyboard, which
//! the toolkit's own cannot have.

use std::ops::RangeInclusive;

use iced::advanced::{Clipboard, Layout, Shell, Widget, layout, mouse, renderer, widget};
use iced::keyboard::key::Named;
use iced::keyboard::{self, Key};
use iced::{Element, Event, Length, Point, Rectangle, Renderer, Size, Theme};

use crate::look::{area, fill, outline};

/// How wide what is moved is.
const HANDLE: f32 = 11.0;
/// How high it is.
const HEIGHT: f32 = 18.0;
/// How thick the line is that it moves on.
const LINE: f32 = 4.0;
/// How many steps a notch of the wheel is, as Qt's `wheelScrollLines`.
const WHEEL: f32 = 3.0;

/// A slider for a whole number.
#[expect(missing_debug_implementations, reason = "it is made of a closure")]
pub struct Slider<'a, Message> {
    range: RangeInclusive<u16>,
    value: u16,
    page: u16,
    on_move: Box<dyn Fn(u16) -> Message + 'a>,
}

impl<'a, Message> Slider<'a, Message> {
    /// A slider that stands at this number, and says where it was moved to.
    pub fn new(
        range: RangeInclusive<u16>,
        value: u16,
        on_move: impl Fn(u16) -> Message + 'a,
    ) -> Slider<'a, Message> {
        Slider {
            range,
            value,
            page: 10,
            on_move: Box::new(on_move),
        }
    }

    /// How far Page Up and Page Down go.
    #[must_use]
    pub fn page(mut self, page: u16) -> Slider<'a, Message> {
        self.page = page;
        self
    }

    /// The number so many steps from here.
    fn step(&self, from: u16, by: i32) -> u16 {
        let (first, last) = (i32::from(*self.range.start()), i32::from(*self.range.end()));
        let to = i32::from(from).saturating_add(by).min(last).max(first);
        u16::try_from(to).unwrap_or(from)
    }

    /// The number below the pointer, whose place is the middle of the handle.
    fn at(&self, bounds: Rectangle, x: f32) -> u16 {
        let way = (bounds.width - HANDLE).max(1.0);
        let part = ((x - bounds.x - HANDLE / 2.0) / way).clamp(0.0, 1.0);
        let steps = f32::from(self.range.end().saturating_sub(*self.range.start()));
        self.step(*self.range.start(), (part * steps).round() as i32)
    }

    /// Where the handle is.
    fn handle(&self, bounds: Rectangle, value: u16) -> Rectangle {
        let (first, last) = (*self.range.start(), *self.range.end());
        let steps = f32::from(last.saturating_sub(first)).max(1.0);
        let part = f32::from(value.saturating_sub(first)) / steps;
        let way = (bounds.width - HANDLE).max(0.0);
        area(
            (bounds.x + part * way).round(),
            bounds.y,
            HANDLE,
            bounds.height,
        )
    }
}

#[derive(Default)]
struct State {
    focused: bool,
    /// The button of the mouse went down on it and is still held.
    held: bool,
    /// Where it stands: several steps can come before the program hears of the first one.
    value: u16,
    /// The part of a step that the wheel has turned already.
    turned: f32,
}

impl widget::operation::Focusable for State {
    fn is_focused(&self) -> bool {
        self.focused
    }

    fn focus(&mut self) {
        self.focused = true;
    }

    fn unfocus(&mut self) {
        self.focused = false;
    }
}

impl<Message> Widget<Message, Theme, Renderer> for Slider<'_, Message> {
    fn tag(&self) -> widget::tree::Tag {
        widget::tree::Tag::of::<State>()
    }

    fn state(&self) -> widget::tree::State {
        widget::tree::State::new(State {
            value: self.value,
            ..State::default()
        })
    }

    fn diff(&self, tree: &mut widget::Tree) {
        tree.state.downcast_mut::<State>().value = self.value;
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fixed(HEIGHT))
    }

    fn layout(
        &mut self,
        _tree: &mut widget::Tree,
        _renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        layout::atomic(limits, Length::Fill, HEIGHT)
    }

    fn operate(
        &mut self,
        tree: &mut widget::Tree,
        layout: Layout<'_>,
        _renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        let state = tree.state.downcast_mut::<State>();
        operation.focusable(None, layout.bounds(), state);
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
        let bounds = layout.bounds();
        let pointed = |at: Point| self.at(bounds, at.x);
        let to = match event {
            Event::Mouse(mouse::Event::ButtonPressed(button)) => {
                let at = cursor.position_over(bounds);
                let at = at.filter(|_| *button == mouse::Button::Left);
                if state.focused != at.is_some() {
                    shell.request_redraw();
                }
                (state.focused, state.held) = (at.is_some(), at.is_some());
                at.map(pointed)
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) if state.held => {
                cursor.position().map(pointed)
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) if state.held => {
                state.held = false;
                shell.capture_event();
                None
            }
            Event::Mouse(mouse::Event::WheelScrolled { delta }) if cursor.is_over(bounds) => {
                state.turned += match delta {
                    mouse::ScrollDelta::Lines { y, .. } => y * WHEEL,
                    mouse::ScrollDelta::Pixels { y, .. } => y / LINE,
                };
                let steps = state.turned.trunc();
                state.turned -= steps;
                Some(self.step(state.value, steps as i32))
            }
            Event::Keyboard(keyboard::Event::KeyPressed {
                key: Key::Named(key),
                modifiers,
                ..
            }) if state.focused && modifiers.is_empty() && !shell.is_event_captured() => {
                let page = i32::from(self.page);
                match key {
                    Named::ArrowRight | Named::ArrowUp => Some(self.step(state.value, 1)),
                    Named::ArrowLeft | Named::ArrowDown => Some(self.step(state.value, -1)),
                    Named::PageUp => Some(self.step(state.value, page)),
                    Named::PageDown => Some(self.step(state.value, -page)),
                    Named::Home => Some(*self.range.start()),
                    Named::End => Some(*self.range.end()),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(to) = to {
            shell.capture_event();
            if to != state.value {
                state.value = to;
                shell.publish((self.on_move)(to));
            }
        }
    }

    fn mouse_interaction(
        &self,
        tree: &widget::Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _viewport: &Rectangle,
        _renderer: &Renderer,
    ) -> mouse::Interaction {
        if tree.state.downcast_ref::<State>().held || cursor.is_over(layout.bounds()) {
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
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        _viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_ref::<State>();
        let (bounds, palette) = (layout.bounds(), theme.extended_palette());
        let handle = self.handle(bounds, state.value);
        let y = (bounds.y + (bounds.height - LINE) / 2.0).round();
        let (before, after) = (handle.x - bounds.x, handle.x + HANDLE);
        let done = area(bounds.x, y, before, LINE);
        fill(renderer, done, palette.primary.weak.color);
        let left = area(after, y, bounds.x + bounds.width - after, LINE);
        fill(renderer, left, palette.background.strong.color);
        let ground = if state.held {
            palette.background.weak
        } else {
            palette.background.weaker
        };
        fill(renderer, handle, ground.color);
        let edge = if state.focused {
            palette.primary.base.color
        } else {
            palette.background.strong.color
        };
        outline(renderer, handle, edge);
    }
}

impl<'a, Message: 'a> From<Slider<'a, Message>> for Element<'a, Message> {
    fn from(slider: Slider<'a, Message>) -> Element<'a, Message> {
        Element::new(slider)
    }
}

#[cfg(test)]
mod tests {
    use iced::Vector;
    use iced::keyboard::Modifiers;
    use iced::widget::{Space, column};

    use super::*;
    use crate::screen::{Focus, Screen};

    /// A slider from 1 to 201, of which every step has one pixel.
    fn screen(value: u16) -> Screen<u16, u16> {
        let view = |value: &u16| {
            let slider = Slider::new(1..=201, *value, |to| to).page(12);
            column![slider, Space::new().height(50)].into()
        };
        Screen::new(
            Size::new(200.0 + HANDLE, 100.0),
            value,
            view,
            |value, to| {
                *value = to;
            },
        )
    }

    /// The middle of the handle when it stands there.
    fn place(value: u16) -> Point {
        Point::new(f32::from(value) - 1.0 + HANDLE / 2.0, HEIGHT / 2.0)
    }

    #[test]
    fn it_goes_where_the_pointer_is() {
        let mut screen = screen(100);
        screen.click(place(30));
        assert_eq!(screen.state, 30);
        // It follows the pointer, also where there is no slider any more, and until the button is let go.
        let below = Vector::new(0.0, 60.0);
        screen.drag(&[place(40), place(50) + below]);
        assert_eq!(screen.state, 50);
        screen.point(place(60));
        assert_eq!(screen.state, 50);
        screen.drag(&[place(50), Point::new(-90.0, 5.0)]);
        assert_eq!(screen.state, 1);
        screen.drag(&[place(1), Point::new(900.0, 5.0)]);
        assert_eq!(screen.state, 201);
        // Nothing else moves it.
        screen.right_click(place(10));
        screen.drag(&[place(20) + below, place(30)]);
        assert_eq!(screen.state, 201);
    }

    #[test]
    fn the_keyboard_and_the_wheel_go_by_steps() {
        let mut screen = screen(100);
        screen.key(Named::ArrowRight);
        assert_eq!(screen.state, 100, "nobody has the keyboard");
        screen.operate(&mut Focus(0));
        for (key, to) in [
            (Named::ArrowRight, 101),
            (Named::ArrowUp, 102),
            (Named::ArrowLeft, 101),
            (Named::ArrowDown, 100),
            (Named::PageUp, 112),
            (Named::PageDown, 100),
            (Named::End, 201),
            (Named::ArrowRight, 201),
            (Named::Home, 1),
            (Named::PageDown, 1),
        ] {
            screen.key(key);
            assert_eq!(screen.state, to, "{key:?}");
        }
        screen.hold(Modifiers::ALT);
        screen.key(Named::ArrowRight);
        screen.hold(Modifiers::empty());
        assert_eq!(screen.state, 1, "that is for somebody else");
        screen.point(place(100));
        screen.wheel(-2.0);
        assert_eq!(screen.state, 7);
        screen.wheel(1.0);
        assert_eq!(screen.state, 4);
        // A click elsewhere takes the keyboard away from it.
        screen.click(Point::new(50.0, 50.0));
        screen.key(Named::End);
        assert_eq!(screen.state, 4);
    }

    #[test]
    fn it_shows_where_it_stands() {
        let mut low = screen(20);
        let mut high = screen(150);
        assert!(low.paint() != high.paint());
        // What the program sets counts, and not where it was.
        low.state = 150;
        assert!(low.paint() == high.paint());
        high.operate(&mut Focus(0));
        assert!(low.paint() != high.paint());
    }
}
