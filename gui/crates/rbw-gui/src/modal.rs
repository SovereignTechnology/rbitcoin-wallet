//! A dialog over the content of a window (`QDialog::exec`): while it is there, the content below it hears nothing.
//!
//! A window of its own would do the same, but nothing under Wayland keeps one above the window that it belongs to.

use std::any::Any;

use iced::advanced::widget::operation::scrollable::{AbsoluteOffset, Scrollable};
use iced::advanced::widget::operation::{Focusable, Operation};
use iced::advanced::{Clipboard, Layout, Shell, Widget, layout, mouse, overlay, renderer, widget};
use iced::keyboard::key::Named;
use iced::keyboard::{self, Key, Modifiers};
use iced::{Color, Element, Event, Length, Point, Rectangle, Renderer, Size, Theme, Vector};

use crate::focus::Keyboard;
use crate::look::fill;

/// What lies over the content while a dialog is there.
const SHADE: Color = Color::from_rgba8(0, 0, 0, 0.35);

/// The content of a window, or of a part of it, and the dialog over it when there is one.
#[expect(missing_debug_implementations, reason = "it has other widgets in it")]
pub struct Modal<'a, Message> {
    /// The content, then the dialog.
    layers: Vec<Element<'a, Message>>,
    escape: Option<Message>,
    enter: Option<Message>,
    start: usize,
    steps: bool,
}

impl<'a, Message> Modal<'a, Message> {
    /// This content, below this dialog.
    #[must_use]
    pub fn new(
        content: impl Into<Element<'a, Message>>,
        dialog: Option<Element<'a, Message>>,
    ) -> Modal<'a, Message> {
        Modal {
            layers: [content.into()].into_iter().chain(dialog).collect(),
            escape: None,
            enter: None,
            start: 0,
            steps: false,
        }
    }

    /// Which of the dialog's widgets has the keyboard at first, instead of the first one.
    #[must_use]
    pub fn starts_at(mut self, widget: usize) -> Modal<'a, Message> {
        self.start = widget;
        self
    }

    /// It is all of a window: the Tab key goes from one of its widgets to the next.
    #[must_use]
    pub fn window(mut self) -> Modal<'a, Message> {
        self.steps = true;
        self
    }

    /// What the Escape key says while the dialog is there.
    #[must_use]
    pub fn on_escape(mut self, message: impl Into<Option<Message>>) -> Modal<'a, Message> {
        self.escape = message.into();
        self
    }

    /// What Enter says, when no widget of the dialog takes it.
    #[must_use]
    pub fn on_enter(mut self, message: impl Into<Option<Message>>) -> Modal<'a, Message> {
        self.enter = message.into();
        self
    }

    /// Which layer is in use.
    fn top(&self) -> usize {
        self.layers.len().saturating_sub(1)
    }
}

#[derive(Default)]
struct State {
    /// The dialog was there the last time.
    is_open: bool,
}

/// Counts the widgets that take the keyboard, and says which one has it, and whether that is shown.
#[derive(Default)]
struct Count {
    all: usize,
    focused: Option<usize>,
    is_shown: bool,
}

impl Operation for Count {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }

    fn focusable(&mut self, _: Option<&widget::Id>, _: Rectangle, state: &mut dyn Focusable) {
        if state.is_focused() {
            self.focused = Some(self.all);
        }
        self.all += 1;
    }

    fn custom(&mut self, _: Option<&widget::Id>, _: Rectangle, state: &mut dyn Any) {
        self.is_shown |= Keyboard::is_seen(state);
    }
}

/// Gives the keyboard to one of them, and takes it from the others.
struct Give {
    to: usize,
    at: usize,
    /// The Tab key was pressed. In a window that has just opened nothing shows who has the keyboard, as in Qt.
    is_shown: bool,
}

impl Operation for Give {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }

    fn focusable(&mut self, _: Option<&widget::Id>, _: Rectangle, state: &mut dyn Focusable) {
        if self.at == self.to {
            state.focus();
        } else {
            state.unfocus();
        }
        self.at += 1;
    }

    fn custom(&mut self, _: Option<&widget::Id>, _: Rectangle, state: &mut dyn Any) {
        if !self.is_shown {
            Keyboard::hide(state);
        }
    }
}

/// How much of what is around a widget comes into view with it (`QScrollArea::ensureWidgetVisible`).
const AROUND: f32 = 50.0;

/// Finds out how far something has to be scrolled until the widget that has the keyboard can be seen.
#[derive(Default)]
struct Hidden {
    /// How many parts that scroll there were.
    all: usize,
    /// The last one, until its content comes.
    next: Option<(usize, Rectangle, Vector)>,
    /// The one that the widgets lie in: which, where it is, and how far it is scrolled.
    around: Option<(usize, Rectangle, Vector)>,
    /// Which one has to be scrolled, and how far.
    by: Option<(usize, f32)>,
}

impl Operation for Hidden {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        let outside = self.around;
        self.around = self.next.take().or(outside);
        operate(self);
        self.around = outside;
    }

    fn scrollable(
        &mut self,
        _: Option<&widget::Id>,
        bounds: Rectangle,
        _: Rectangle,
        translation: Vector,
        _: &mut dyn Scrollable,
    ) {
        self.next = Some((self.all, bounds, translation));
        self.all += 1;
    }

    fn focusable(&mut self, _: Option<&widget::Id>, at: Rectangle, state: &mut dyn Focusable) {
        let Some((which, view, scrolled)) = self.around.filter(|_| state.is_focused()) else {
            return;
        };
        let above = at.y - scrolled.y - view.y;
        let below = above + at.height - view.height;
        if above < 0.0 {
            self.by = Some((which, above - AROUND));
        } else if below > 0.0 {
            // The beginning of what is higher than the view can be seen in any case.
            self.by = Some((which, (below + AROUND).min(above)));
        }
    }
}

/// Scrolls one of the parts that scroll.
struct Scroll {
    at: usize,
    which: usize,
    by: f32,
}

impl Operation for Scroll {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }

    fn scrollable(
        &mut self,
        _: Option<&widget::Id>,
        bounds: Rectangle,
        content: Rectangle,
        _: Vector,
        state: &mut dyn Scrollable,
    ) {
        if self.at == self.which {
            state.scroll_by(AbsoluteOffset { x: 0.0, y: self.by }, bounds, content);
        }
        self.at += 1;
    }
}

/// Where the keyboard goes: to the next widget, or the one before. After the last one comes the first.
fn next(count: &Count, back: bool) -> usize {
    let last = count.all.saturating_sub(1);
    match (count.focused, back) {
        (None, false) => 0,
        (None | Some(0), true) => last,
        (Some(at), true) => at - 1,
        (Some(at), false) if at >= last => 0,
        (Some(at), false) => at + 1,
    }
}

impl<Message> Widget<Message, Theme, Renderer> for Modal<'_, Message> {
    fn tag(&self) -> widget::tree::Tag {
        widget::tree::Tag::of::<State>()
    }

    fn state(&self) -> widget::tree::State {
        widget::tree::State::new(State::default())
    }

    fn children(&self) -> Vec<widget::Tree> {
        self.layers.iter().map(widget::Tree::new).collect()
    }

    fn diff(&self, tree: &mut widget::Tree) {
        tree.diff_children(&self.layers);
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(
        &mut self,
        tree: &mut widget::Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let size = limits.max();
        let layers = self.layers.iter_mut().zip(&mut tree.children);
        let nodes = layers.enumerate().map(|(at, (layer, tree))| {
            let layer = layer.as_widget_mut();
            if at == 0 {
                return layer.layout(tree, renderer, limits);
            }
            let node = layer.layout(tree, renderer, &layout::Limits::new(Size::ZERO, size));
            let Size { width, height } = node.size();
            node.move_to(Point::new(
                ((size.width - width) / 2.0).round(),
                ((size.height - height) / 2.0).round(),
            ))
        });
        layout::Node::with_children(size, nodes.collect())
    }

    fn operate(
        &mut self,
        tree: &mut widget::Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        let top = self.top();
        let layer = self.layers.get_mut(top).zip(tree.children.get_mut(top));
        if let Some(((layer, tree), layout)) = layer.zip(layout.children().nth(top)) {
            let layer = layer.as_widget_mut();
            layer.operate(tree, layout, renderer, operation);
        }
    }

    fn update(
        &mut self,
        tree: &mut widget::Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        let top = self.top();
        let is_open = top > 0;
        let state = tree.state.downcast_mut::<State>();
        let opens = is_open && !state.is_open;
        state.is_open = is_open;
        if opens {
            let mut give = Give {
                to: self.start,
                at: 0,
                is_shown: false,
            };
            self.operate(tree, layout, renderer, &mut give);
            shell.request_redraw();
        }

        let is_click = matches!(event, Event::Mouse(mouse::Event::ButtonPressed(_)));
        let mut before = Count::default();
        if self.steps && is_click {
            self.operate(tree, layout, renderer, &mut before);
        }

        let layers = self.layers.iter_mut().zip(&mut tree.children);
        for (at, ((layer, tree), layout)) in layers.zip(layout.children()).enumerate() {
            let cursor = if at == top {
                cursor
            } else if let Event::Mouse(mouse::Event::ButtonReleased(_) | mouse::Event::CursorLeft) =
                event
            {
                // A widget may have been held when the dialog came.
                mouse::Cursor::Unavailable
            } else {
                continue;
            };
            let layer = layer.as_widget_mut();
            layer.update(
                tree, event, layout, cursor, renderer, clipboard, shell, viewport,
            );
        }

        // Each widget gives the keyboard away when the click is not on it. When nobody has taken it, it stays, as in
        // Qt: a click on a text or between two buttons moves it nowhere.
        if let Some(to) = before.focused {
            let mut after = Count::default();
            self.operate(tree, layout, renderer, &mut after);
            if after.focused.is_none() {
                let mut give = Give {
                    to,
                    at: 0,
                    is_shown: before.is_shown,
                };
                self.operate(tree, layout, renderer, &mut give);
            }
        }

        let Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) = event else {
            return;
        };
        if shell.is_event_captured() {
            return;
        }
        let message = match key {
            Key::Named(Named::Tab) if self.steps && (*modifiers - Modifiers::SHIFT).is_empty() => {
                let mut count = Count::default();
                self.operate(tree, layout, renderer, &mut count);
                let to = next(&count, modifiers.shift());
                let mut give = Give {
                    to,
                    at: 0,
                    is_shown: true,
                };
                self.operate(tree, layout, renderer, &mut give);
                // Nobody is to press something that they do not see.
                let mut hidden = Hidden::default();
                self.operate(tree, layout, renderer, &mut hidden);
                if let Some((which, by)) = hidden.by {
                    let mut scroll = Scroll { at: 0, which, by };
                    self.operate(tree, layout, renderer, &mut scroll);
                }
                shell.capture_event();
                shell.request_redraw();
                None
            }
            Key::Named(Named::Escape) if is_open => self.escape.take(),
            Key::Named(Named::Enter) if is_open => self.enter.take(),
            _ => None,
        };
        if let Some(message) = message {
            shell.publish(message);
            shell.capture_event();
        }
    }

    fn mouse_interaction(
        &self,
        tree: &widget::Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        let top = self.top();
        let layer = self.layers.get(top).zip(tree.children.get(top));
        let layer = layer.zip(layout.children().nth(top));
        layer.map_or(mouse::Interaction::None, |((layer, tree), layout)| {
            let layer = layer.as_widget();
            layer.mouse_interaction(tree, layout, cursor, viewport, renderer)
        })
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
        use iced::advanced::Renderer as _;
        let top = self.top();
        let layers = self.layers.iter().zip(&tree.children);
        for (at, ((layer, tree), place)) in layers.zip(layout.children()).enumerate() {
            let cursor = if at == top {
                cursor
            } else {
                mouse::Cursor::Unavailable
            };
            let layer = layer.as_widget();
            if at == 0 {
                layer.draw(tree, renderer, theme, style, place, cursor, viewport);
                continue;
            }
            // Within one layer of the renderer every text is above every area.
            renderer.with_layer(layout.bounds(), |renderer| {
                fill(renderer, layout.bounds(), SHADE);
                layer.draw(tree, renderer, theme, style, place, cursor, viewport);
            });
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
        let top = self.top();
        let layer = self.layers.get_mut(top)?.as_widget_mut();
        let tree = tree.children.get_mut(top)?;
        let layout = layout.children().nth(top)?;
        layer.overlay(tree, layout, renderer, viewport, translation)
    }
}

impl<'a, Message: 'a> From<Modal<'a, Message>> for Element<'a, Message> {
    fn from(modal: Modal<'a, Message>) -> Element<'a, Message> {
        Element::new(modal)
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::{column, scrollable};

    use super::*;
    use crate::button::Button;
    use crate::screen::Screen;

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Say {
        Below(u8),
        Yes,
        No,
        Escape,
        Enter,
    }

    #[derive(Default)]
    struct Program {
        is_open: bool,
        said: Vec<Say>,
    }

    fn view(program: &Program) -> Element<'_, Say> {
        let content = column![
            Button::new("one").on_press(Say::Below(1)),
            Button::new("two").on_press(Say::Below(2)),
            Button::new("three").on_press(Say::Below(3)),
        ];
        let dialog = column![
            Button::new("yes").on_press(Say::Yes),
            Button::new("no").on_press(Say::No),
        ];
        Modal::new(content, program.is_open.then(|| dialog.into()))
            .window()
            .on_escape(Say::Escape)
            .on_enter(Say::Enter)
            .into()
    }

    fn screen() -> Screen<Program, Say> {
        let update = |program: &mut Program, say| program.said.push(say);
        Screen::new(Size::new(300.0, 200.0), Program::default(), view, update)
    }

    /// Which button has the keyboard: what Space presses.
    fn pressed(screen: &mut Screen<Program, Say>) -> Option<Say> {
        screen.key(Named::Space);
        screen.state.said.pop()
    }

    /// What has the keyboard comes into view, and what is in view stays where it is.
    #[test]
    fn the_tab_key_brings_a_hidden_widget_into_view() {
        fn view(_: &Vec<u8>) -> Element<'_, u8> {
            let row = |at| Button::new("a row").on_press(at).into();
            let rows = scrollable(iced::widget::column((0..40).map(row)));
            let content = column![
                Button::new("above").on_press(100),
                rows.height(100),
                Button::new("below").on_press(101),
            ];
            Modal::new(content, None).window().into()
        }
        let update = |said: &mut Vec<u8>, say| said.push(say);
        let mut screen = Screen::new(Size::new(300.0, 200.0), Vec::new(), view, update);
        let top = screen.find("above").expect("a button").height;
        // The row that a click in the middle of the view comes to.
        let seen = |screen: &mut Screen<Vec<u8>, u8>| {
            screen.click(Point::new(20.0, top + 60.0));
            screen.state.pop().expect("a row")
        };
        let at_first = seen(&mut screen);
        let mut screen = Screen::new(Size::new(300.0, 200.0), Vec::new(), view, update);
        for _ in 0..3 {
            screen.key(Named::Tab);
        }
        screen.key(Named::Space);
        assert_eq!(screen.state.pop(), Some(1));
        assert_eq!(seen(&mut screen), at_first);
        for _ in at_first..30 {
            screen.key(Named::Tab);
        }
        screen.key(Named::Space);
        assert_eq!(screen.state.pop(), Some(30));
        let there = seen(&mut screen);
        assert!((28..=32).contains(&there), "{there}");
        // Beyond the last one nothing has to be scrolled, and from there it goes on at the top.
        for _ in there..39 {
            screen.key(Named::Tab);
        }
        for expected in [101, 100, 0] {
            screen.key(Named::Tab);
            screen.key(Named::Space);
            assert_eq!(screen.state.pop(), Some(expected));
        }
        assert_eq!(seen(&mut screen), at_first);
    }

    #[test]
    fn the_tab_key_goes_round() {
        let mut screen = screen();
        assert_eq!(pressed(&mut screen), None);
        for expected in [1, 2, 3, 1] {
            screen.key(Named::Tab);
            assert_eq!(pressed(&mut screen), Some(Say::Below(expected)));
        }
        screen.hold(Modifiers::SHIFT);
        for expected in [3, 2] {
            screen.key(Named::Tab);
            assert_eq!(pressed(&mut screen), Some(Say::Below(expected)));
        }
        // With Ctrl it is a key of its own.
        screen.hold(Modifiers::CTRL);
        screen.key(Named::Tab);
        screen.hold(Modifiers::default());
        assert_eq!(pressed(&mut screen), Some(Say::Below(2)));
        // A click on nothing leaves the keyboard where it is, and its frame there. One on a button brings it along.
        let before = screen.paint();
        screen.click(Point::new(290.0, 190.0));
        assert_eq!(pressed(&mut screen), Some(Say::Below(2)));
        assert_eq!(screen.paint(), before);
        screen.click_on("three");
        assert_eq!(screen.state.said.pop(), Some(Say::Below(3)));
        assert_eq!(pressed(&mut screen), Some(Say::Below(3)));
    }

    #[test]
    fn nothing_below_a_dialog_hears_anything() {
        let mut screen = screen();
        screen.key(Named::Tab);
        let below = screen.find("one").unwrap().center();
        screen.state.is_open = true;
        screen.wait(std::time::Duration::ZERO);
        assert!(screen.find("one").is_none() && screen.find("yes").is_some());
        screen.click(below);
        assert_eq!(screen.state.said, []);
        // The dialog's first button has the keyboard, which nothing shows, and Tab stays within the dialog.
        assert_eq!(pressed(&mut screen), Some(Say::Yes));
        let before = screen.paint();
        for _ in 0..2 {
            screen.key(Named::Tab);
        }
        assert_ne!(screen.paint(), before);
        screen.key(Named::Tab);
        assert_eq!(pressed(&mut screen), Some(Say::No));
        screen.key(Named::Tab);
        assert_eq!(pressed(&mut screen), Some(Say::Yes));
        screen.click_on("no");
        assert_eq!(screen.state.said.pop(), Some(Say::No));
        // Afterwards the content is as it was.
        screen.state.is_open = false;
        screen.wait(std::time::Duration::ZERO);
        assert_eq!(pressed(&mut screen), Some(Say::Below(1)));
    }

    #[test]
    fn escape_and_enter_are_for_the_dialog() {
        let mut screen = screen();
        screen.key(Named::Escape);
        screen.key(Named::Enter);
        assert_eq!(screen.state.said, []);
        screen.state.is_open = true;
        screen.wait(std::time::Duration::ZERO);
        screen.key(Named::Escape);
        assert_eq!(screen.state.said.pop(), Some(Say::Escape));
        // A click beside the buttons takes the keyboard from them.
        screen.click(Point::new(5.0, 5.0));
        screen.key(Named::Enter);
        assert!(matches!(
            screen.state.said.pop(),
            Some(Say::Enter | Say::Yes)
        ));
    }

    #[test]
    fn a_dialog_stands_in_the_middle_over_a_shade() {
        let mut screen = screen();
        let before = screen.paint();
        screen.state.is_open = true;
        let after = screen.paint();
        assert_eq!(before[300 * 190 + 290][..3], [255, 255, 255]);
        let [red, green, blue, _] = after[300 * 190 + 290];
        assert!(
            red == green && green == blue && (150..180).contains(&red),
            "{red}"
        );
        let (yes, no) = (screen.find("yes").unwrap(), screen.find("no").unwrap());
        assert!((yes.center().y + no.center().y - 200.0).abs() < 3.0);
    }

    #[test]
    fn what_was_held_when_the_dialog_came_is_let_go() {
        let mut screen = screen();
        screen.point(Point::new(20.0, 10.0));
        screen.press();
        screen.state.is_open = true;
        screen.wait(std::time::Duration::ZERO);
        screen.release();
        screen.state.is_open = false;
        screen.wait(std::time::Duration::ZERO);
        // The button does not wait for the end of that click any more.
        screen.release();
        assert_eq!(screen.state.said, []);
    }

    #[test]
    fn after_the_last_one_comes_the_first() {
        let count = |all, focused| Count {
            all,
            focused,
            is_shown: false,
        };
        assert_eq!(next(&count(3, None), false), 0);
        assert_eq!(next(&count(3, None), true), 2);
        assert_eq!(next(&count(3, Some(2)), false), 0);
        assert_eq!(next(&count(3, Some(0)), true), 2);
        assert_eq!(next(&count(3, Some(1)), false), 2);
        assert_eq!(next(&count(3, Some(1)), true), 0);
        assert_eq!(next(&count(0, None), true), 0);
        assert_eq!(next(&count(0, None), false), 0);
    }
}
