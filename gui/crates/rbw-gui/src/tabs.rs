//! The strip of titles above the pages of a window (`QTabBar`), and the pages (`QStackedWidget`).

use iced::advanced::text::Renderer as _;
use iced::advanced::{Clipboard, Layout, Shell, Widget, layout, mouse, overlay, renderer, widget};
use iced::keyboard::key::Named;
use iced::keyboard::{self, Key, Modifiers};
use iced::{Element, Event, Length, Point, Rectangle, Renderer, Size, Theme, Vector, window};
use rbw_gui_core::text::mnemonic;

use crate::focus::Keyboard;
use crate::keys::is_letter;
use crate::look::{Paragraph, area, fill, line_height, middle, outline};
use crate::words::{Label, Style, Words};

/// The space on both sides of a title.
const BESIDE: f32 = 12.0;
/// The space above and below it, together.
const ABOVE: f32 = 6.0;

/// The titles of the pages.
#[expect(missing_debug_implementations, reason = "it is made of a closure")]
pub struct Tabs<'a, Message> {
    titles: Vec<&'a str>,
    current: usize,
    on_pick: Box<dyn Fn(usize) -> Message + 'a>,
}

impl<'a, Message> Tabs<'a, Message> {
    /// A strip with these titles, of which one is chosen. Qt's `&` stands before the letter that Alt chooses one by.
    pub fn new(
        titles: Vec<&'a str>,
        current: usize,
        on_pick: impl Fn(usize) -> Message + 'a,
    ) -> Tabs<'a, Message> {
        Tabs {
            titles,
            current,
            on_pick: Box::new(on_pick),
        }
    }

    /// The page that a key chooses.
    fn picked(&self, focused: bool, event: &keyboard::Event) -> Option<usize> {
        let keyboard::Event::KeyPressed {
            key,
            physical_key,
            modifiers,
            ..
        } = event
        else {
            return None;
        };
        let last = self.titles.len().checked_sub(1)?;
        let (before, after) = (self.current.checked_sub(1), self.current + 1);
        let after = Some(after).filter(|at| *at <= last);
        let ctrl = *modifiers == Modifiers::CTRL;
        let back = *modifiers == Modifiers::CTRL | Modifiers::SHIFT;
        match key {
            // From everywhere in the window, round and round.
            Key::Named(Named::Tab) if ctrl => after.or(Some(0)),
            Key::Named(Named::Tab) if back => before.or(Some(last)),
            Key::Named(Named::ArrowLeft) if focused && modifiers.is_empty() => before,
            Key::Named(Named::ArrowRight) if focused && modifiers.is_empty() => after,
            Key::Named(Named::Home) if focused && modifiers.is_empty() => Some(0),
            Key::Named(Named::End) if focused && modifiers.is_empty() => Some(last),
            Key::Character(_) if *modifiers == Modifiers::ALT => {
                self.titles.iter().position(|title| {
                    let (text, letter) = mnemonic(title);
                    letter
                        .and_then(|at| text.chars().nth(at))
                        .is_some_and(|letter| is_letter(key, *physical_key, letter))
                })
            }
            _ => None,
        }
    }
}

/// What is kept between two drawings.
#[derive(Default)]
struct Strip {
    words: Words<Paragraph>,
    labels: Vec<Label<Paragraph>>,
    keyboard: Keyboard,
    over: Option<usize>,
}

impl Strip {
    /// Where each title is, from the left edge of the strip: its beginning and its width.
    fn spans(&self) -> impl Iterator<Item = (usize, f32, f32)> {
        let mut x = 0.0;
        self.labels.iter().enumerate().map(move |(at, label)| {
            let (from, width) = (x, label.size().width.ceil() + 2.0 * BESIDE);
            x += width;
            (at, from, width)
        })
    }

    fn at(&self, x: f32) -> Option<usize> {
        let mut spans = self.spans();
        let title = spans.find(|(_, from, width)| x >= *from && x < from + width);
        title.map(|(at, ..)| at)
    }
}

impl<Message> Widget<Message, Theme, Renderer> for Tabs<'_, Message> {
    fn tag(&self) -> widget::tree::Tag {
        widget::tree::Tag::of::<Strip>()
    }

    fn state(&self) -> widget::tree::State {
        widget::tree::State::new(Strip::default())
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Shrink)
    }

    fn layout(
        &mut self,
        tree: &mut widget::Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let strip = tree.state.downcast_mut::<Strip>();
        let style = Style {
            font: renderer.default_font(),
            size: renderer.default_size(),
        };
        strip.words.look(style);
        let titles = self.titles.iter();
        strip.labels = titles.map(|title| strip.words.label(title)).collect();
        strip.words.sweep();
        let height = line_height(style) + ABOVE;
        let limits = limits.height(height);
        layout::Node::new(limits.resolve(Length::Fill, height, Size::ZERO))
    }

    fn operate(
        &mut self,
        tree: &mut widget::Tree,
        layout: Layout<'_>,
        _renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        let strip = tree.state.downcast_mut::<Strip>();
        let bounds = layout.bounds();
        strip.keyboard.offer(bounds, operation);
        for ((_, x, width), title) in strip.spans().zip(&self.titles) {
            let bounds = area(bounds.x + x, bounds.y, width, bounds.height);
            operation.text(None, bounds, &mnemonic(title).0);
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
        let strip = tree.state.downcast_mut::<Strip>();
        let bounds = layout.bounds();
        let over = cursor
            .position_over(bounds)
            .and_then(|at| strip.at(at.x - bounds.x));
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(button)) => {
                if strip.keyboard.click(over.is_some()) {
                    shell.request_redraw();
                }
                if let (Some(at), mouse::Button::Left) = (over, button) {
                    shell.publish((self.on_pick)(at));
                    shell.capture_event();
                }
            }
            Event::Keyboard(event) if !shell.is_event_captured() => {
                if let Some(at) = self.picked(strip.keyboard.is_here(), event) {
                    shell.publish((self.on_pick)(at));
                    shell.capture_event();
                }
            }
            Event::Mouse(mouse::Event::CursorMoved { .. } | mouse::Event::CursorLeft)
            | Event::Window(window::Event::RedrawRequested(_))
                if strip.over != over =>
            {
                strip.over = over;
                shell.request_redraw();
            }
            _ => {}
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
        viewport: &Rectangle,
    ) {
        let strip = tree.state.downcast_ref::<Strip>();
        let (bounds, palette) = (layout.bounds(), theme.extended_palette());
        let line = palette.background.strong.color;
        let below = bounds.y + bounds.height - 1.0;
        fill(renderer, area(bounds.x, below, bounds.width, 1.0), line);
        for ((at, x, width), label) in strip.spans().zip(&strip.labels) {
            let whole = area(bounds.x + x, bounds.y, width, bounds.height);
            let is_current = at == self.current;
            let ground = if is_current {
                palette.background.base
            } else if strip.over == Some(at) {
                palette.background.weak
            } else {
                palette.background.weakest
            };
            fill(
                renderer,
                area(whole.x, whole.y, width, bounds.height - 1.0),
                ground.color,
            );
            if is_current {
                // The strip's lower line goes around the chosen title, and its upper edge has the color of a choice.
                fill(
                    renderer,
                    area(whole.x + 1.0, below, width - 1.0, 1.0),
                    ground.color,
                );
                let edge = area(whole.x, whole.y, width + 1.0, 2.0);
                fill(renderer, edge, palette.primary.base.color);
                for x in [whole.x, whole.x + width] {
                    fill(renderer, area(x, whole.y, 1.0, bounds.height), line);
                }
                if strip.keyboard.is_shown() {
                    let inner = area(
                        whole.x + 5.0,
                        whole.y + 5.0,
                        width - 9.0,
                        whole.height - 9.0,
                    );
                    outline(renderer, inner, palette.primary.base.color.scale_alpha(0.6));
                }
            }
            let place = Point::new(whole.x + BESIDE, middle(whole, label.size().height));
            label.draw(renderer, place, ground.text, *viewport);
        }
    }
}

impl<'a, Message: 'a> From<Tabs<'a, Message>> for Element<'a, Message> {
    fn from(tabs: Tabs<'a, Message>) -> Element<'a, Message> {
        Element::new(tabs)
    }
}

/// The pages of a window, of which one is seen. The others keep what they know: which row is in view, what is marked.
#[expect(missing_debug_implementations, reason = "it has other widgets in it")]
pub struct Pages<'a, Message> {
    pages: Vec<Element<'a, Message>>,
    current: usize,
}

impl<'a, Message> Pages<'a, Message> {
    /// These pages. There are always the same ones.
    #[must_use]
    pub fn new(pages: Vec<Element<'a, Message>>, current: usize) -> Pages<'a, Message> {
        Pages { pages, current }
    }
}

impl<Message> Widget<Message, Theme, Renderer> for Pages<'_, Message> {
    fn children(&self) -> Vec<widget::Tree> {
        self.pages.iter().map(widget::Tree::new).collect()
    }

    fn diff(&self, tree: &mut widget::Tree) {
        tree.diff_children(&self.pages);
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
        let page = self.pages.get_mut(self.current);
        let Some((page, tree)) = page.zip(tree.children.get_mut(self.current)) else {
            return layout::Node::new(size);
        };
        let page = page.as_widget_mut().layout(tree, renderer, limits);
        layout::Node::with_children(size, vec![page])
    }

    fn operate(
        &mut self,
        tree: &mut widget::Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        let page = self.pages.get_mut(self.current);
        let page = page.zip(tree.children.get_mut(self.current));
        if let Some(((page, tree), layout)) = page.zip(layout.children().next()) {
            let page = page.as_widget_mut();
            page.operate(tree, layout, renderer, operation);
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
        let page = self.pages.get_mut(self.current);
        let page = page.zip(tree.children.get_mut(self.current));
        if let Some(((page, tree), layout)) = page.zip(layout.children().next()) {
            let page = page.as_widget_mut();
            page.update(
                tree, event, layout, cursor, renderer, clipboard, shell, viewport,
            );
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
        let page = self.pages.get(self.current);
        let page = page.zip(tree.children.get(self.current));
        let page = page.zip(layout.children().next());
        page.map_or(mouse::Interaction::None, |((page, tree), layout)| {
            let page = page.as_widget();
            page.mouse_interaction(tree, layout, cursor, viewport, renderer)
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
        let page = self.pages.get(self.current);
        let page = page.zip(tree.children.get(self.current));
        if let Some(((page, tree), layout)) = page.zip(layout.children().next()) {
            let page = page.as_widget();
            page.draw(tree, renderer, theme, style, layout, cursor, viewport);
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
        let page = self.pages.get_mut(self.current)?;
        let tree = tree.children.get_mut(self.current)?;
        let layout = layout.children().next()?;
        let page = page.as_widget_mut();
        page.overlay(tree, layout, renderer, viewport, translation)
    }
}

impl<'a, Message: 'a> From<Pages<'a, Message>> for Element<'a, Message> {
    fn from(pages: Pages<'a, Message>) -> Element<'a, Message> {
        Element::new(pages)
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::column;
    use rbw_gui_core::edit::{Action, Edit};
    use rbw_gui_core::text::Tr;

    use super::*;
    use crate::field::Field;
    use crate::screen::{Focus, Screen};

    const EN: Tr = Tr::english();

    #[derive(Clone, Debug)]
    enum Heard {
        Pick(usize),
        Act(usize, Action),
    }

    /// A program with three pages, each with a line to type in.
    struct Program {
        current: usize,
        lines: [Edit; 3],
    }

    impl Program {
        fn view(&self) -> Element<'_, Heard> {
            let titles = vec!["&Information", "&Console", "&Peers"];
            let lines = self.lines.iter().enumerate();
            let pages = lines.map(|(at, line)| {
                Element::from(Field::new(line, &EN, move |act| Heard::Act(at, act)))
            });
            let pages = Pages::new(pages.collect(), self.current);
            column![Tabs::new(titles, self.current, Heard::Pick), pages].into()
        }

        fn update(&mut self, heard: Heard) {
            match heard {
                Heard::Pick(page) => self.current = page,
                Heard::Act(line, action) => {
                    self.lines[line].perform(action);
                }
            }
        }
    }

    fn screen() -> Screen<Program, Heard> {
        let line = |text: &str| {
            let mut line = Edit::new(99);
            line.set(text);
            line
        };
        let program = Program {
            current: 0,
            lines: [line("one"), line("two"), line("three")],
        };
        let size = Size::new(400.0, 200.0);
        Screen::new(size, program, Program::view, Program::update)
    }

    #[test]
    fn a_click_or_keys_choose_a_page() {
        let mut screen = screen();
        assert!(screen.find("one").is_some() && screen.find("two").is_none());
        screen.click_on("Peers");
        assert_eq!(screen.state.current, 2);
        assert!(screen.find("three").is_some() && screen.find("one").is_none());
        // The strip has the keyboard now.
        screen.key(Named::ArrowRight);
        assert_eq!(screen.state.current, 2);
        screen.key(Named::ArrowLeft);
        assert_eq!(screen.state.current, 1);
        screen.key(Named::Home);
        assert_eq!(screen.state.current, 0);
        screen.key(Named::ArrowLeft);
        assert_eq!(screen.state.current, 0);
        screen.key(Named::End);
        assert_eq!(screen.state.current, 2);
        // From everywhere, also out of a line to type in.
        screen.operate(&mut Focus(1));
        screen.key(Named::ArrowLeft);
        assert_eq!(screen.state.current, 2);
        screen.hold(Modifiers::CTRL);
        for page in [0, 1, 2, 0] {
            screen.key(Named::Tab);
            assert_eq!(screen.state.current, page);
        }
        screen.hold(Modifiers::CTRL | Modifiers::SHIFT);
        screen.key(Named::Tab);
        assert_eq!(screen.state.current, 2);
        screen.hold(Modifiers::ALT);
        screen.letter('c');
        assert_eq!(screen.state.current, 1);
        screen.letter('x');
        assert_eq!(screen.state.current, 1);
        screen.hold(Modifiers::empty());
        screen.letter('p');
        assert_eq!(screen.state.current, 1);
    }

    #[test]
    fn a_page_keeps_what_it_knows_while_another_is_seen() {
        let mut screen = screen();
        screen.operate(&mut Focus(1));
        screen.letter('!');
        screen.state.current = 1;
        // The line of the first page has the keyboard there, and hears nothing here.
        screen.letter('?');
        screen.state.current = 0;
        screen.letter('!');
        assert_eq!(screen.state.lines[0].text(), "one!!");
        assert_eq!(screen.state.lines[1].text(), "two");
        screen.state.current = 9;
        assert!(screen.find("one!!").is_none());
    }

    #[test]
    fn the_chosen_title_looks_different() {
        let mut screen = screen();
        let first = screen.paint();
        screen.state.current = 1;
        let second = screen.paint();
        let at = screen.find("Peers").unwrap().center();
        screen.point(at);
        let over = screen.paint();
        assert!(first != second && second != over);
        // A click gives it the keyboard without a frame. That comes with the Tab key.
        screen.click(at);
        let chosen = screen.paint();
        screen.operate(&mut Focus(9));
        assert!(chosen != over && screen.paint() == chosen);
        screen.operate(&mut Focus(0));
        assert!(screen.paint() != chosen);
    }
}
