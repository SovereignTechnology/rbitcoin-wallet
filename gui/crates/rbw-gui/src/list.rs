//! The words that complete a line, in a list beside it (`QCompleter`).
//!
//! It never has the keyboard: the line goes on to have it, and the program says which word is marked.

use iced::advanced::{Clipboard, Layout, Shell, layout, mouse, overlay, renderer, widget};
use iced::{Event, Point, Rectangle, Renderer, Size, Theme};

use crate::look::{Paragraph, area, fill, fit, line_height, middle, outline};
use crate::words::{Elide, Line, Style, Words};

/// How many words are in view (`QCompleter::maxVisibleItems`).
const VISIBLE: usize = 7;
/// The space on both sides of a word.
const BESIDE: f32 = 5.0;
/// The words that one notch of the wheel moves.
const WHEEL: f32 = 3.0;

/// The words, the one that is marked, and what a click on one means.
pub(crate) struct List<'a, Message> {
    words: &'a [String],
    marked: Option<usize>,
    on_pick: Box<dyn Fn(usize) -> Message + 'a>,
}

/// What is kept between two drawings.
#[derive(Default)]
pub(crate) struct State {
    words: Words<Paragraph>,
    /// The first word in view.
    top: usize,
    /// The word that was marked when the list was drawn last. Another one is brought into view.
    marked: Option<usize>,
    /// What a touch pad moved short of a word.
    wheel: f32,
}

impl State {
    /// Has the marked word in view, and the last one at the end.
    fn settle(&mut self, words: usize, marked: Option<usize>) {
        if marked != self.marked {
            self.marked = marked;
            self.top = marked.map_or(0, |marked| {
                self.top.clamp(marked.saturating_sub(VISIBLE - 1), marked)
            });
        }
        self.top = self.top.min(words.saturating_sub(VISIBLE));
    }
}

impl<'a, Message> List<'a, Message> {
    pub(crate) fn new(
        words: &'a [String],
        marked: Option<usize>,
        on_pick: impl Fn(usize) -> Message + 'a,
    ) -> List<'a, Message> {
        List {
            words,
            marked,
            on_pick: Box::new(on_pick),
        }
    }

    /// The list, below this line or above it.
    pub(crate) fn overlay<'b>(
        &'b self,
        state: &'b mut State,
        style: Style,
        beside: Rectangle,
    ) -> overlay::Element<'b, Message, Theme, Renderer> {
        state.words.look(style);
        state.settle(self.words.len(), self.marked);
        let words = self.words.iter().skip(state.top).take(VISIBLE);
        let width = beside.width - 2.0 * BESIDE;
        let lines = words.map(|word| state.words.fit(word, width, Elide::Right));
        let lines = lines.collect();
        state.words.sweep();
        overlay::Element::new(Box::new(Shown {
            list: self,
            state,
            lines,
            height: line_height(style),
            beside,
        }))
    }
}

/// The list as it is shown.
struct Shown<'a, Message> {
    list: &'a List<'a, Message>,
    state: &'a mut State,
    /// The words in view.
    lines: Vec<Line<Paragraph>>,
    /// The height of each.
    height: f32,
    beside: Rectangle,
}

impl<Message> Shown<'_, Message> {
    /// Where the words in view are.
    fn places(&self, bounds: Rectangle) -> impl Iterator<Item = (usize, Rectangle)> {
        let (top, height) = (self.state.top, self.height);
        (0..self.lines.len()).map(move |line| {
            let y = bounds.y + 1.0 + line as f32 * height;
            let place = area(bounds.x + 1.0, y, bounds.width - 2.0, height);
            (top + line, place)
        })
    }
}

impl<Message> overlay::Overlay<Message, Theme, Renderer> for Shown<'_, Message> {
    fn layout(&mut self, _renderer: &Renderer, window: Size) -> layout::Node {
        let Rectangle {
            x,
            y,
            width,
            height,
        } = self.beside;
        let size = Size::new(width, self.lines.len() as f32 * self.height + 2.0);
        // Its frame lies on that of the line.
        let y = fit(y + height - 1.0, y + 1.0, size.height, window.height);
        layout::Node::new(size).move_to(Point::new(x, y))
    }

    fn operate(
        &mut self,
        layout: Layout<'_>,
        _renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        for (index, place) in self.places(layout.bounds()) {
            if let Some(word) = self.list.words.get(index) {
                operation.text(None, place, word);
            }
        }
    }

    fn update(
        &mut self,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &Renderer,
        _clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        let Some(at) = cursor.position_over(layout.bounds()) else {
            return;
        };
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(button)) => {
                let mut places = self.places(layout.bounds());
                let word = places.find(|(_, place)| place.contains(at));
                if let (Some((word, _)), mouse::Button::Left) = (word, button) {
                    shell.publish((self.list.on_pick)(word));
                }
                shell.capture_event();
            }
            Event::Mouse(mouse::Event::WheelScrolled { delta }) => {
                let state = &mut *self.state;
                state.wheel -= match *delta {
                    mouse::ScrollDelta::Lines { y, .. } => y * WHEEL,
                    mouse::ScrollDelta::Pixels { y, .. } => y / self.height.max(1.0),
                };
                let by = state.wheel.trunc();
                state.wheel -= by;
                state.top = state.top.saturating_add_signed(by as isize);
                state.settle(self.list.words.len(), self.list.marked);
                shell.request_redraw();
                shell.capture_event();
            }
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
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
        renderer: &mut Renderer,
        theme: &Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
    ) {
        let (bounds, palette) = (layout.bounds(), theme.extended_palette());
        fill(renderer, bounds, palette.background.base.color);
        outline(renderer, bounds, palette.background.strong.color);
        for ((index, place), line) in self.places(bounds).zip(&self.lines) {
            let color = if self.list.marked == Some(index) {
                fill(renderer, place, palette.primary.base.color);
                palette.primary.base.text
            } else {
                palette.background.base.text
            };
            let at = Point::new(place.x + BESIDE - 1.0, middle(place, line.size().height));
            line.draw(renderer, at, color, place);
        }
    }
}
