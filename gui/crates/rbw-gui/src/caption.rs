//! A text on one line that nobody marks: the name of a value, a heading, or what stands on a button.

use std::borrow::Cow;

use iced::advanced::text::Renderer as _;
use iced::advanced::{Layout, Widget, layout, mouse, renderer, widget};
use iced::{Element, Font, Length, Pixels, Rectangle, Renderer, Size, Theme, font};
use rbw_gui_core::text::mnemonic;

use crate::look::{Paragraph, line_height, middle};
use crate::words::{Elide, Label, Line, Style, Words};

/// A text on one line. Qt's `&` before a letter puts a line below that letter.
#[derive(Clone, Debug)]
pub struct Caption<'a> {
    label: Cow<'a, str>,
    font: Option<Font>,
    bold: bool,
    size: Option<Pixels>,
    width: Length,
}

impl<'a> Caption<'a> {
    /// A text.
    #[must_use]
    pub fn new(label: impl Into<Cow<'a, str>>) -> Caption<'a> {
        Caption {
            label: label.into(),
            font: None,
            bold: false,
            size: None,
            width: Length::Shrink,
        }
    }

    /// Another font than the window's.
    #[must_use]
    pub fn font(mut self, font: Font) -> Caption<'a> {
        self.font = Some(font);
        self
    }

    /// Bold, as a heading is.
    #[must_use]
    pub fn bold(mut self) -> Caption<'a> {
        self.bold = true;
        self
    }

    /// Another size than the window's.
    #[must_use]
    pub fn size(mut self, size: impl Into<Pixels>) -> Caption<'a> {
        self.size = Some(size.into());
        self
    }

    /// Another width than it needs. What does not fit is cut off.
    #[must_use]
    pub fn width(mut self, width: impl Into<Length>) -> Caption<'a> {
        self.width = width.into();
        self
    }
}

/// The text as it is laid out: whole, or cut to the room there is.
enum Laid {
    Whole(Label<Paragraph>),
    Cut(Line<Paragraph>),
}

#[derive(Default)]
struct State {
    words: Words<Paragraph>,
    laid: Option<Laid>,
}

impl<Message> Widget<Message, Theme, Renderer> for Caption<'_> {
    fn tag(&self) -> widget::tree::Tag {
        widget::tree::Tag::of::<State>()
    }

    fn state(&self) -> widget::tree::State {
        widget::tree::State::new(State::default())
    }

    fn size(&self) -> Size<Length> {
        Size::new(self.width, Length::Shrink)
    }

    fn layout(
        &mut self,
        tree: &mut widget::Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let state = tree.state.downcast_mut::<State>();
        let mut font = self.font.unwrap_or_else(|| renderer.default_font());
        if self.bold {
            font.weight = font::Weight::Bold;
        }
        let style = Style {
            font,
            size: self.size.unwrap_or_else(|| renderer.default_size()),
        };
        state.words.look(style);
        let limits = limits.width(self.width);
        let label = state.words.label(&self.label);
        let room = limits.max().width;
        let (laid, width) = if label.size().width.ceil() <= room {
            let width = label.size().width;
            (Laid::Whole(label), width)
        } else {
            let (text, _) = mnemonic(&self.label);
            let line = state.words.fit(&text, room, Elide::Right);
            let width = line.size().width;
            (Laid::Cut(line), width)
        };
        state.laid = Some(laid);
        state.words.sweep();
        let size = Size::new(width.ceil(), line_height(style));
        layout::Node::new(limits.resolve(self.width, Length::Shrink, size))
    }

    fn operate(
        &mut self,
        _tree: &mut widget::Tree,
        layout: Layout<'_>,
        _renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        operation.text(None, layout.bounds(), &mnemonic(&self.label).0);
    }

    fn draw(
        &self,
        tree: &widget::Tree,
        renderer: &mut Renderer,
        _theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_ref::<State>();
        let bounds = layout.bounds();
        let at = |height| iced::Point::new(bounds.x, middle(bounds, height));
        match &state.laid {
            Some(Laid::Whole(label)) => {
                label.draw(
                    renderer,
                    at(label.size().height),
                    style.text_color,
                    *viewport,
                );
            }
            Some(Laid::Cut(line)) => {
                line.draw(
                    renderer,
                    at(line.size().height),
                    style.text_color,
                    *viewport,
                );
            }
            None => {}
        }
    }
}

impl<'a, Message: 'a> From<Caption<'a>> for Element<'a, Message> {
    fn from(caption: Caption<'a>) -> Element<'a, Message> {
        Element::new(caption)
    }
}
