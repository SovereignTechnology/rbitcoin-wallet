//! Texts to read and to copy from: what the console said (`QTextEdit`, read-only), and the values of the node window
//! (`QLabel` with a text that can be marked).
//!
//! A reply of the node can have many megabytes. Where its rows begin is worked out once, from the width of each sign,
//! and only the rows in view are laid out. What moves is always whole rows, so nothing has to be cut off.
//!
//! What is marked, and which row is the first in view, is nothing the program has to know. The widget keeps it.

use std::any::Any;
use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Range;
use std::time::{Duration, Instant};

use iced::advanced::text::Renderer as _;
use iced::advanced::{
    Clipboard, Layout, Shell, Widget, clipboard, layout, mouse, overlay, renderer, widget,
};
use iced::keyboard::key::Named;
use iced::keyboard::{self, Key, Modifiers};
use iced::{
    Color, Element, Event, Font, Length, Pixels, Point, Rectangle, Renderer, Size, Theme, Vector,
    window,
};
use rbw_gui_core::console;
use rbw_gui_core::edit::{Action, Motion, word};
use rbw_gui_core::text::Tr;
use rbw_gui_core::texts::line_edit as texts;
use unicode_segmentation::GraphemeCursor;

use crate::bar::{BAR, Bar, Press};
use crate::keys::is_letter;
use crate::look::{Paragraph, area, fill, icon, middle, outline};
use crate::menu::{self, Entry, Own};
use crate::words::{Line, Style, Words};

/// The space around the text of the console.
const AROUND: f32 = 5.0;
/// How many rows a notch of the wheel moves.
const WHEEL: f32 = 3.0;
/// The longest value that is shown, in bytes. A console shows everything.
const LONGEST: usize = 4096;
/// How long the text stands still when the pointer rests above or below it with the button held.
const SCROLL: Duration = Duration::from_millis(50);
/// How far the pointer must go after a double click to mark something else than the word.
const AWAY: f32 = 4.0;

/// What there is to read.
enum Source<'a> {
    Lines(&'a [console::Line]),
    Value(Cow<'a, str>),
}

impl Source<'_> {
    fn len(&self) -> usize {
        match self {
            Source::Lines(lines) => lines.len(),
            Source::Value(_) => 1,
        }
    }

    /// Something that no other block has: its rows are where they were as long as this is the same.
    fn key(&self, block: usize) -> u64 {
        match self {
            Source::Lines(lines) => lines.get(block).map_or(0, |line| line.number),
            Source::Value(text) => {
                let mut hasher = DefaultHasher::new();
                text.hash(&mut hasher);
                hasher.finish()
            }
        }
    }

    fn text(&self, block: usize) -> &str {
        match self {
            Source::Lines(lines) => lines.get(block).map_or("", |line| &line.text),
            Source::Value(text) => text,
        }
    }

    /// A row in parts of one color each: where each begins.
    fn parts(&self, block: usize, row: &Range<usize>) -> Vec<(usize, Tone)> {
        let Source::Lines(lines) = self else {
            return vec![(row.start, Tone::Plain)];
        };
        let Some(line) = lines.get(block) else {
            return Vec::new();
        };
        let tone = match line.kind {
            console::Kind::Request => Tone::Key,
            console::Kind::Reply => Tone::Plain,
            console::Kind::Error => Tone::Bad,
        };
        let mut parts = vec![(row.start, tone)];
        for (at, style) in &line.styles {
            let (from, to) = (at.start.max(row.start), at.end.min(row.end));
            if from >= to {
                continue;
            }
            let style = match style {
                console::Style::Key => Tone::Key,
                console::Style::Warning => Tone::Bad,
            };
            parts.retain(|(begin, _)| *begin < from);
            parts.push((from, style));
            if to < row.end {
                parts.push((to, tone));
            }
        }
        parts
    }
}

/// What the color of a text says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tone {
    Plain,
    /// The user's own words, and the names of keys and commands.
    Key,
    /// Something went wrong, or a warning.
    Bad,
}

impl Tone {
    /// Qt's colors on a light ground (`core:src/qt/rpcconsole.cpp:876-895`), and others that can be read on a dark one.
    fn color(self, theme: &Theme) -> Color {
        let palette = theme.extended_palette();
        match (self, palette.is_dark) {
            (Tone::Plain, _) => palette.background.base.text,
            (Tone::Key, false) => Color::from_rgb8(0x00, 0x60, 0x60),
            (Tone::Key, true) => Color::from_rgb8(0x58, 0xC4, 0xC4),
            (Tone::Bad, false) => Color::from_rgb8(0xD0, 0x00, 0x00),
            (Tone::Bad, true) => Color::from_rgb8(0xFF, 0x7A, 0x7A),
        }
    }
}

/// A text to read and to copy from.
#[expect(missing_debug_implementations, reason = "it is made of closures")]
pub struct Reader<'a, Message> {
    id: Option<widget::Id>,
    source: Source<'a>,
    tr: &'a Tr,
    width: Length,
    font: Option<Font>,
    size: Option<Pixels>,
    on_type: Option<Box<dyn Fn(Action) -> Message + 'a>>,
    on_enter: Option<Message>,
}

impl<'a, Message> Reader<'a, Message> {
    /// What a console said. It fills the room it is given, and scrolls. New lines come into view by themselves.
    #[must_use]
    pub fn console(lines: &'a [console::Line], tr: &'a Tr) -> Reader<'a, Message> {
        Reader::new(Source::Lines(lines), tr).width(Length::Fill)
    }

    /// A value. It takes as many rows as it needs.
    #[must_use]
    pub fn value(text: impl Into<Cow<'a, str>>, tr: &'a Tr) -> Reader<'a, Message> {
        let mut text = text.into();
        if text.len() > LONGEST {
            let end = text.floor_char_boundary(LONGEST);
            text = Cow::Owned(format!("{}…", text.get(..end).unwrap_or_default()));
        }
        Reader::new(Source::Value(text), tr)
    }

    fn new(source: Source<'a>, tr: &'a Tr) -> Reader<'a, Message> {
        Reader {
            id: None,
            source,
            tr,
            width: Length::Shrink,
            font: None,
            size: None,
            on_type: None,
            on_enter: None,
        }
    }

    /// Its name, for [`page`]. With one the Tab key gets to it.
    #[must_use]
    pub fn id(mut self, id: impl Into<widget::Id>) -> Reader<'a, Message> {
        self.id = Some(id.into());
        self
    }

    /// How wide it is. A value takes only as much as it needs.
    #[must_use]
    pub fn width(mut self, width: impl Into<Length>) -> Reader<'a, Message> {
        self.width = width.into();
        self
    }

    /// Another font than the window's.
    #[must_use]
    pub fn font(mut self, font: Font, size: impl Into<Pixels>) -> Reader<'a, Message> {
        self.font = Some(font);
        self.size = Some(size.into());
        self
    }

    /// What is typed here is for a line elsewhere: what it does there, and what Enter does.
    #[must_use]
    pub fn on_type(
        mut self,
        on_type: impl Fn(Action) -> Message + 'a,
        on_enter: Message,
    ) -> Reader<'a, Message> {
        self.on_type = Some(Box::new(on_type));
        self.on_enter = Some(on_enter);
        self
    }

    fn scrolls(&self) -> bool {
        matches!(self.source, Source::Lines(_))
    }

    fn style(&self, renderer: &Renderer) -> Style {
        Style {
            font: self.font.unwrap_or_else(|| renderer.default_font()),
            size: self.size.unwrap_or_else(|| renderer.default_size()),
        }
    }

    /// The part of the text from one place to another. Between two messages there is a line break.
    fn text(&self, from: Spot, to: Spot) -> String {
        let mut out = String::new();
        for block in from.block..=to.block.min(self.source.len().saturating_sub(1)) {
            let text = self.source.text(block);
            let start = if block == from.block { from.at } else { 0 };
            let end = if block == to.block { to.at } else { text.len() };
            if block > from.block {
                out.push('\n');
            }
            out.push_str(text.get(start..end).unwrap_or_default());
        }
        out
    }

    /// The end of all.
    fn end(&self) -> Spot {
        let block = self.source.len().saturating_sub(1);
        let at = self.source.text(block).len();
        Spot { block, at }
    }
}

/// Scrolls the reader of this name by so many pages, as PageUp and PageDown do in the console's line.
pub fn page<T>(id: impl Into<widget::Id>, pages: isize) -> impl widget::Operation<T> {
    Page {
        id: id.into(),
        pages,
    }
}

struct Page {
    id: widget::Id,
    pages: isize,
}

impl<T> widget::Operation<T> for Page {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn widget::Operation<T>)) {
        operate(self);
    }

    fn custom(&mut self, id: Option<&widget::Id>, _bounds: Rectangle, state: &mut dyn Any) {
        if id == Some(&self.id)
            && let Some(state) = state.downcast_mut::<State>()
        {
            state.scroll(self.pages.saturating_mul(state.page()));
        }
    }
}

/// A place in the texts: which block, and which byte of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Spot {
    block: usize,
    at: usize,
}

/// Where the rows of a text begin.
///
/// A row ends with a line break, or after the last space before the room ends. Spaces take no room there. A word that is
/// longer than a row is cut, but a letter keeps its accents.
fn cut(text: &str, room: f32, mut advance: impl FnMut(char) -> f32) -> Vec<usize> {
    let mut rows = vec![0];
    let mut start = 0;
    let mut width = 0.0;
    // Where the last word of the row begins, and the width of all before it.
    let mut last: Option<(usize, f32)> = None;
    for (at, sign) in text.char_indices() {
        let after = at + sign.len_utf8();
        if sign == '\n' {
            rows.push(after);
            (start, width, last) = (after, 0.0, None);
            continue;
        }
        let wide = advance(sign);
        if sign == ' ' || sign.is_control() {
            width += wide;
            last = Some((after, width));
            continue;
        }
        while width + wide > room {
            let begins = || {
                let row = text.get(start..).unwrap_or_default();
                let mut cursor = GraphemeCursor::new(at - start, row.len(), true);
                sign.is_ascii() || cursor.is_boundary(row, 0).unwrap_or(true)
            };
            let (from, before) = match last.take() {
                Some(place) => place,
                None if at > start && begins() => (at, width),
                None => break,
            };
            rows.push(from);
            (start, width) = (from, width - before);
        }
        width += wide;
    }
    rows
}

/// A block and its rows.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Block {
    key: u64,
    /// How many rows are before it.
    first: usize,
    /// Where its rows begin.
    rows: Vec<usize>,
}

/// The rows of all blocks.
#[derive(Clone, Debug, Default)]
struct Rows {
    blocks: Vec<Block>,
}

impl Rows {
    fn len(&self) -> usize {
        let last = self.blocks.last();
        last.map_or(0, |block| block.first + block.rows.len())
    }

    /// Takes the blocks that there are now. Those that were there already keep their rows, unless all are cut anew.
    /// Returns how many were there.
    fn update(
        &mut self,
        keys: impl Iterator<Item = u64>,
        anew: bool,
        mut cut: impl FnMut(usize) -> Vec<usize>,
    ) -> usize {
        let keys: Vec<u64> = keys.collect();
        let same = self.blocks.iter().zip(&keys);
        let same = same.take_while(|(block, key)| block.key == **key).count();
        let kept = if anew { 0 } else { same };
        self.blocks.truncate(kept);
        for (block, key) in keys.into_iter().enumerate().skip(kept) {
            let first = self.len();
            let rows = cut(block);
            self.blocks.push(Block { key, first, rows });
        }
        same
    }

    /// The block that a row belongs to, and which of its rows it is.
    fn find(&self, row: usize) -> Option<(usize, usize)> {
        let after = self.blocks.partition_point(|block| block.first <= row);
        let block = after.checked_sub(1)?;
        let row = row - self.blocks.get(block)?.first;
        Some((block, row))
    }

    /// The row that a place is in.
    fn row(&self, spot: Spot) -> usize {
        self.blocks.get(spot.block).map_or(0, |block| {
            let after = block.rows.partition_point(|from| *from <= spot.at);
            block.first + after.saturating_sub(1)
        })
    }

    /// Where a row begins.
    fn spot(&self, row: usize) -> Option<Spot> {
        let (block, row) = self.find(row)?;
        let at = *self.blocks.get(block)?.rows.get(row)?;
        Some(Spot { block, at })
    }

    /// The bytes of a row of a text, without what ends it, and whether that is a line break.
    fn bytes(&self, block: usize, row: usize, text: &str) -> Option<(Range<usize>, bool)> {
        let rows = &self.blocks.get(block)?.rows;
        let from = *rows.get(row)?;
        let to = rows.get(row + 1).copied().unwrap_or(text.len());
        let breaks = to > from && text.as_bytes().get(to - 1) == Some(&b'\n');
        Some((from..to - usize::from(breaks), breaks))
    }
}

/// How wide the signs are.
struct Advances {
    ascii: [Option<f32>; 128],
    others: HashMap<char, f32>,
}

impl Default for Advances {
    fn default() -> Advances {
        Advances {
            ascii: [None; 128],
            others: HashMap::new(),
        }
    }
}

impl Advances {
    fn of(&mut self, sign: char, words: &mut Words<Paragraph>) -> f32 {
        // The signs of these three scripts are all alike.
        let sign = match sign {
            '\u{3400}'..='\u{9FFF}' | '\u{20000}'..='\u{3FFFF}' => '一',
            '\u{AC00}'..='\u{D7A3}' => '가',
            sign => sign,
        };
        let measure = || words.line(sign.encode_utf8(&mut [0; 4])).size().width;
        match self.ascii.get_mut(sign as usize) {
            Some(known) => *known.get_or_insert_with(measure),
            None => *self.others.entry(sign).or_insert_with(measure),
        }
    }
}

/// A row in view.
struct Row {
    block: usize,
    bytes: Range<usize>,
    /// It ends with a line break.
    breaks: bool,
    /// Where each part begins, in bytes and in pixels, and how it looks.
    parts: Vec<(usize, f32, Tone, Line<Paragraph>)>,
    /// The time beside the first row of a message.
    time: Option<Line<Paragraph>>,
}

impl Row {
    fn width(&self) -> f32 {
        let last = self.parts.last();
        last.map_or(0.0, |(_, x, _, line)| x + line.size().width)
    }

    /// Where the sign at this byte begins.
    fn place(&self, at: usize) -> f32 {
        let after = self.parts.partition_point(|(from, ..)| *from <= at);
        let part = after.checked_sub(1).and_then(|last| self.parts.get(last));
        part.map_or(0.0, |(from, x, _, line)| x + line.place(at - from))
    }

    /// The byte that is nearest to this place.
    fn nearest(&self, place: f32) -> usize {
        let after = self.parts.partition_point(|(_, x, ..)| *x <= place);
        let part = after.checked_sub(1).and_then(|last| self.parts.get(last));
        part.map_or(self.bytes.start, |(from, x, _, line)| {
            from + line.nearest(place - x)
        })
    }
}

/// What the pointer does while the button is held.
#[derive(Clone, Copy, Debug)]
enum Drag {
    /// It was pressed twice or more here. What that marked stays until the pointer goes away.
    Held(Point),
    Marking,
    /// The scroll bar's handle was taken, so far from its beginning.
    Bar(f32),
}

/// What is kept between two drawings.
#[derive(Default)]
struct State {
    words: Words<Paragraph>,
    /// The time beside a message has the window's font.
    times: Words<Paragraph>,
    advances: Advances,
    /// The width that the rows were cut for, and their height.
    room: f32,
    height: f32,
    /// How wide the times and the icons beside the text are.
    beside: (f32, f32),
    rows: Rows,
    /// How many rows fit into the view, and the first of them.
    view: usize,
    top: usize,
    /// The rows in view, unless something has moved since.
    shown: Vec<Row>,
    stale: bool,
    /// What the wheel turned that was not yet a row.
    spare: f32,
    /// What is marked: from where, and to where the pointer or the cursor went.
    marked: Option<(Spot, Spot)>,
    focused: bool,
    modifiers: Modifiers,
    click: Option<mouse::Click>,
    drag: Option<Drag>,
    /// When the text goes on for a pointer that rests above or below it.
    next: Option<Instant>,
    menu: menu::State,
}

impl State {
    fn last_top(&self) -> usize {
        self.rows.len().saturating_sub(self.view.max(1))
    }

    fn page(&self) -> isize {
        isize::try_from(self.view.max(1)).unwrap_or(isize::MAX)
    }

    fn bar(&self) -> Option<Bar> {
        let length = self.view as f32 * self.height;
        Bar::new(
            length,
            self.view as f32,
            self.rows.len() as f32,
            self.top as f32,
        )
    }

    fn scroll_to(&mut self, top: usize) -> bool {
        let top = top.min(self.last_top());
        self.stale |= top != self.top;
        std::mem::replace(&mut self.top, top) != top
    }

    /// Moves the text by so many rows, and says whether it moved.
    fn scroll(&mut self, by: isize) -> bool {
        self.scroll_to(self.top.saturating_add_signed(by))
    }

    /// The marked part, from its beginning to its end.
    fn marked(&self) -> Option<(Spot, Spot)> {
        let (from, to) = self.marked?;
        (from != to).then_some((from.min(to), from.max(to)))
    }

    /// Lays out the rows in view if they moved.
    fn show(&mut self, source: &Source<'_>) {
        if !std::mem::take(&mut self.stale) {
            return;
        }
        let last = self.top.saturating_add(self.view).min(self.rows.len());
        let mut shown = Vec::with_capacity(last.saturating_sub(self.top));
        for row in self.top..last {
            let Some((block, row)) = self.rows.find(row) else {
                break;
            };
            let text = source.text(block);
            let Some((bytes, breaks)) = self.rows.bytes(block, row, text) else {
                break;
            };
            let begins = source.parts(block, &bytes);
            let mut parts = Vec::with_capacity(begins.len());
            let mut x = 0.0;
            for (part, (from, tone)) in begins.iter().enumerate() {
                let to = begins.get(part + 1).map_or(bytes.end, |next| next.0);
                let line = self.words.line(text.get(*from..to).unwrap_or_default());
                let width = line.size().width;
                parts.push((*from, x, *tone, line));
                x += width;
            }
            let time = match source {
                Source::Lines(lines) if row == 0 => lines.get(block),
                _ => None,
            };
            shown.push(Row {
                block,
                bytes,
                breaks,
                parts,
                time: time.map(|line| self.times.line(&line.time.clock())),
            });
        }
        self.shown = shown;
        self.words.sweep();
        self.times.sweep();
    }

    /// The place in the texts that is nearest to one of the view. `at` is from the top left corner of the text.
    fn nearest(&self, at: Point) -> Spot {
        let row = (at.y / self.height.max(1.0)).max(0.0) as usize;
        let row = self.shown.get(row).or(self.shown.last());
        row.map_or(Spot::default(), |row| Spot {
            block: row.block,
            at: row.nearest(at.x),
        })
    }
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
        self.drag = None;
    }
}

/// What the menu and the keys do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wish {
    Copy,
    All,
}

impl<Message: Clone> Reader<'_, Message> {
    /// Where the text is.
    fn inside(&self, state: &State, bounds: Rectangle) -> Rectangle {
        if !self.scrolls() {
            return bounds;
        }
        let left = AROUND + state.beside.0 + state.beside.1;
        area(
            bounds.x + left,
            bounds.y + AROUND,
            (bounds.width - left - AROUND - BAR).max(0.0),
            (bounds.height - 2.0 * AROUND).max(0.0),
        )
    }

    /// Where the scroll bar is.
    fn track(&self, state: &State, bounds: Rectangle) -> Option<(Bar, Rectangle)> {
        let bar = state.bar().filter(|_| self.scrolls())?;
        let height = state.view as f32 * state.height;
        let x = bounds.x + bounds.width - BAR - 1.0;
        Some((bar, area(x, bounds.y + AROUND, BAR, height)))
    }

    /// Copies what is marked.
    fn copy(&self, marked: Option<(Spot, Spot)>, clipboard: &mut dyn Clipboard) {
        if let Some((from, to)) = marked {
            let text = self.text(from, to);
            clipboard.write(clipboard::Kind::Standard, text.clone());
            clipboard.write(clipboard::Kind::Primary, text);
        }
    }

    /// Gives what is marked to the middle button.
    fn select(&self, marked: Option<(Spot, Spot)>, clipboard: &mut dyn Clipboard) {
        if let Some((from, to)) = marked {
            clipboard.write(clipboard::Kind::Primary, self.text(from, to));
        }
    }

    /// The left button went down on the text.
    fn pressed(&self, state: &mut State, at: Point, inside: Rectangle) {
        state.show(&self.source);
        let spot = state.nearest(at - Vector::new(inside.x, inside.y));
        let click = mouse::Click::new(at, mouse::Button::Left, state.click);
        state.click = Some(click);
        let text = self.source.text(spot.block);
        let part = match click.kind() {
            mouse::click::Kind::Single => {
                let from = state.marked.filter(|_| state.modifiers.shift());
                state.marked = Some((from.map_or(spot, |(from, _)| from), spot));
                state.drag = Some(Drag::Marking);
                return;
            }
            mouse::click::Kind::Double => word(text, spot.at),
            mouse::click::Kind::Triple => {
                let (before, after) = text.split_at_checked(spot.at).unwrap_or((text, ""));
                let from = before.rfind('\n').map_or(0, |at| at + 1);
                from..spot.at + after.find('\n').unwrap_or(after.len())
            }
        };
        let place = |at| Spot { at, ..spot };
        state.marked = Some((place(part.start), place(part.end)));
        state.drag = Some(Drag::Held(at));
    }

    /// The pointer moved, or rests, with the button held. Above and below the text it goes on by more rows the farther
    /// away the pointer is.
    fn dragged(&self, state: &mut State, at: Point, inside: Rectangle) {
        match state.drag {
            None => return,
            Some(Drag::Bar(taken)) => {
                if let Some(bar) = state.bar() {
                    state.scroll_to(bar.drag(taken, at.y - inside.y).round() as usize);
                }
                return;
            }
            Some(Drag::Held(from)) if at.distance(from) < AWAY => return,
            Some(_) => state.drag = Some(Drag::Marking),
        }
        if self.scrolls() {
            let far = |by: f32| (by / 16.0) as isize + 1;
            if at.y < inside.y {
                state.scroll(-far(inside.y - at.y));
            } else if at.y > inside.y + inside.height {
                state.scroll(far(at.y - inside.y - inside.height));
            }
        }
        state.show(&self.source);
        let spot = state.nearest(at - Vector::new(inside.x, inside.y));
        if let Some((_, to)) = &mut state.marked {
            *to = spot;
        }
    }

    /// A key was pressed. Says whether it was for the text, or for the line that hears what is typed here.
    fn typed(
        &self,
        state: &mut State,
        event: &keyboard::Event,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) -> bool {
        let keyboard::Event::KeyPressed {
            key,
            physical_key,
            modifiers,
            text,
            ..
        } = event
        else {
            return false;
        };
        let (ctrl, shift) = (modifiers.control(), modifiers.shift());
        if modifiers.alt() || modifiers.logo() {
            return false;
        }
        let is = |letter| ctrl && !shift && is_letter(key, *physical_key, letter);
        if is('c') || matches!(key, Key::Named(Named::Copy)) || is_insert(key, ctrl) {
            self.copy(state.marked(), clipboard);
            return true;
        }
        if is('a') {
            state.marked = Some((Spot::default(), self.end()));
            self.select(state.marked(), clipboard);
            return true;
        }
        if self.scrolls() {
            let by = match key {
                Key::Named(Named::ArrowUp) => -1,
                Key::Named(Named::ArrowDown) => 1,
                Key::Named(Named::PageUp) => -state.page(),
                Key::Named(Named::PageDown) => state.page(),
                Key::Named(Named::Home) => isize::MIN,
                Key::Named(Named::End) => isize::MAX,
                _ => 0,
            };
            if by != 0 {
                state.scroll(by);
                return true;
            }
        }
        let Some(on_type) = &self.on_type else {
            return false;
        };
        let pastes = matches!(key, Key::Named(Named::Paste)) || is('v') || is_insert(key, shift);
        let action = match key {
            _ if pastes => clipboard
                .read(clipboard::Kind::Standard)
                .map(Action::Insert),
            Key::Named(Named::Enter) if !ctrl && !shift => {
                if let Some(message) = &self.on_enter {
                    shell.publish(message.clone());
                }
                return true;
            }
            Key::Named(Named::Backspace) if !ctrl => Some(Action::Delete(Motion::Left)),
            Key::Named(Named::Delete) if !ctrl && !shift => Some(Action::Delete(Motion::Right)),
            _ => text
                .as_ref()
                .filter(|text| !ctrl && !text.is_empty() && !text.chars().any(char::is_control))
                .map(|text| Action::Insert(text.to_string())),
        };
        let is_ours = action.is_some();
        if let Some(action) = action {
            shell.publish(on_type(action));
        }
        is_ours
    }
}

/// Insert, which copies with Ctrl and pastes with Shift.
fn is_insert(key: &Key, held: bool) -> bool {
    held && matches!(key, Key::Named(Named::Insert))
}

impl<Message: Clone> Widget<Message, Theme, Renderer> for Reader<'_, Message> {
    fn tag(&self) -> widget::tree::Tag {
        widget::tree::Tag::of::<State>()
    }

    fn state(&self) -> widget::tree::State {
        widget::tree::State::new(State::default())
    }

    fn size(&self) -> Size<Length> {
        let height = if self.scrolls() {
            Length::Fill
        } else {
            Length::Shrink
        };
        Size::new(self.width, height)
    }

    fn layout(
        &mut self,
        tree: &mut widget::Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let state = tree.state.downcast_mut::<State>();
        let style = self.style(renderer);
        let is_new = state.words.look(style);
        if is_new {
            state.advances = Advances::default();
            state.height = state.words.line("").size().height.ceil();
        }
        let limits = limits.width(self.width);
        let size = limits.max();
        let room = if self.scrolls() {
            state.times.look(Style {
                font: renderer.default_font(),
                size: style.size,
            });
            let time = state.times.line("00:00:00").size().width.ceil();
            state.beside = (time + AROUND, state.height + AROUND);
            let bounds = Rectangle::with_size(size);
            self.inside(state, bounds).width
        } else {
            size.width
        };

        // The rows are cut anew when they get another width. What was the first row in view stays there, and who had
        // scrolled to the end stays at the end.
        let was_last = state.top > 0 && state.top >= state.last_top();
        let first = state.rows.spot(state.top);
        let last_key = state.rows.blocks.last().map(|block| block.key);
        let anew = is_new || room != state.room;
        state.room = room;
        let State {
            rows,
            words,
            advances,
            ..
        } = &mut *state;
        let is_value = !self.scrolls();
        let source = &self.source;
        let keys = (0..source.len()).map(|block| source.key(block));
        let same = rows.update(keys, anew, |block| {
            let text = source.text(block);
            // In a window without room for anything the text is cut off at the side, instead of standing in a column.
            let room = room.max(4.0 * style.size.0);
            let is_short = is_value && text.len() <= 256 && !text.contains('\n');
            if is_short && words.line(text).size().width <= room {
                return vec![0];
            }
            cut(text, room, |sign| advances.of(sign, words))
        });
        let is_gone = |(from, to): (Spot, Spot)| from.max(to).block >= same;
        if state.marked.is_some_and(is_gone) {
            state.marked = None;
        }

        let height = state.height;
        state.view = if self.scrolls() {
            let inside = self.inside(state, Rectangle::with_size(size));
            (inside.height / height.max(1.0)).floor() as usize
        } else {
            state.rows.len()
        };
        let comes = state.rows.blocks.last().map(|block| block.key) != last_key;
        let top = if last_key.is_some() && (comes || was_last) {
            state.last_top()
        } else if anew {
            first.map_or(0, |first| state.rows.row(first))
        } else {
            state.top
        };
        state.top = top.min(state.last_top());
        state.stale = true;
        state.show(&self.source);

        if self.scrolls() {
            return layout::Node::new(size);
        }
        let width = state.shown.iter().map(Row::width).fold(0.0, f32::max);
        let content = Size::new(width.ceil(), state.rows.len() as f32 * height);
        layout::Node::new(limits.resolve(self.width, Length::Shrink, content))
    }

    fn operate(
        &mut self,
        tree: &mut widget::Tree,
        layout: Layout<'_>,
        _renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        let state = tree.state.downcast_mut::<State>();
        let bounds = layout.bounds();
        if let Some(id) = &self.id {
            operation.focusable(Some(id), bounds, state);
            operation.custom(Some(id), bounds, state);
        }
        state.show(&self.source);
        let inside = self.inside(state, bounds);
        for (index, row) in state.shown.iter().enumerate() {
            let y = inside.y + index as f32 * state.height;
            let bounds = area(inside.x, y, row.width(), state.height);
            let text = self.source.text(row.block).get(row.bytes.clone());
            operation.text(None, bounds, text.unwrap_or_default());
        }
    }

    fn update(
        &mut self,
        tree: &mut widget::Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        _viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_mut::<State>();
        let bounds = layout.bounds();
        let inside = self.inside(state, bounds);
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(button)) => {
                let was = state.focused;
                let Some(at) = cursor.position_over(bounds) else {
                    if was {
                        widget::operation::Focusable::unfocus(state);
                        shell.request_redraw();
                    }
                    return;
                };
                state.focused = true;
                shell.capture_event();
                shell.request_redraw();
                let bar = self.track(state, bounds);
                match (button, bar.filter(|(_, track)| at.x >= track.x)) {
                    (mouse::Button::Left, Some((bar, track))) => match bar.press(at.y - track.y) {
                        Press::Take(taken) => state.drag = Some(Drag::Bar(taken)),
                        Press::Back => {
                            state.scroll(-state.page());
                        }
                        Press::On => {
                            state.scroll(state.page());
                        }
                    },
                    (mouse::Button::Left, None) => self.pressed(state, at, inside),
                    (mouse::Button::Right, _) => state.menu.pop_up(Some(at)),
                    _ => {}
                }
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                if let Some(Drag::Held(_) | Drag::Marking) = state.drag.take() {
                    self.select(state.marked(), clipboard);
                }
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) if state.drag.is_some() => {
                if let Some(at) = cursor.position() {
                    self.dragged(state, at, inside);
                    shell.request_redraw();
                }
            }
            Event::Mouse(mouse::Event::WheelScrolled { delta })
                if self.scrolls() && cursor.is_over(bounds) =>
            {
                state.spare += match delta {
                    mouse::ScrollDelta::Lines { y, .. } => y * WHEEL,
                    mouse::ScrollDelta::Pixels { y, .. } => y / state.height.max(1.0),
                };
                let whole = state.spare.trunc();
                state.spare -= whole;
                if state.scroll(-(whole as isize)) {
                    shell.request_redraw();
                }
                shell.capture_event();
            }
            Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)) => {
                state.modifiers = *modifiers;
            }
            Event::Keyboard(event) if state.focused && !shell.is_event_captured() => {
                if self.typed(state, event, clipboard, shell) {
                    shell.capture_event();
                    shell.request_redraw();
                } else if self.id.is_none() && is_tab(event) {
                    // The next widget gets the keyboard, and does not know of this one.
                    widget::operation::Focusable::unfocus(state);
                    shell.request_redraw();
                }
            }
            Event::Window(window::Event::RedrawRequested(now)) => {
                let above = |at: &Point| at.y < inside.y || at.y > inside.y + inside.height;
                let is_marking = matches!(state.drag, Some(Drag::Marking)) && self.scrolls();
                match cursor.position().filter(above).filter(|_| is_marking) {
                    None => state.next = None,
                    Some(at) => {
                        let next = match state.next {
                            Some(next) if *now < next => next,
                            due => {
                                if due.is_some() {
                                    self.dragged(state, at, inside);
                                }
                                *now + SCROLL
                            }
                        };
                        state.next = Some(next);
                        shell.request_redraw_at(next);
                    }
                }
                state.show(&self.source);
            }
            _ => {}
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
        let state = tree.state.downcast_ref::<State>();
        let bounds = layout.bounds();
        let track = self.track(state, bounds);
        match cursor.position_over(bounds) {
            Some(at) if track.is_none_or(|(_, track)| at.x < track.x) => mouse::Interaction::Text,
            _ => mouse::Interaction::None,
        }
    }

    fn draw(
        &self,
        tree: &widget::Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        use iced::advanced::Renderer as _;
        let state = tree.state.downcast_ref::<State>();
        let (bounds, palette) = (layout.bounds(), theme.extended_palette());
        let inside = self.inside(state, bounds);
        let scrolls = self.scrolls();
        if scrolls {
            let frame = if state.focused {
                palette.primary.base.color
            } else {
                palette.background.strong.color
            };
            fill(renderer, bounds, palette.background.base.color);
            outline(renderer, bounds, frame);
            if let Some((bar, track)) = self.track(state, bounds) {
                bar.draw(renderer, theme, track);
            }
        }
        let marked = state.marked().filter(|_| state.focused);
        let draw = |renderer: &mut Renderer| {
            for (index, row) in state.shown.iter().enumerate() {
                let y = inside.y + index as f32 * state.height;
                let whole = area(inside.x, y, inside.width, state.height);
                if y + state.height < viewport.y || y > viewport.y + viewport.height {
                    continue;
                }
                if let Some(marked) = marked {
                    self.mark(state, row, marked, whole, renderer, theme);
                }
                for (_, x, tone, line) in &row.parts {
                    let color = match tone {
                        Tone::Plain if !scrolls => style.text_color,
                        tone => tone.color(theme),
                    };
                    let at = Point::new(inside.x + x, middle(whole, line.size().height));
                    line.draw(renderer, at, color, *viewport);
                }
                self.margin(state, row, whole, renderer, theme);
            }
        };
        if scrolls {
            renderer.with_layer(bounds, draw);
        } else {
            draw(renderer);
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut widget::Tree,
        _layout: Layout<'b>,
        _renderer: &Renderer,
        _viewport: &Rectangle,
        _translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let state = tree.state.downcast_mut::<State>();
        if !state.menu.is_open() {
            return None;
        }
        let end = (Spot::default(), self.end());
        let is_marked = state.marked().is_some();
        let is_all = state.marked() == Some(end) || end.0 == end.1;
        let copy = menu::Action::new(self.tr.text(&texts::COPY), Wish::Copy).keys("Ctrl+C");
        let all = menu::Action::new(self.tr.text(&texts::SELECT_ALL), Wish::All).keys("Ctrl+A");
        let entries = vec![
            Entry::Action(copy.enabled(is_marked)),
            Entry::Separator,
            Entry::Action(all.enabled(!is_all)),
        ];
        let reader = &*self;
        let State { menu, marked, .. } = state;
        Some(Own::overlay(
            menu,
            entries,
            move |wish, clipboard, shell| {
                if wish == Wish::All {
                    *marked = Some(end);
                }
                let ordered = marked.map(|(from, to)| (from.min(to), from.max(to)));
                match wish {
                    Wish::Copy => reader.copy(ordered, clipboard),
                    Wish::All => reader.select(ordered, clipboard),
                }
                shell.request_redraw();
            },
        ))
    }
}

impl<Message> Reader<'_, Message> {
    /// Draws the ground of what is marked in a row. A line break is as wide as a letter, so that an empty line shows
    /// that it is marked too.
    fn mark(
        &self,
        state: &State,
        row: &Row,
        (from, to): (Spot, Spot),
        whole: Rectangle,
        renderer: &mut Renderer,
        theme: &Theme,
    ) {
        let spot = |at| Spot {
            block: row.block,
            at,
        };
        let is_last = row.bytes.end == self.source.text(row.block).len();
        let goes_on = to > spot(row.bytes.end) && (row.breaks || is_last);
        let from = from.max(spot(row.bytes.start));
        let end = to.min(spot(row.bytes.end));
        if from > end || (from == end && !goes_on) {
            return;
        }
        let x = row.place(from.at);
        let more = if goes_on { state.height / 3.0 } else { 0.0 };
        let width = (row.place(end.at) + more).min(whole.width) - x;
        let ground = area(whole.x + x, whole.y, width.max(0.0), whole.height);
        fill(
            renderer,
            ground,
            theme.extended_palette().primary.weak.color,
        );
    }

    /// Draws the time of a message, and whether it came from the user.
    fn margin(
        &self,
        state: &State,
        row: &Row,
        whole: Rectangle,
        renderer: &mut Renderer,
        theme: &Theme,
    ) {
        use iced::advanced::text::Renderer as Text;
        let (Source::Lines(lines), Some(time)) = (&self.source, &row.time) else {
            return;
        };
        let (times, icons) = state.beside;
        let left = whole.x - icons - times;
        let at = Point::new(left, middle(whole, time.size().height));
        let cell = area(left, whole.y, times, whole.height);
        time.draw(renderer, at, Color::from_rgb8(0x80, 0x80, 0x80), cell);
        let is_request = lines
            .get(row.block)
            .is_some_and(|line| line.kind == console::Kind::Request);
        let (sign, tone) = if is_request {
            (<Renderer as Text>::SCROLL_RIGHT_ICON, Tone::Key)
        } else {
            (<Renderer as Text>::SCROLL_LEFT_ICON, Tone::Plain)
        };
        let square = area(whole.x - icons, whole.y, state.height, state.height);
        let color = tone.color(theme).scale_alpha(0.7);
        icon(renderer, sign, state.height * 0.6, square, color);
    }
}

fn is_tab(event: &keyboard::Event) -> bool {
    matches!(
        event,
        keyboard::Event::KeyPressed {
            key: Key::Named(Named::Tab),
            ..
        }
    )
}

impl<'a, Message: Clone + 'a> From<Reader<'a, Message>> for Element<'a, Message> {
    fn from(reader: Reader<'a, Message>) -> Element<'a, Message> {
        Element::new(reader)
    }
}

#[cfg(test)]
mod tests {
    use iced::Alignment;
    use iced::widget::{Space, column, row};
    use rbw_gui_core::console::{Answer, Console, Kind, Submit};
    use rbw_gui_core::format::LocalTime;

    use super::*;
    use crate::screen::{Focus, Screen};

    const EN: Tr = Tr::english();
    const NOW: LocalTime = LocalTime {
        year: 2026,
        month: 12,
        day: 24,
        weekday: 3,
        hour: 9,
        minute: 5,
        second: 7,
    };

    /// The rows of a text in a font whose signs are all one wide.
    fn rows(text: &str, room: f32) -> Vec<&str> {
        let rows = cut(text, room, |_| 1.0);
        let ends = rows.iter().skip(1).copied().chain([text.len()]);
        let rows = rows.iter().zip(ends);
        rows.map(|(from, to)| &text[*from..to]).collect()
    }

    #[test]
    fn a_row_ends_after_the_last_word_that_fits() {
        assert_eq!(rows("", 9.0), [""]);
        assert_eq!(rows("one\n\ntwo\n", 9.0), ["one\n", "\n", "two\n", ""]);
        // What is exactly as wide as the room fits, and the space after it needs none.
        assert_eq!(rows("one two three", 7.0), ["one two ", "three"]);
        assert_eq!(rows("one two three", 6.0), ["one ", "two ", "three"]);
        assert_eq!(rows("one      two", 4.0), ["one      ", "two"]);
        assert_eq!(rows("          ", 4.0), ["          "]);
        // A word that is longer than a row begins on one of its own, and is cut.
        assert_eq!(rows("a 0123456789 b", 4.0), ["a ", "0123", "4567", "89 b"]);
        assert_eq!(
            rows("  \"hex\": 00ff00ff", 8.0),
            ["  \"hex\": ", "00ff00ff"]
        );
        // Of a sign that is wider than the room there is one on each row.
        assert_eq!(rows("ab", 0.5), ["a", "b"]);
        // A letter keeps its accents, also where they take room.
        assert_eq!(
            rows("e\u{301}e\u{301}e\u{301}", 3.0),
            ["e\u{301}e\u{301}", "e\u{301}"]
        );
        assert_eq!(rows("你好你好", 3.0), ["你好你", "好"]);
    }

    #[test]
    fn a_long_text_is_cut_in_one_go() {
        // Each of the signs in a flag is one letter with the one before, or none: that is up to all before them.
        let flags = "🇸🇻".repeat(20_000);
        assert_eq!(rows(&flags, 40.0).len(), 1_000);
        let accents = format!("e{}", "\u{301}".repeat(1 << 20));
        assert_eq!(rows(&accents, 40.0).len(), 1);
        let hex = "0123456789abcdef".repeat(1 << 16);
        assert_eq!(rows(&hex, 64.0).len(), 1 << 14);
    }

    #[test]
    fn a_row_and_a_place_are_found() {
        let texts = ["one two three", "", "four\nfive"];
        let mut rows = Rows::default();
        let cut = |block: usize| cut(texts[block], 4.0, |_| 1.0);
        assert_eq!(rows.update([1, 2, 3].into_iter(), false, cut), 0);
        // "one ", "two ", "thre", "e", "", "four", "five"
        assert_eq!(rows.len(), 7);
        let found: Vec<_> = (0..8).map(|row| rows.find(row)).collect();
        assert_eq!(found[3..6], [Some((0, 3)), Some((1, 0)), Some((2, 0))]);
        for row in 0..7 {
            let spot = rows.spot(row).unwrap();
            assert_eq!(rows.row(spot), row, "{spot:?}");
        }
        assert_eq!(rows.row(Spot { block: 0, at: 6 }), 1);
        assert_eq!(rows.row(Spot { block: 2, at: 99 }), 6);
        assert_eq!(rows.bytes(0, 0, texts[0]), Some((0..4, false)));
        assert_eq!(rows.bytes(0, 3, texts[0]), Some((12..13, false)));
        assert_eq!(rows.bytes(1, 0, texts[1]), Some((0..0, false)));
        assert_eq!(rows.bytes(2, 0, texts[2]), Some((0..4, true)));
        assert_eq!(rows.bytes(2, 1, texts[2]), Some((5..9, false)));
        assert_eq!((rows.bytes(2, 2, ""), rows.bytes(3, 0, "")), (None, None));

        // Only what is new is cut. A block that went away takes those after it along.
        let mut seen = Vec::new();
        let mut update = |rows: &mut Rows, keys: &[u64], anew| {
            seen.clear();
            let same = rows.update(keys.iter().copied(), anew, |block| {
                seen.push(block);
                vec![0]
            });
            (same, seen.clone())
        };
        assert_eq!(update(&mut rows, &[1, 2, 3, 4], false), (3, vec![3]));
        assert_eq!(rows.len(), 8);
        assert_eq!(update(&mut rows, &[1, 5, 4], false), (1, vec![1, 2]));
        assert_eq!(rows.len(), 6);
        assert_eq!(update(&mut rows, &[1, 5], true), (2, vec![0, 1]));
        assert_eq!(update(&mut rows, &[], false), (0, vec![]));
        assert_eq!((rows.len(), rows.find(0)), (0, None));
    }

    /// What the program heard.
    #[derive(Clone, Debug, PartialEq)]
    enum Heard {
        Type(Action),
        Enter,
    }

    /// A program with a console and two values.
    struct Program {
        console: Console,
        value: String,
        size: f32,
        heard: Vec<Heard>,
    }

    impl Program {
        fn view(&self) -> Element<'_, Heard> {
            let output = Reader::console(self.console.lines(), &EN)
                .id("output")
                .font(Font::with_name("Fira Sans"), self.size)
                .on_type(Heard::Type, Heard::Enter);
            let value = Reader::value(&self.value, &EN);
            let values = row![value, Space::new().width(10), Reader::value("other", &EN)];
            column![values.align_y(Alignment::Start), output].into()
        }

        fn update(&mut self, heard: Heard) {
            self.heard.push(heard);
        }

        /// A command and its answer.
        fn run(&mut self, line: &str, answer: Answer) {
            self.console.edit(Action::All);
            self.console.edit(Action::Insert(line.to_owned()));
            let submit = self.console.submit(&EN, NOW, None);
            assert!(matches!(submit, Submit::Run(_)), "{submit:?}");
            self.console.answered(&EN, NOW, answer);
        }
    }

    const SIZE: Size = Size::new(400.0, 300.0);

    /// A window with a console that said a hundred lines.
    fn screen() -> Screen<Program, Heard> {
        let mut program = Program {
            console: Console::new(&EN, NOW, "rbitcoin-wallet", 13),
            value: "0.21.0".to_owned(),
            size: 13.0,
            heard: Vec::new(),
        };
        let lines: Vec<String> = (0..100).map(|n| format!("row {n}")).collect();
        program.run("echo x", Answer::Reply(lines.join("\n")));
        Screen::new(SIZE, program, Program::view, Program::update)
    }

    impl Screen<Program, Heard> {
        /// The rows of the console in view.
        fn seen(&mut self) -> Vec<String> {
            let texts = self.texts().into_iter();
            texts.map(|(text, _)| text).skip(2).collect()
        }

        fn first(&mut self) -> String {
            self.seen().first().cloned().unwrap_or_default()
        }

        fn last(&mut self) -> String {
            self.seen().last().cloned().unwrap_or_default()
        }

        fn held(&mut self, held: Modifiers, key: impl Into<Key>) {
            self.hold(held);
            self.key(key);
            self.hold(Modifiers::empty());
        }
    }

    #[test]
    fn what_comes_is_seen_and_what_was_read_stays() {
        let mut screen = screen();
        // At first the beginning, as nothing has come since.
        assert!(screen.first().starts_with("Welcome to the rbitcoin-wallet"));
        screen
            .state
            .run("echo y", Answer::Reply("the answer".to_owned()));
        assert_eq!(screen.last(), "the answer");
        // Who has gone back stays there, also in a window of another size and with other letters.
        screen.point(Point::new(200.0, 150.0));
        screen.wheel(-5.0);
        let first = screen.first();
        assert!(first.starts_with("row "), "{first}");
        screen.resize(Size::new(300.0, 200.0));
        assert_eq!(screen.first(), first);
        screen.state.size = 20.0;
        assert_eq!(screen.first(), first);
        screen.wheel(100.0);
        assert_eq!(screen.last(), "the answer");
        // Who is at the end stays there.
        screen.state.size = 13.0;
        assert_eq!(screen.last(), "the answer");
        screen.resize(SIZE);
        assert_eq!(screen.last(), "the answer");
        screen.wheel(-100.0);
        assert!(screen.first().starts_with("Welcome to the rbitcoin-wallet"));
        screen.state.console.clear(&EN, NOW);
        assert!(screen.first().starts_with("Welcome to the rbitcoin-wallet"));
    }

    #[test]
    fn keys_the_bar_and_the_line_scroll_it() {
        let mut screen = screen();
        screen.operate(&mut Focus(0));
        screen.key(Named::End);
        assert_eq!(screen.last(), "row 99");
        let whole = screen.seen().len();
        screen.key(Named::ArrowUp);
        assert_eq!(screen.last(), "row 98");
        screen.key(Named::ArrowDown);
        screen.key(Named::PageUp);
        assert_eq!(screen.last(), format!("row {}", 99 - whole));
        screen.key(Named::PageDown);
        assert_eq!(screen.last(), "row 99");
        // As from the line, which has the keyboard.
        screen.operate(&mut Focus(9));
        screen.operate(&mut page("output", -2));
        assert_eq!(screen.last(), format!("row {}", 99 - 2 * whole));
        screen.operate(&mut page("other", 2));
        assert_eq!(screen.last(), format!("row {}", 99 - 2 * whole));
        screen.operate(&mut page("output", 9));
        assert_eq!(screen.last(), "row 99");

        // The bar: a press above the handle goes back a page, and the handle can be drawn to the beginning.
        let bar = |y: f32| Point::new(SIZE.width - 6.0, y);
        screen.click(bar(30.0));
        assert_eq!(screen.last(), format!("row {}", 99 - whole));
        screen.key(Named::End);
        screen.drag(&[bar(290.0), bar(200.0), bar(0.0)]);
        assert!(screen.first().starts_with("Welcome to the rbitcoin-wallet"));
        assert_eq!(screen.board.selected, None);
        screen.point(bar(100.0));
        assert_ne!(screen.pointer, mouse::Interaction::Text);
        screen.point(Point::new(100.0, 100.0));
        assert_eq!(screen.pointer, mouse::Interaction::Text);
        assert_eq!(screen.state.heard, []);
    }

    #[test]
    fn the_mouse_marks_over_messages_and_the_keys_copy() {
        let mut screen = screen();
        screen
            .state
            .run("uptime", Answer::Reply("123 456".to_owned()));
        let reply = screen.find("123 456").unwrap();
        let request = screen.find("uptime").unwrap();
        let end = Point::new(reply.x + 0.4 * reply.width, reply.center().y);
        screen.drag(&[request.position() + Vector::new(-3.0, 5.0), end]);
        let marked = screen.board.selected.clone().unwrap();
        assert!("uptime\n123 456".starts_with(&marked), "{marked:?}");
        assert!(marked.starts_with("uptime\n1"), "{marked:?}");
        assert_eq!(screen.board.copied, None);
        screen.held(Modifiers::CTRL, Key::Character("c".into()));
        assert_eq!(screen.board.copied, Some(marked));
        // Two clicks mark a word, and three a line.
        screen.click(end);
        screen.click(end);
        assert_eq!(screen.board.selected.as_deref(), Some("123"));
        screen.click(end);
        assert_eq!(screen.board.selected.as_deref(), Some("123 456"));
        // With Shift from where the last click was.
        let row = screen.find("row 98").unwrap();
        screen.click(row.position() + Vector::new(1.0, 5.0));
        screen.hold(Modifiers::SHIFT);
        screen.click(reply.position() + Vector::new(1.0, 5.0));
        screen.hold(Modifiers::empty());
        let marked = screen.board.selected.clone().unwrap();
        assert_eq!(marked, "row 98\nrow 99\nuptime\n");
        // Everything, with what is not in view.
        screen.held(Modifiers::CTRL, Key::Character("a".into()));
        screen.held(Modifiers::CTRL, Named::Insert);
        let copied = screen.board.copied.clone().unwrap();
        assert!(copied.starts_with("Welcome to") && copied.ends_with("row 99\nuptime\n123 456"));
        // A click marks nothing, and what was copied stays.
        screen.click(end);
        screen.held(Modifiers::CTRL, Key::Character("c".into()));
        assert_eq!(screen.board.copied, Some(copied));
    }

    #[test]
    fn what_is_marked_goes_with_its_message() {
        let mut screen = screen();
        screen.operate(&mut Focus(0));
        screen.key(Named::End);
        screen.held(Modifiers::CTRL, Key::Character("a".into()));
        // The messages before are still the same ones.
        screen.state.run("uptime", Answer::Reply("1".to_owned()));
        screen.held(Modifiers::CTRL, Key::Character("c".into()));
        let copied = screen.board.copied.take().unwrap();
        assert!(copied.ends_with("row 99"), "{copied}");
        screen.state.console.clear(&EN, NOW);
        screen.held(Modifiers::CTRL, Key::Character("c".into()));
        assert_eq!(screen.board.copied, None);
    }

    #[test]
    fn beside_the_view_the_text_goes_on_while_the_button_is_held() {
        let mut screen = screen();
        screen.operate(&mut Focus(0));
        screen.key(Named::End);
        screen.point(Point::new(200.0, 150.0));
        screen.press();
        screen.point(Point::new(200.0, 2.0));
        let mut before = screen.first();
        for _ in 0..10 {
            screen.wait(SCROLL);
            screen.wait(SCROLL);
            let first = screen.first();
            assert_ne!(first, before);
            before = first;
        }
        screen.point(Point::new(200.0, 150.0));
        let first = screen.first();
        screen.wait(SCROLL);
        screen.wait(SCROLL);
        assert_eq!(screen.first(), first);
        screen.release();
        assert!(screen.board.selected.is_some());
    }

    #[test]
    fn what_is_typed_there_is_for_the_line() {
        let mut screen = screen();
        // Without the keyboard it hears nothing.
        screen.key(Key::Character("x".into()));
        screen.click(Point::new(200.0, 150.0));
        screen.board.copied = Some("pasted".to_owned());
        screen.key(Key::Character("G".into()));
        screen.key(Named::Space);
        screen.key(Named::Backspace);
        screen.key(Named::Delete);
        screen.held(Modifiers::CTRL, Key::Character("v".into()));
        screen.held(Modifiers::SHIFT, Named::Insert);
        screen.key(Named::Enter);
        let insert = |text: &str| Heard::Type(Action::Insert(text.to_owned()));
        assert_eq!(
            screen.state.heard,
            [
                insert("G"),
                insert(" "),
                Heard::Type(Action::Delete(Motion::Left)),
                Heard::Type(Action::Delete(Motion::Right)),
                insert("pasted"),
                insert("pasted"),
                Heard::Enter,
            ]
        );
        // Neither the keys of the text itself, nor those of the window.
        screen.state.heard.clear();
        for key in [Named::ArrowUp, Named::Home, Named::Tab, Named::F5] {
            screen.key(key);
        }
        for letter in ["c", "a", "i", "t"] {
            screen.held(Modifiers::CTRL, Key::Character(letter.into()));
            screen.held(Modifiers::ALT, Key::Character(letter.into()));
        }
        assert_eq!(screen.state.heard, []);
    }

    #[test]
    fn the_menu_copies_and_marks_everything() {
        let mut screen = screen();
        screen.state.value = "0.21.0 or so".to_owned();
        let value = screen.find("0.21.0 or so").unwrap().center();
        screen.right_click(value);
        // Nothing is marked, so there is nothing to copy.
        screen.click_on("Copy");
        assert_eq!(screen.board.copied, None);
        screen.click_on("Select All");
        assert_eq!(screen.board.selected.as_deref(), Some("0.21.0 or so"));
        assert!(screen.find("Copy").is_none());
        screen.right_click(value);
        screen.click_on("Copy");
        assert_eq!(screen.board.copied.as_deref(), Some("0.21.0 or so"));
        assert!(screen.find("Copy").is_none());
    }

    #[test]
    fn a_value_takes_the_room_it_needs() {
        let mut screen = screen();
        let one = screen.find("0.21.0").unwrap();
        assert_eq!(one.position(), Point::ORIGIN);
        assert_eq!(screen.find("other").unwrap().x, one.width.ceil() + 10.0);
        // It goes on below when it is longer than the window is wide.
        screen.state.value = "a warning ".repeat(12).trim_end().to_owned();
        let texts = screen.texts();
        let rows = texts.iter().filter(|(text, _)| text.contains("warning"));
        let rows: Vec<_> = rows.collect();
        assert!((2..5).contains(&rows.len()), "{rows:?}");
        assert!(rows.iter().all(|(_, at)| at.x == 0.0 && at.width < 400.0));
        // What is marked goes over the rows, and is gone with the value.
        screen.drag(&[Point::new(-5.0, 5.0), Point::new(1.0, 5.0)]);
        screen.drag(&[Point::new(1.0, 5.0), Point::new(390.0, 200.0)]);
        assert_eq!(screen.board.selected.as_ref(), Some(&screen.state.value));
        screen.state.value.push('!');
        screen.held(Modifiers::CTRL, Key::Character("c".into()));
        assert_eq!(screen.board.copied, None);
        // Tab goes on to what comes next, and then the keys are not for the value any more.
        screen.held(Modifiers::CTRL, Key::Character("a".into()));
        screen.key(Named::Tab);
        screen.held(Modifiers::CTRL, Key::Character("c".into()));
        assert_eq!(screen.board.copied, None);
        // Of a value without end the beginning is shown.
        let long = "x".repeat(1 << 20);
        let Source::Value(text) = Reader::<Heard>::value(long, &EN).source else {
            panic!("a value");
        };
        assert_eq!(text.len(), LONGEST + "…".len());
    }

    #[test]
    fn colors_say_whose_words_they_are() {
        let mut screen = screen();
        let lines = screen.state.console.lines().to_vec();
        let parts = |block: usize, row: Range<usize>| Source::Lines(&lines).parts(block, &row);
        let kinds: Vec<Kind> = lines.iter().map(|line| line.kind).collect();
        let request = kinds.iter().rposition(|kind| *kind == Kind::Request);
        assert_eq!(parts(request.unwrap(), 0..4), [(0, Tone::Key)]);
        assert_eq!(parts(kinds.len() - 1, 6..9), [(6, Tone::Plain)]);
        // The keys and the warning in the welcome text, over the whole of it and in a row that begins in one.
        let welcome = &lines[0];
        let [(first, _), .., (warning, _)] = welcome.styles.as_slice() else {
            panic!("{welcome:?}")
        };
        let all = parts(0, 0..welcome.text.len());
        assert_eq!(
            all[..3],
            [
                (0, Tone::Plain),
                (first.start, Tone::Key),
                (first.end, Tone::Plain)
            ]
        );
        assert_eq!(all.last(), Some(&(warning.start, Tone::Bad)));
        let row = first.start + 1..first.end + 2;
        assert_eq!(
            parts(0, row),
            [(first.start + 1, Tone::Key), (first.end, Tone::Plain)]
        );
        assert_eq!(parts(9, 0..1), []);
        // They can be read on either ground.
        for theme in [Theme::Light, Theme::Dark] {
            let ground = theme.extended_palette().background.base.color;
            for tone in [Tone::Plain, Tone::Key, Tone::Bad] {
                let contrast = tone.color(&theme).relative_contrast(ground);
                assert!(contrast > 4.5, "{theme} {tone:?}: {contrast}");
            }
        }
        // What is marked is seen, and only with the keyboard.
        let plain = screen.paint();
        screen.operate(&mut Focus(0));
        screen.held(Modifiers::CTRL, Key::Character("a".into()));
        let marked = screen.paint();
        screen.operate(&mut Focus(9));
        assert!(marked != plain && screen.paint() == plain);
    }

    #[test]
    fn a_reply_of_many_megabytes_is_read_like_any_other() {
        let mut screen = screen();
        let line = "    \"0123456789abcdef0123456789abcdef\",\n";
        let reply = line.repeat(1 << 16);
        screen.state.run("getblock x", Answer::Reply(reply));
        assert_eq!(screen.last(), "");
        screen.operate(&mut Focus(0));
        screen.key(Named::ArrowUp);
        assert!(screen.last().contains("abcdef\","));
        assert!(screen.seen().len() < 30);
        screen.held(Modifiers::CTRL, Key::Character("a".into()));
        let selected = screen.board.selected.as_ref().map(String::len);
        assert!(selected.is_some_and(|bytes| bytes > line.len() << 16));
    }
}
