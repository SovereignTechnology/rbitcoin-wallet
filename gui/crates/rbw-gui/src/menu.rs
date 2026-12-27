//! The menu bar, its menus, and the menu that a click opens (`QMenuBar`, `QMenu`).
//!
//! What stands in a menu is data, an [`Entry`] for each line. The program says it anew with every frame, so a menu that
//! is open changes with the node. The menus are drawn inside the window, above all else in it: under Wayland the
//! toolkit cannot open a window of its own for one.
//!
//! They work as in Qt. A click opens a menu, and so does Alt with the underlined letter of its title. The pointer moves
//! from one menu to the next, and a button that was held down chooses where it is let go. The arrow keys, Enter, Escape
//! and the letters do the rest. The keys beside an entry work without the menu.

use std::cell::RefCell;

use iced::advanced::text::Renderer as _;
use iced::advanced::{
    Clipboard, Layout, Renderer as _, Shell, Widget, layout, mouse, overlay, renderer, widget,
};
use iced::keyboard::key::{Named, Physical};
use iced::keyboard::{self, Key, Modifiers};
use iced::{Element, Event, Length, Point, Rectangle, Renderer, Size, Theme, Vector, window};
use rbw_gui_core::text::mnemonic;

use crate::keys::{Keys, is_letter};
use crate::look::{Paragraph, area, fill, fit, icon, line_height, middle, outline};
use crate::words::{Elide, Style, Words};

/// The space on both sides of a title.
const TITLE: f32 = 8.0;
/// The space before the texts of a menu, for the check marks.
const BEFORE: f32 = 24.0;
/// The space after them, for the arrow of a menu within the menu.
const AFTER: f32 = 20.0;
/// The space between the texts and the keys beside them.
const GAP: f32 = 24.0;
/// The height of a separator.
const SEPARATOR: f32 = 7.0;
/// The space on both sides of the text that says more about an entry.
const TIP: f32 = 6.0;
/// How far the pointer must go from where a menu was opened, so that letting the button go chooses something.
const AWAY: f32 = 4.0;

/// A line of a menu.
#[derive(Clone, Debug)]
pub enum Entry<Message> {
    /// Something to choose.
    Action(Action<Message>),
    /// A line between two groups.
    Separator,
    /// A menu of its own, by its title. An empty one cannot be opened.
    Menu(String, Vec<Entry<Message>>),
}

/// Something to choose in a menu.
#[derive(Clone, Debug)]
pub struct Action<Message> {
    text: String,
    keys: Option<String>,
    tip: Option<String>,
    checked: bool,
    message: Option<Message>,
}

impl<Message> Action<Message> {
    /// An entry with this text, which has Qt's `&` before the letter that chooses it.
    pub fn new(text: impl Into<String>, message: Message) -> Action<Message> {
        Action {
            text: text.into(),
            keys: None,
            tip: None,
            checked: false,
            message: Some(message),
        }
    }

    /// The keys that do the same without the menu, as Qt writes them.
    #[must_use]
    pub fn keys(mut self, keys: impl Into<String>) -> Action<Message> {
        self.keys = Some(keys.into());
        self
    }

    /// What it does, in a few words more.
    #[must_use]
    pub fn tip(mut self, tip: impl Into<String>) -> Action<Message> {
        self.tip = Some(tip.into());
        self
    }

    /// Whether it has a check mark.
    #[must_use]
    pub fn checked(mut self, checked: bool) -> Action<Message> {
        self.checked = checked;
        self
    }

    /// Whether it can be chosen.
    #[must_use]
    pub fn enabled(mut self, enabled: bool) -> Action<Message> {
        self.message = self.message.filter(|_| enabled);
        self
    }

    /// Why it cannot be chosen, if there is something.
    #[must_use]
    pub fn unless(self, reason: Option<&str>) -> Action<Message> {
        match reason {
            Some(reason) => self.tip(reason).enabled(false),
            None => self,
        }
    }
}

impl<Message> From<Action<Message>> for Entry<Message> {
    fn from(action: Action<Message>) -> Entry<Message> {
        Entry::Action(action)
    }
}

impl<Message> Entry<Message> {
    fn text(&self) -> &str {
        match self {
            Entry::Action(action) => &action.text,
            Entry::Separator => "",
            Entry::Menu(title, _) => title,
        }
    }

    fn action(&self) -> Option<&Action<Message>> {
        match self {
            Entry::Action(action) => Some(action),
            Entry::Separator | Entry::Menu(..) => None,
        }
    }

    fn keys(&self) -> Option<&str> {
        self.action()?.keys.as_deref()
    }

    fn can_be_chosen(&self) -> bool {
        match self {
            Entry::Action(action) => action.message.is_some(),
            Entry::Separator => false,
            Entry::Menu(_, entries) => !entries.is_empty(),
        }
    }

    fn height(&self, line: f32) -> f32 {
        if matches!(self, Entry::Separator) {
            SEPARATOR
        } else {
            line
        }
    }

    fn has_letter(&self, key: &Key, physical_key: Physical) -> bool {
        let (text, letter) = mnemonic(self.text());
        let letter = letter.and_then(|at| text.chars().nth(at));
        letter.is_some_and(|letter| is_letter(key, physical_key, letter))
    }
}

/// The line after this one, or before it. Separators are passed over, and after the last line comes the first.
fn next<Message>(entries: &[Entry<Message>], from: Option<usize>, down: bool) -> Option<usize> {
    let lines = entries.iter().enumerate();
    let mut lines = lines.filter(|(_, entry)| !matches!(entry, Entry::Separator));
    let mut others = lines.clone();
    let line = if down {
        lines
            .find(|(line, _)| from.is_none_or(|from| *line > from))
            .or_else(|| others.next())
    } else {
        lines
            .rfind(|(line, _)| from.is_none_or(|from| *line < from))
            .or_else(|| others.next_back())
    };
    line.map(|(line, _)| line)
}

/// What the keys that were just pressed stand for.
fn shortcut<'a, Message>(
    entries: &'a [Entry<Message>],
    event: &keyboard::Event,
) -> Option<&'a Message> {
    entries.iter().find_map(|entry| match entry {
        Entry::Action(action) => {
            let keys = Keys::read(action.keys.as_deref()?)?;
            action.message.as_ref().filter(|_| keys.pressed(event))
        }
        Entry::Separator => None,
        Entry::Menu(_, entries) => shortcut(entries, event),
    })
}

/// A menu that a click opened.
struct Popup<Message> {
    at: Point,
    entries: Vec<Entry<Message>>,
    closed: Message,
}

/// What a window holds, with its menus above it.
#[expect(missing_debug_implementations, reason = "it has other widgets in it")]
pub struct Menus<'a, Message> {
    /// The titles.
    bar: Vec<Entry<Message>>,
    keys: Vec<(Keys, Message)>,
    popup: Option<Popup<Message>>,
    content: Element<'a, Message>,
}

impl<'a, Message> Menus<'a, Message> {
    /// A window with these menus in its bar. Without one it has no bar.
    pub fn new(
        bar: Vec<Entry<Message>>,
        content: impl Into<Element<'a, Message>>,
    ) -> Menus<'a, Message> {
        Menus {
            bar,
            keys: Vec::new(),
            popup: None,
            content: content.into(),
        }
    }

    /// Keys that do something no entry stands for, as Qt writes them.
    #[must_use]
    pub fn shortcut(mut self, keys: &str, message: Message) -> Menus<'a, Message> {
        let keys = Keys::read(keys);
        self.keys.extend(keys.map(|keys| (keys, message)));
        self
    }

    /// Shows another menu at this place, until the program hears that it was `closed`.
    #[must_use]
    pub fn popup(
        mut self,
        at: Point,
        entries: Vec<Entry<Message>>,
        closed: Message,
    ) -> Menus<'a, Message> {
        self.popup = Some(Popup {
            at,
            entries,
            closed,
        });
        self
    }
}

/// What is kept between two drawings.
#[derive(Default)]
pub(crate) struct State {
    words: RefCell<Words<Paragraph>>,
    /// The line that is marked in each menu that is open, from the first to the last one opened. For the bar the first
    /// is a title. Empty: none is open.
    way: Vec<Option<usize>>,
    /// Where the menu of a click is.
    popup: Option<Point>,
    /// Where the pointer was when a menu was opened. `None`: it has been elsewhere since, so that letting the button go
    /// chooses something.
    from: Option<Point>,
    /// The title below the pointer.
    over: Option<usize>,
    /// Alt went down, and nothing has happened since.
    alt: bool,
}

impl State {
    /// Opens the menu of a click there, or none.
    pub(crate) fn pop_up(&mut self, at: Option<Point>) {
        self.popup = at;
        self.from = at;
        self.way = at.iter().map(|_| None).collect();
    }

    pub(crate) fn is_open(&self) -> bool {
        !self.way.is_empty()
    }

    /// Marks a line of the menu that was opened last.
    fn mark(&mut self, line: Option<usize>) {
        if let Some(last) = self.way.last_mut() {
            *last = line;
        }
    }
}

/// The height of a line of a menu, and of the bar.
fn height(style: Style) -> f32 {
    line_height(style) + 2.0
}

/// How the texts look.
fn style(renderer: &Renderer) -> Style {
    Style {
        font: renderer.default_font(),
        size: renderer.default_size(),
    }
}

/// A menu that is open.
struct Panel<'a, Message> {
    entries: &'a [Entry<Message>],
    marked: Option<usize>,
    bounds: Rectangle,
    /// The height of a line.
    line: f32,
    /// How wide the keys are.
    keys: f32,
}

impl<'a, Message> Panel<'a, Message> {
    fn new(
        entries: &'a [Entry<Message>],
        marked: Option<usize>,
        words: &mut Words<Paragraph>,
        line: f32,
        place: impl FnOnce(Size) -> Point,
    ) -> Panel<'a, Message> {
        let (mut texts, mut keys, mut height) = (0.0_f32, 0.0_f32, 2.0);
        for entry in entries {
            texts = texts.max(words.label(entry.text()).size().width);
            if let Some(beside) = entry.keys() {
                keys = keys.max(words.line(beside).size().width);
            }
            height += entry.height(line);
        }
        let gap = if keys > 0.0 { GAP } else { 0.0 };
        let size = Size::new((BEFORE + texts + gap + keys + AFTER).ceil(), height);
        Panel {
            entries,
            marked,
            bounds: Rectangle::new(place(size), size),
            line,
            keys,
        }
    }

    /// Its lines, and where they are.
    fn lines(
        &self,
    ) -> impl Iterator<Item = (usize, &'a Entry<Message>, Rectangle)> + use<'a, Message> {
        let Rectangle { x, y, width, .. } = self.bounds;
        let (mut y, line) = (y + 1.0, self.line);
        self.entries.iter().enumerate().map(move |(index, entry)| {
            let place = area(x, y, width, entry.height(line));
            y += place.height;
            (index, entry, place)
        })
    }

    /// The marked line.
    fn marked(&self) -> Option<(&'a Entry<Message>, Rectangle)> {
        let marked = self.marked?;
        let mut lines = self.lines();
        lines.find_map(|(index, entry, place)| (index == marked).then_some((entry, place)))
    }

    fn draw(
        &self,
        renderer: &mut Renderer,
        words: &mut Words<Paragraph>,
        theme: &Theme,
        size: f32,
    ) {
        let palette = theme.extended_palette();
        let edge = palette.background.strong.color;
        fill(renderer, self.bounds, palette.background.base.color);
        outline(renderer, self.bounds, edge);
        for (index, entry, place) in self.lines() {
            let Rectangle {
                x,
                y,
                width,
                height,
            } = place;
            if matches!(entry, Entry::Separator) {
                let y = y + (height / 2.0).floor();
                fill(renderer, area(x + 6.0, y, width - 12.0, 1.0), edge);
                continue;
            }
            let mut color = palette.background.base.text;
            if self.marked == Some(index) {
                let mark = if entry.can_be_chosen() {
                    color = palette.primary.base.text;
                    palette.primary.base.color
                } else {
                    palette.background.weak.color
                };
                fill(renderer, area(x + 1.0, y, width - 2.0, height), mark);
            }
            if !entry.can_be_chosen() {
                color = color.scale_alpha(0.45);
            }
            let label = words.label(entry.text());
            let at = Point::new(x + BEFORE, middle(place, label.size().height));
            label.draw(renderer, at, color, place);
            if let Some(keys) = entry.keys() {
                let at = Point::new((x + width - AFTER - self.keys).round(), at.y);
                words.line(keys).draw(renderer, at, color, place);
            }
            if entry.action().is_some_and(|action| action.checked) {
                let place = area(x, y, BEFORE, height);
                icon(renderer, Renderer::CHECKMARK_ICON, size * 0.8, place, color);
            }
            if matches!(entry, Entry::Menu(..)) {
                let place = area(x + width - AFTER, y, AFTER, height);
                icon(
                    renderer,
                    Renderer::SCROLL_RIGHT_ICON,
                    size * 0.7,
                    place,
                    color,
                );
            }
        }
    }

    /// What there is to say about the marked line, and where: at the right of the menu, at its left, or below it.
    fn tip(&self, words: &mut Words<Paragraph>, window: Size) -> Option<(&'a str, Rectangle)> {
        let (entry, line) = self.marked()?;
        let tip = entry.action()?.tip.as_deref()?;
        let width = (words.line(tip).size().width + 2.0 * TIP).ceil();
        let (menu, width) = (self.bounds, width.min(window.width));
        let beside = fit(menu.x + menu.width + 1.0, menu.x - 1.0, width, window.width);
        let place = area(beside, line.y, width, self.line);
        if !place.intersects(&menu) {
            return Some((tip, place));
        }
        let x = fit(menu.x, window.width, width, window.width);
        let y = fit(
            menu.y + menu.height + 1.0,
            menu.y - 1.0,
            self.line,
            window.height,
        );
        Some((tip, area(x, y, width, self.line)))
    }
}

/// What is at a place of the window.
enum Spot {
    /// This title of the bar.
    Title(usize),
    /// A line of a menu: how many lines are marked before it on the way there, and which one it is.
    Line(usize, usize),
    /// Somewhere else on a menu.
    Menu,
    Elsewhere,
}

/// The menus of a bar, or the one of a click.
struct Tree<'a, Message> {
    /// The titles.
    bar: &'a [Entry<Message>],
    /// What no entry stands for.
    keys: &'a [(Keys, Message)],
    popup: Option<(Point, &'a [Entry<Message>])>,
}

impl<'a, Message> Tree<'a, Message> {
    /// Whether a menu is shown. With a title alone on its way the bar has the keyboard, and nothing else is changed.
    fn is_shown(&self, state: &State) -> bool {
        state.way.len() > usize::from(self.popup.is_none())
    }

    /// Where the pointer is for the widgets below: nowhere while a menu is shown.
    fn cursor_below(&self, state: &State, cursor: mouse::Cursor) -> mouse::Cursor {
        if self.is_shown(state) {
            mouse::Cursor::Unavailable
        } else {
            cursor
        }
    }

    /// The entries of the menu at the end of this way.
    fn at(&self, way: &[Option<usize>]) -> &'a [Entry<Message>] {
        let mut entries = match self.popup {
            Some((_, entries)) => entries,
            None => self.bar,
        };
        for marked in way {
            entries = match marked.and_then(|marked| entries.get(marked)) {
                Some(Entry::Menu(_, entries)) => entries,
                _ => &[],
            };
        }
        entries
    }

    /// Where the titles are.
    fn titles(&self, words: &mut Words<Paragraph>, line: f32) -> Vec<Rectangle> {
        let mut x = 0.0;
        let titles = self.bar.iter().map(|title| {
            let width = (words.label(title.text()).size().width + 2.0 * TITLE).ceil();
            x += width;
            area(x - width, 0.0, width, line)
        });
        titles.collect()
    }

    /// The menus that are open, from the first to the last one opened.
    fn panels(&self, state: &State, style: Style, window: Size) -> Vec<Panel<'a, Message>> {
        let words = &mut *state.words.borrow_mut();
        words.look(style);
        let line = height(style);
        // Where the first one begins, and where it ends when there is no room for it: at the click, or below its title.
        let (corner, end) = match self.popup {
            Some((at, _)) => (at, at),
            None => {
                let title = state.way.first().copied().flatten();
                let title = title.and_then(|title| self.titles(words, line).get(title).copied());
                let x = title.map_or(0.0, |title| title.x);
                (Point::new(x, line), Point::new(window.width, window.height))
            }
        };
        let mut panels: Vec<Panel<'a, Message>> = Vec::new();
        for (depth, marked) in state.way.iter().enumerate().skip(self.titled()) {
            let entries = self.at(state.way.get(..depth).unwrap_or_default());
            let before = panels
                .last()
                .and_then(|menu| Some((menu.bounds, menu.marked()?.1)));
            let (at, other) = match before {
                Some((menu, line)) => (
                    Point::new(menu.x + menu.width - 1.0, line.y - 1.0),
                    Point::new(menu.x + 1.0, window.height),
                ),
                None => (corner, end),
            };
            panels.push(Panel::new(entries, *marked, words, line, |size| {
                Point::new(
                    fit(at.x, other.x, size.width, window.width),
                    fit(at.y, other.y, size.height, window.height),
                )
            }));
        }
        panels
    }

    /// How much of the way is no menu but a title of the bar.
    fn titled(&self) -> usize {
        usize::from(self.popup.is_none())
    }

    fn spot(&self, state: &State, at: Point, style: Style, window: Size) -> Spot {
        let panels = self.panels(state, style, window);
        for (before, panel) in panels.iter().enumerate().rev() {
            if panel.bounds.contains(at) {
                let line = panel.lines().find(|(_, entry, place)| {
                    place.contains(at) && !matches!(entry, Entry::Separator)
                });
                return line.map_or(Spot::Menu, |(line, ..)| {
                    Spot::Line(before + self.titled(), line)
                });
            }
        }
        let titles = self.titles(&mut state.words.borrow_mut(), height(style));
        let title = titles.iter().position(|title| title.contains(at));
        title.map_or(Spot::Elsewhere, Spot::Title)
    }
}

impl<Message: Clone> Tree<'_, Message> {
    /// Opens the menu of a title, with its first line marked or none.
    fn open(&self, state: &mut State, title: usize, marked: bool) {
        state.way = vec![Some(title)];
        let entries = self.at(&state.way);
        if !entries.is_empty() {
            let first = next(entries, None, true);
            state.way.push(first.filter(|_| marked));
        }
    }

    /// Takes the marked line of the last menu: opens the menu it stands for, or closes all and says what it is for.
    fn choose(&self, state: &mut State) -> Option<Message> {
        let (marked, way) = state.way.split_last()?;
        match self.at(way).get((*marked)?)? {
            Entry::Menu(_, entries) if !entries.is_empty() => {
                state.way.push(next(entries, None, true));
                None
            }
            Entry::Action(Action {
                message: Some(message),
                ..
            }) => {
                state.way.clear();
                Some(message.clone())
            }
            _ => None,
        }
    }

    /// Goes to the next title, or to the one before. If a menu was open, its own is open then.
    fn turn(&self, state: &mut State, forward: bool) {
        let title = state.way.first().copied().flatten();
        if let Some(title) = next(self.bar, title, forward) {
            if state.way.len() > 1 {
                self.open(state, title, true);
            } else {
                state.way = vec![Some(title)];
            }
        }
    }

    /// A key while a menu is open, or while the bar has the keyboard.
    fn steer(
        &self,
        state: &mut State,
        key: &Key,
        physical_key: Physical,
        held: Modifiers,
    ) -> Option<Message> {
        let (marked, way) = state.way.split_last()?;
        let (marked, depth, entries) = (*marked, way.len(), self.at(way));
        let bar = self.popup.is_none();
        let on_title = bar && depth == 0;
        // Tab goes down in a menu and to the right in the bar, and with Shift back.
        let tab = Key::Named(match (on_title, held.shift()) {
            (false, false) => Named::ArrowDown,
            (false, true) => Named::ArrowUp,
            (true, false) => Named::ArrowRight,
            (true, true) => Named::ArrowLeft,
        });
        let key = if *key == Key::Named(Named::Tab) {
            &tab
        } else {
            key
        };
        match key {
            Key::Named(Named::Escape) => {
                state.way.pop();
            }
            Key::Named(Named::Enter | Named::Space) if marked.is_none() => {
                state.mark(next(entries, None, true));
            }
            Key::Named(Named::Enter | Named::Space) => return self.choose(state),
            Key::Named(Named::ArrowDown | Named::ArrowUp) if on_title => return self.choose(state),
            Key::Named(Named::ArrowDown) => state.mark(next(entries, marked, true)),
            Key::Named(Named::ArrowUp) => state.mark(next(entries, marked, false)),
            Key::Named(Named::Home) => state.mark(next(entries, None, true)),
            Key::Named(Named::End) => state.mark(next(entries, None, false)),
            Key::Named(Named::ArrowRight) => {
                let inner = marked.and_then(|marked| entries.get(marked));
                if !on_title && matches!(inner, Some(Entry::Menu(..))) {
                    return self.choose(state);
                } else if bar {
                    self.turn(state, true);
                }
            }
            // Out of a menu within a menu, or to the title before.
            Key::Named(Named::ArrowLeft) if depth > self.titled() => {
                state.way.pop();
            }
            Key::Named(Named::ArrowLeft) if bar => self.turn(state, false),
            // With these a letter stands for something else.
            _ if held.intersects(Modifiers::CTRL | Modifiers::LOGO) => {}
            _ => {
                let lines = entries.iter().enumerate();
                let named = lines.filter(|(_, entry)| entry.has_letter(key, physical_key));
                let named: Vec<usize> = named.map(|(line, _)| line).collect();
                let after = named
                    .iter()
                    .find(|line| marked.is_none_or(|marked| **line > marked));
                if let Some(line) = after.or(named.first()) {
                    state.mark(Some(*line));
                    // Of several with the same letter it goes from one to the next.
                    if named.len() == 1 {
                        return self.choose(state);
                    }
                }
            }
        }
        None
    }

    /// What the keys that were just pressed stand for, with an entry or without one.
    fn shortcut(&self, event: &keyboard::Event) -> Option<Message> {
        let mut others = self.keys.iter();
        let other = || others.find_map(|(keys, message)| keys.pressed(event).then_some(message));
        shortcut(self.bar, event).or_else(other).cloned()
    }

    /// The keyboard. Says whether it was for the menus, and what was chosen.
    fn typed(&self, state: &mut State, event: &keyboard::Event) -> (bool, Option<Message>) {
        let open = state.is_open();
        match event {
            keyboard::Event::KeyPressed {
                key: Key::Named(Named::Alt),
                ..
            } => {
                state.alt = !open;
                state.way.clear();
                (open, None)
            }
            // Alt alone goes to the bar.
            keyboard::Event::KeyReleased {
                key: Key::Named(Named::Alt),
                ..
            } => {
                if std::mem::take(&mut state.alt)
                    && !open
                    && let Some(title) = next(self.bar, None, true)
                {
                    state.way = vec![Some(title)];
                }
                (state.is_open(), None)
            }
            keyboard::Event::KeyPressed {
                key,
                physical_key,
                modifiers,
                ..
            } => {
                state.alt = false;
                // As in Qt these keys do nothing while a menu is shown, and work while the bar has the keyboard.
                if !self.is_shown(state)
                    && let Some(message) = self.shortcut(event)
                {
                    state.way.clear();
                    return (true, Some(message));
                }
                if open {
                    let chosen = self.steer(state, key, *physical_key, *modifiers);
                    return (true, chosen);
                }
                if *modifiers == Modifiers::ALT {
                    let mut titles = self.bar.iter();
                    let title = titles.position(|title| title.has_letter(key, *physical_key));
                    if let Some(title) = title {
                        self.open(state, title, true);
                        return (true, None);
                    }
                }
                (false, None)
            }
            keyboard::Event::KeyReleased { .. } => (open, None),
            // Everybody has to know which keys are held.
            keyboard::Event::ModifiersChanged(_) => (false, None),
        }
    }

    /// The mouse, which is at a place where there is this. Says whether it was for the menus, and what was chosen.
    fn pointed(
        &self,
        state: &mut State,
        event: mouse::Event,
        at: Option<Point>,
        spot: &Spot,
    ) -> (bool, Option<Message>) {
        let (open, shown) = (state.is_open(), self.is_shown(state));
        let bar = self.popup.is_none();
        let title = state.way.first().copied().flatten().filter(|_| bar);
        match event {
            mouse::Event::CursorMoved { .. } | mouse::Event::CursorLeft => {
                state.over = match spot {
                    Spot::Title(title) => Some(*title),
                    _ => None,
                };
                let is_away = |from: Point| at.is_none_or(|at| at.distance(from) > AWAY);
                if state.from.is_some_and(is_away) {
                    state.from = None;
                }
                match *spot {
                    Spot::Title(at) if open && bar && title != Some(at) => {
                        if state.way.len() > 1 {
                            self.open(state, at, false);
                        } else {
                            state.way = vec![Some(at)];
                        }
                    }
                    Spot::Line(depth, line) if state.way.get(depth) != Some(&Some(line)) => {
                        state.way.truncate(depth);
                        state.way.push(Some(line));
                        if !self.at(&state.way).is_empty() {
                            state.way.push(None);
                        }
                    }
                    _ => {}
                }
                (shown, None)
            }
            mouse::Event::ButtonPressed(button) => {
                state.alt = false;
                match *spot {
                    Spot::Title(at) if bar && (open || button == mouse::Button::Left) => {
                        if state.way.len() > 1 && title == Some(at) {
                            state.way.clear();
                        } else {
                            self.open(state, at, false);
                        }
                        (true, None)
                    }
                    Spot::Line(..) | Spot::Menu => {
                        state.from = None;
                        (true, None)
                    }
                    Spot::Title(_) | Spot::Elsewhere => {
                        state.way.clear();
                        (shown, None)
                    }
                }
            }
            mouse::Event::ButtonReleased(mouse::Button::Left | mouse::Button::Right) => {
                // Over the title of a menu within the menu it is no choice: that one is open already.
                if let Spot::Line(depth, line) = *spot
                    && state.from.is_none()
                    && state.way.len() == depth + 1
                {
                    state.mark(Some(line));
                    return (true, self.choose(state));
                }
                // Who drags out of a menu wants nothing from it.
                if state.from.is_none() && matches!(spot, Spot::Elsewhere) {
                    state.way.clear();
                }
                (shown, None)
            }
            mouse::Event::ButtonReleased(_) | mouse::Event::WheelScrolled { .. } => (shown, None),
            mouse::Event::CursorEntered => (false, None),
        }
    }

    /// Something happened in the window. Says whether it was for the menus, and what was chosen.
    fn heard(
        &self,
        state: &mut State,
        event: &Event,
        cursor: mouse::Cursor,
        style: Style,
        window: Size,
    ) -> (bool, Option<Message>) {
        match event {
            Event::Keyboard(event) => self.typed(state, event),
            Event::Mouse(event) => {
                let at = cursor.position();
                let spot = at.map_or(Spot::Elsewhere, |at| self.spot(state, at, style, window));
                self.pointed(state, *event, at, &spot)
            }
            // Who goes to another window leaves the menus.
            Event::Window(window::Event::Unfocused) => {
                state.alt = false;
                state.way.clear();
                (false, None)
            }
            Event::Window(_) => (false, None),
            Event::Touch(_) | Event::InputMethod(_) => (state.is_open(), None),
        }
    }
}

impl<Message> Menus<'_, Message> {
    fn tree(&self) -> Tree<'_, Message> {
        let popup = self.popup.as_ref();
        Tree {
            bar: &self.bar,
            keys: &self.keys,
            popup: popup.map(|popup| (popup.at, popup.entries.as_slice())),
        }
    }
}

impl<Message: Clone> Widget<Message, Theme, Renderer> for Menus<'_, Message> {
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
        let state = tree.state.downcast_mut::<State>();
        let popup = self.popup.as_ref().map(|popup| popup.at);
        // The program shows another menu, or none any more.
        if state.popup != popup {
            state.pop_up(popup);
        }
        tree.diff_children(std::slice::from_ref(&self.content));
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
        let window = limits.resolve(Length::Fill, Length::Fill, Size::ZERO);
        let bar = if self.bar.is_empty() {
            0.0
        } else {
            height(style(renderer))
        };
        let below = Size::new(window.width, (window.height - bar).max(0.0));
        let content = tree.children.iter_mut().map(|tree| {
            let content = self.content.as_widget_mut();
            let node = content.layout(tree, renderer, &layout::Limits::new(Size::ZERO, below));
            node.move_to(Point::new(0.0, bar))
        });
        layout::Node::with_children(window, content.collect())
    }

    fn operate(
        &mut self,
        tree: &mut widget::Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        let state = tree.state.downcast_mut::<State>();
        let (words, style) = (state.words.get_mut(), style(renderer));
        words.look(style);
        for (title, place) in self
            .bar
            .iter()
            .zip(self.tree().titles(words, height(style)))
        {
            operation.text(None, place, &mnemonic(title.text()).0);
        }
        for (tree, layout) in tree.children.iter_mut().zip(layout.children()) {
            let content = self.content.as_widget_mut();
            operation.traverse(&mut |operation| {
                content.operate(tree, layout, renderer, operation);
            });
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
        let state = tree.state.downcast_mut::<State>();
        let (way, over) = (state.way.clone(), state.over);
        let window = layout.bounds().size();
        let (is_ours, chosen) = self
            .tree()
            .heard(state, event, cursor, style(renderer), window);
        if way != state.way || over != state.over {
            shell.request_redraw();
        }
        let closed = !way.is_empty() && !state.is_open();
        if let Some(popup) = self.popup.as_ref().filter(|_| closed) {
            shell.publish(popup.closed.clone());
        }
        if let Some(message) = chosen {
            shell.publish(message);
        }
        if is_ours {
            shell.capture_event();
            return;
        }
        let cursor = self.tree().cursor_below(state, cursor);
        for (tree, layout) in tree.children.iter_mut().zip(layout.children()) {
            let content = self.content.as_widget_mut();
            content.update(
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
        if self.tree().is_shown(tree.state.downcast_ref()) {
            return mouse::Interaction::Idle;
        }
        let mut content = tree.children.iter().zip(layout.children());
        content
            .next()
            .map_or(mouse::Interaction::None, |(tree, layout)| {
                let content = self.content.as_widget();
                content.mouse_interaction(tree, layout, cursor, viewport, renderer)
            })
    }

    fn draw(
        &self,
        tree: &widget::Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        look: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_ref::<State>();
        if !self.bar.is_empty() {
            let palette = theme.extended_palette();
            let words = &mut *state.words.borrow_mut();
            let style = style(renderer);
            words.look(style);
            let line = height(style);
            let bar = area(0.0, 0.0, layout.bounds().width, line);
            fill(renderer, bar, palette.background.weaker.color);
            let below = area(0.0, line - 1.0, bar.width, 1.0);
            fill(renderer, below, palette.background.strong.color);
            let marked = state.way.first().copied().flatten();
            let marked = marked.filter(|_| self.popup.is_none());
            let titles = self.bar.iter().zip(self.tree().titles(words, line));
            for (index, (title, place)) in titles.enumerate() {
                let color = if marked == Some(index) {
                    fill(renderer, place, palette.primary.base.color);
                    palette.primary.base.text
                } else {
                    if state.over == Some(index) && !state.is_open() {
                        fill(renderer, place, palette.background.strong.color);
                    }
                    palette.background.weaker.text
                };
                let label = words.label(title.text());
                let at = Point::new(place.x + TITLE, middle(place, label.size().height));
                label.draw(renderer, at, color, bar);
            }
        }
        let cursor = self.tree().cursor_below(state, cursor);
        for (tree, layout) in tree.children.iter().zip(layout.children()) {
            let content = self.content.as_widget();
            content.draw(tree, renderer, theme, look, layout, cursor, viewport);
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
        let state = tree.state.downcast_ref::<State>();
        if self.tree().is_shown(state) {
            let tree = self.tree();
            return Some(overlay::Element::new(Box::new(Open { tree, state })));
        }
        let (tree, layout) = (tree.children.first_mut()?, layout.children().next()?);
        let content = self.content.as_widget_mut();
        content.overlay(tree, layout, renderer, viewport, translation)
    }
}

/// The menus that are open, above all else in the window. What happens there is [`Menus`]' to decide.
struct Open<'a, Message> {
    tree: Tree<'a, Message>,
    state: &'a State,
}

impl<Act> Tree<'_, Act> {
    fn operate(
        &self,
        state: &State,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        let window = layout.bounds().size();
        let panels = self.panels(state, style(renderer), window);
        for (_, entry, place) in panels.iter().flat_map(Panel::lines) {
            if !matches!(entry, Entry::Separator) {
                operation.text(None, place, &mnemonic(entry.text()).0);
            }
            if let Some(keys) = entry.keys() {
                operation.text(None, place, keys);
            }
        }
        let words = &mut state.words.borrow_mut();
        if let Some((tip, place)) = panels.last().and_then(|menu| menu.tip(words, window)) {
            operation.text(None, place, tip);
        }
    }

    fn draw(&self, state: &State, renderer: &mut Renderer, theme: &Theme, layout: Layout<'_>) {
        let (all, style) = (layout.bounds(), style(renderer));
        let panels = self.panels(state, style, all.size());
        let words = &mut *state.words.borrow_mut();
        // Each in a layer of its own: within one all texts are above all areas.
        for panel in &panels {
            renderer.with_layer(all, |renderer| {
                panel.draw(renderer, words, theme, style.size.0);
            });
        }
        let tip = panels.last().and_then(|menu| menu.tip(words, all.size()));
        if let Some((tip, place)) = tip {
            let palette = theme.extended_palette().background;
            let tip = words.fit(tip, place.width - 2.0 * TIP, Elide::Right);
            renderer.with_layer(all, |renderer| {
                fill(renderer, place, palette.weakest.color);
                outline(renderer, place, palette.strong.color);
                let at = Point::new(place.x + TIP, middle(place, tip.size().height));
                tip.draw(renderer, at, palette.weakest.text, place);
            });
        }
    }
}

impl<Message> overlay::Overlay<Message, Theme, Renderer> for Open<'_, Message> {
    fn layout(&mut self, _renderer: &Renderer, window: Size) -> layout::Node {
        layout::Node::new(window)
    }

    fn operate(
        &mut self,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        self.tree.operate(self.state, layout, renderer, operation);
    }

    fn draw(
        &self,
        renderer: &mut Renderer,
        theme: &Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
    ) {
        self.tree.draw(self.state, renderer, theme, layout);
    }
}

/// What a widget does when a line of its own menu was chosen.
type OnChoose<'a, Act, Message> =
    Box<dyn FnMut(Act, &mut dyn Clipboard, &mut Shell<'_, Message>) + 'a>;

/// The menu that a widget has by itself, such as a line to type in.
pub(crate) struct Own<'a, Act, Message> {
    state: &'a mut State,
    entries: Vec<Entry<Act>>,
    on_choose: OnChoose<'a, Act, Message>,
}

impl<'a, Act: Clone + 'a, Message: 'a> Own<'a, Act, Message> {
    /// The menu while it is open.
    pub(crate) fn overlay(
        state: &'a mut State,
        entries: Vec<Entry<Act>>,
        on_choose: impl FnMut(Act, &mut dyn Clipboard, &mut Shell<'_, Message>) + 'a,
    ) -> overlay::Element<'a, Message, Theme, Renderer> {
        overlay::Element::new(Box::new(Own {
            state,
            entries,
            on_choose: Box::new(on_choose),
        }))
    }
}

impl<Act, Message> Own<'_, Act, Message> {
    fn tree(&self) -> Tree<'_, Act> {
        let at = self.state.popup.unwrap_or_default();
        Tree {
            bar: &[],
            keys: &[],
            popup: Some((at, &self.entries)),
        }
    }
}

impl<Act: Clone, Message> overlay::Overlay<Message, Theme, Renderer> for Own<'_, Act, Message> {
    fn layout(&mut self, _renderer: &Renderer, window: Size) -> layout::Node {
        layout::Node::new(window)
    }

    fn operate(
        &mut self,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        self.tree().operate(self.state, layout, renderer, operation);
    }

    fn update(
        &mut self,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        let window = layout.bounds().size();
        let tree = Tree {
            bar: &[],
            keys: &[],
            popup: Some((self.state.popup.unwrap_or_default(), &self.entries)),
        };
        let way = self.state.way.clone();
        let (is_ours, chosen) = tree.heard(self.state, event, cursor, style(renderer), window);
        if way != self.state.way {
            shell.request_redraw();
        }
        if is_ours {
            shell.capture_event();
        }
        if let Some(act) = chosen {
            (self.on_choose)(act, clipboard, shell);
        }
    }

    fn mouse_interaction(
        &self,
        _layout: Layout<'_>,
        _cursor: mouse::Cursor,
        _renderer: &Renderer,
    ) -> mouse::Interaction {
        mouse::Interaction::Idle
    }

    fn draw(
        &self,
        renderer: &mut Renderer,
        theme: &Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
    ) {
        self.tree().draw(self.state, renderer, theme, layout);
    }
}

impl<'a, Message: Clone + 'a> From<Menus<'a, Message>> for Element<'a, Message> {
    fn from(menus: Menus<'a, Message>) -> Element<'a, Message> {
        Element::new(menus)
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::{container, text_input};

    use super::*;
    use crate::screen::{Focus, Screen};

    #[derive(Clone, Debug, PartialEq)]
    enum Say {
        Quit,
        Minimize,
        Show(&'static str),
        Load(&'static str),
        Typed(String),
        Closed,
    }

    /// A program with a line to type in, two menus, and one that a click opens.
    #[derive(Default)]
    struct Program {
        said: Vec<Say>,
        typed: String,
        popup: Option<Point>,
    }

    fn action(text: &str, message: Say) -> Entry<Say> {
        Action::new(text, message).into()
    }

    impl Program {
        fn view(&self) -> Element<'_, Say> {
            let load = vec![
                action("&savings", Say::Load("savings")),
                action("s&pending", Say::Load("spending")),
            ];
            let exit = Action::new("E&xit", Say::Quit)
                .keys("Ctrl+Q")
                .tip("Quit application");
            let peers = Action::new("&Peers", Say::Show("peers")).keys("Ctrl+P");
            let bar = vec![
                Entry::Menu(
                    "&File".to_owned(),
                    vec![
                        Entry::Menu("&Open Wallet".to_owned(), load),
                        Entry::Menu("&Close Wallet".to_owned(), Vec::new()),
                        Entry::Separator,
                        exit.into(),
                    ],
                ),
                Entry::Menu(
                    "&Window".to_owned(),
                    vec![
                        Action::new("&Minimize", Say::Minimize)
                            .keys("Ctrl+M")
                            .into(),
                        action("&Information", Say::Show("information")),
                        peers.unless(Some("There is no node.")).into(),
                    ],
                ),
            ];
            let line = text_input("nothing", &self.typed).on_input(Say::Typed);
            let menus = Menus::new(bar, container(line).padding(100))
                .shortcut("Ctrl+Shift+C", Say::Show("console"));
            let Some(at) = self.popup else {
                return menus.into();
            };
            let entries = vec![
                action("&Copy address", Say::Show("address")),
                action("Ban for 1 &hour", Say::Show("hour")),
                action("Ban for 1 d&ay", Say::Show("day")),
                action("Ban for &a year", Say::Show("year")),
            ];
            menus.popup(at, entries, Say::Closed).into()
        }

        fn update(&mut self, say: Say) {
            match say {
                Say::Typed(text) => self.typed = text,
                Say::Closed => self.popup = None,
                say => self.said.push(say),
            }
        }
    }

    const WINDOW: Size = Size::new(400.0, 300.0);

    fn screen() -> Screen<Program, Say> {
        Screen::new(WINDOW, Program::default(), Program::view, Program::update)
    }

    /// What was said since the last time.
    fn said(screen: &mut Screen<Program, Say>) -> Vec<Say> {
        std::mem::take(&mut screen.state.said)
    }

    /// Alt and a letter.
    fn alt(screen: &mut Screen<Program, Say>, letter: char) {
        screen.hold(Modifiers::ALT);
        screen.letter(letter);
        screen.hold(Modifiers::empty());
    }

    #[test]
    fn a_click_opens_a_menu_and_the_next_one_chooses() {
        let mut screen = screen();
        assert_eq!(screen.find("Exit"), None);
        screen.click_on("File");
        assert!(screen.find("Exit").is_some());
        assert_eq!(said(&mut screen), []);
        screen.click_on("Exit");
        assert_eq!(said(&mut screen), [Say::Quit]);
        assert_eq!(screen.find("Exit"), None);
        // The title closes what it opened.
        screen.click_on("File");
        screen.click_on("File");
        assert_eq!(screen.find("Exit"), None);
        assert_eq!(said(&mut screen), []);
    }

    #[test]
    fn a_button_that_was_held_down_chooses_where_it_is_let_go() {
        let mut screen = screen();
        let file = screen.find("File").unwrap().center();
        screen.point(file);
        screen.press();
        let exit = screen.find("Exit").unwrap().center();
        screen.point(exit);
        screen.release();
        assert_eq!(said(&mut screen), [Say::Quit]);
        // Beside the menu it chooses nothing.
        screen.drag(&[file, exit, Point::new(390.0, 290.0)]);
        assert_eq!(screen.find("Exit"), None);
        assert_eq!(said(&mut screen), []);
    }

    #[test]
    fn the_pointer_goes_from_one_menu_to_the_next() {
        let mut screen = screen();
        let window = screen.find("Window").unwrap().center();
        // Not while none is open.
        screen.point(window);
        assert_eq!(screen.find("Information"), None);
        screen.click_on("File");
        screen.point(window);
        assert!(screen.find("Information").is_some());
        assert_eq!(screen.find("Exit"), None);
        screen.click_on("Information");
        assert_eq!(said(&mut screen), [Say::Show("information")]);
    }

    #[test]
    fn a_click_beside_a_menu_only_closes_it() {
        let mut screen = screen();
        let line = Point::new(200.0, 135.0);
        screen.click_on("File");
        assert_eq!(screen.click(line), iced::event::Status::Captured);
        assert_eq!(screen.find("Exit"), None);
        // The line did not get the keyboard by that click, but it does by the next one.
        screen.letter('a');
        assert_eq!(screen.state.typed, "");
        screen.click(line);
        screen.letter('a');
        assert_eq!(screen.state.typed, "a");
        // Who goes to another window leaves the menu too.
        screen.click_on("File");
        screen.event(Event::Window(window::Event::Unfocused));
        assert_eq!(screen.find("Exit"), None);
        assert_eq!(said(&mut screen), []);
    }

    #[test]
    fn what_cannot_be_chosen_says_why() {
        let mut screen = screen();
        let why = "There is no node.";
        screen.click_on("Window");
        assert_eq!(screen.find(why), None);
        screen.click_on("Peers");
        let tip = screen.find(why).unwrap();
        let peers = screen.find("Peers").unwrap();
        assert!(tip.x > peers.x + peers.width && tip.y == peers.y, "{tip:?}");
        // The menu is still open, and nothing was chosen, by its keys neither.
        assert!(screen.find("Information").is_some());
        screen.key(Named::Escape);
        screen.key(Named::Escape);
        screen.hold(Modifiers::CTRL);
        screen.letter('p');
        assert_eq!(said(&mut screen), []);
        // Where there is no room beside the menu it stands below it.
        screen.hold(Modifiers::empty());
        screen.resize(Size::new(240.0, 300.0));
        screen.click_on("Window");
        screen.click_on("Peers");
        let (tip, peers) = (screen.find(why).unwrap(), screen.find("Peers").unwrap());
        assert!(tip.y >= peers.y + peers.height, "{tip:?} {peers:?}");
        assert!(tip.x >= 0.0 && tip.x + tip.width <= 240.0, "{tip:?}");
    }

    #[test]
    fn the_keyboard_does_all_the_pointer_does() {
        let mut screen = screen();
        screen.operate(&mut Focus(0));
        // Alt goes to the bar, and Enter opens the menu with its first line marked.
        screen.key(Named::Alt);
        assert_eq!(screen.find("Exit"), None);
        screen.key(Named::Enter);
        assert!(screen.find("Exit").is_some());
        // The separator is no line.
        screen.key(Named::ArrowDown);
        screen.key(Named::ArrowDown);
        screen.key(Named::Enter);
        assert_eq!(said(&mut screen), [Say::Quit]);
        // Up from the first line is the last one, and down from there the first.
        alt(&mut screen, 'w');
        for (keys, line) in [
            ([Named::ArrowUp, Named::ArrowUp], "information"),
            ([Named::End, Named::ArrowDown], "minimize"),
        ] {
            for key in keys {
                screen.key(key);
            }
            screen.key(Named::Enter);
            match said(&mut screen).as_slice() {
                [Say::Show(said)] => assert_eq!(*said, line),
                [Say::Minimize] => assert_eq!("minimize", line),
                said => panic!("{line}: {said:?}"),
            }
            alt(&mut screen, 'w');
        }
        // To the menu beside it, and back over the end of the bar.
        screen.key(Named::ArrowRight);
        assert!(screen.find("Exit").is_some());
        screen.key(Named::ArrowLeft);
        assert!(screen.find("Information").is_some());
        // Escape closes the menu, and once more leaves the bar. Only then the line hears the keyboard again.
        screen.key(Named::Escape);
        assert_eq!(screen.find("Information"), None);
        screen.letter('z');
        assert_eq!(screen.state.typed, "");
        screen.key(Named::Escape);
        screen.letter('z');
        assert_eq!(screen.state.typed, "z");
        // Tab is the arrow down in a menu and the one to the right in the bar, and with Shift the other ones.
        alt(&mut screen, 'w');
        screen.key(Named::Tab);
        screen.key(Named::Enter);
        assert_eq!(said(&mut screen), [Say::Show("information")]);
        alt(&mut screen, 'w');
        screen.key(Named::Tab);
        screen.hold(Modifiers::SHIFT);
        screen.key(Named::Tab);
        screen.hold(Modifiers::empty());
        screen.key(Named::Enter);
        assert_eq!(said(&mut screen), [Say::Minimize]);
        screen.key(Named::Alt);
        screen.key(Named::Tab);
        screen.key(Named::Enter);
        assert!(screen.find("Information").is_some());
        screen.key(Named::Escape);
        screen.hold(Modifiers::SHIFT);
        screen.key(Named::Tab);
        screen.hold(Modifiers::empty());
        screen.key(Named::Enter);
        assert!(screen.find("Exit").is_some());
        screen.key(Named::Escape);
        screen.key(Named::Escape);
        // Enter in a menu that the pointer opened first marks a line.
        screen.click_on("Window");
        screen.key(Named::Enter);
        assert_eq!(said(&mut screen), []);
        screen.key(Named::Enter);
        assert_eq!(said(&mut screen), [Say::Minimize]);
        // Alt with something else is not Alt alone.
        screen.hold(Modifiers::ALT);
        screen.event(Event::Keyboard(keyboard::Event::ModifiersChanged(
            Modifiers::ALT,
        )));
        screen.letter('q');
        screen.hold(Modifiers::empty());
        screen.letter('y');
        assert_eq!(screen.state.typed, "zy");
        assert_eq!(said(&mut screen), []);
    }

    #[test]
    fn the_letters_of_an_open_menu_choose() {
        let mut screen = screen();
        alt(&mut screen, 'f');
        screen.letter('x');
        assert_eq!(said(&mut screen), [Say::Quit]);
        // A letter that no line has, and one whose line cannot be chosen.
        alt(&mut screen, 'f');
        screen.letter('z');
        screen.letter('c');
        assert!(screen.find("Exit").is_some());
        screen.key(Named::Alt);
        assert_eq!(screen.find("Exit"), None);
        // Two lines with the same letter take turns.
        screen.state.popup = Some(Point::new(10.0, 50.0));
        for (times, chosen) in [(1, "day"), (2, "year"), (3, "day")] {
            screen.state.popup = Some(Point::new(10.0, 50.0));
            screen.wait(std::time::Duration::ZERO);
            for _ in 0..times {
                screen.letter('a');
            }
            assert_eq!(said(&mut screen), []);
            screen.key(Named::Enter);
            assert_eq!(said(&mut screen), [Say::Show(chosen)]);
        }
    }

    #[test]
    fn the_keys_beside_an_entry_need_no_menu() {
        let mut screen = screen();
        screen.operate(&mut Focus(0));
        screen.hold(Modifiers::CTRL);
        screen.letter('q');
        screen.letter('m');
        assert_eq!(said(&mut screen), [Say::Quit, Say::Minimize]);
        // Some have no entry at all.
        screen.hold(Modifiers::CTRL | Modifiers::SHIFT);
        screen.letter('C');
        assert_eq!(said(&mut screen), [Say::Show("console")]);
        screen.hold(Modifiers::empty());
        screen.letter('q');
        assert_eq!(said(&mut screen), []);
        assert_eq!(screen.state.typed, "q");
        // An open menu shows them, and hears its letters alone, and those only without Ctrl.
        screen.click_on("File");
        assert!(screen.find("Ctrl+Q").is_some());
        screen.letter('b');
        screen.hold(Modifiers::CTRL | Modifiers::SHIFT);
        screen.letter('C');
        screen.hold(Modifiers::CTRL);
        screen.letter('q');
        screen.letter('x');
        assert_eq!(screen.state.typed, "q");
        assert_eq!(said(&mut screen), []);
    }

    /// Escape closes a menu and leaves the keyboard with the bar. Nothing else is held up by that, as in Qt.
    #[test]
    fn the_bar_with_the_keyboard_is_in_nobodys_way() {
        let mut screen = screen();
        let at_the_bar = |screen: &mut Screen<Program, Say>| {
            screen.click_on("File");
            screen.key(Named::Escape);
            assert_eq!(screen.find("Exit"), None);
        };
        // The keys beside an entry, and those without one. After them the bar has the keyboard no more.
        for (held, letter, says) in [
            (Modifiers::CTRL, 'q', Say::Quit),
            (
                Modifiers::CTRL | Modifiers::SHIFT,
                'C',
                Say::Show("console"),
            ),
        ] {
            at_the_bar(&mut screen);
            screen.hold(held);
            screen.letter(letter);
            screen.hold(Modifiers::empty());
            assert_eq!(said(&mut screen), [says]);
            screen.key(Named::Enter);
            assert_eq!(screen.find("Exit"), None);
        }
        // One click is enough for the line, which hears the keyboard then.
        let line = Point::new(200.0, 135.0);
        at_the_bar(&mut screen);
        screen.click(line);
        screen.letter('a');
        assert_eq!(screen.state.typed, "a");
        // While a menu is open the first click only closes it.
        screen.click(Point::new(390.0, 290.0));
        screen.click_on("File");
        screen.click(line);
        screen.letter('b');
        assert_eq!(screen.state.typed, "a");
    }

    #[test]
    fn a_menu_within_a_menu_opens_beside_it() {
        let mut screen = screen();
        screen.click_on("File");
        assert_eq!(screen.find("savings"), None);
        let open = screen.find("Open Wallet").unwrap();
        screen.point(open.center());
        let savings = screen.find("savings").unwrap();
        assert!(
            savings.x >= open.x + open.width - 1.0,
            "{savings:?} {open:?}"
        );
        assert_eq!(savings.y, open.y);
        // A click on its title keeps it open.
        screen.click_on("Open Wallet");
        screen.click_on("spending");
        assert_eq!(said(&mut screen), [Say::Load("spending")]);
        // Another line of the first menu closes it.
        screen.click_on("File");
        screen.point(open.center());
        let exit = screen.find("Exit").unwrap().center();
        screen.point(exit);
        assert_eq!(screen.find("savings"), None);
        // An empty one does not open.
        screen.click_on("Close Wallet");
        assert!(screen.find("Exit").is_some());
        screen.key(Named::Alt);
        // By the keyboard: into it, out of it, and into it by its letter.
        alt(&mut screen, 'f');
        screen.key(Named::ArrowRight);
        assert!(screen.find("savings").is_some());
        screen.key(Named::ArrowLeft);
        assert_eq!(screen.find("savings"), None);
        assert!(screen.find("Exit").is_some());
        screen.letter('o');
        screen.letter('s');
        assert_eq!(said(&mut screen), [Say::Load("savings")]);
    }

    #[test]
    fn a_menu_within_a_menu_finds_its_room() {
        let mut screen = screen();
        screen.resize(Size::new(200.0, 300.0));
        screen.click_on("File");
        let open = screen.find("Open Wallet").unwrap();
        screen.point(open.center());
        let savings = screen.find("savings").unwrap();
        assert!(
            savings.x >= 0.0 && savings.x + savings.width <= 200.0,
            "{savings:?}"
        );
        screen.click_on("savings");
        assert_eq!(said(&mut screen), [Say::Load("savings")]);
    }

    #[test]
    fn the_menu_of_a_click_begins_at_the_pointer_and_stays_in_the_window() {
        let mut screen = screen();
        for (at, right, below) in [
            (Point::new(20.0, 40.0), true, true),
            (Point::new(390.0, 40.0), false, true),
            (Point::new(20.0, 290.0), true, false),
            (Point::new(399.0, 299.0), false, false),
        ] {
            screen.point(at);
            screen.state.popup = Some(at);
            // The button that opened it is let go, which chooses nothing.
            let release = mouse::Event::ButtonReleased(mouse::Button::Right);
            screen.event(Event::Mouse(release));
            let (first, last) = (
                screen.find("Copy address").unwrap(),
                screen.find("Ban for a year").unwrap(),
            );
            assert!(
                first.x >= 0.0 && first.x + first.width <= WINDOW.width,
                "{first:?}"
            );
            assert!(
                first.y >= 0.0 && last.y + last.height <= WINDOW.height,
                "{last:?}"
            );
            assert_eq!(first.x == at.x, right, "{at:?} {first:?}");
            assert_eq!(first.y >= at.y, below, "{at:?} {first:?}");
            assert_eq!(said(&mut screen), []);
            // A click on a line chooses it, and the menu is closed first.
            screen.click_on("Copy address");
            assert_eq!(said(&mut screen), [Say::Show("address")]);
            assert_eq!(screen.state.popup, None);
            assert_eq!(screen.find("Copy address"), None);
        }
        // The other way: the button stays down until the pointer is there.
        let at = Point::new(20.0, 40.0);
        screen.point(at);
        screen.state.popup = Some(at);
        let hour = screen.find("Ban for 1 hour").unwrap().center();
        screen.point(hour);
        let release = mouse::Event::ButtonReleased(mouse::Button::Right);
        screen.event(Event::Mouse(release));
        assert_eq!(said(&mut screen), [Say::Show("hour")]);
        // And Escape, and a click beside it.
        for leave in [true, false] {
            screen.point(at);
            screen.state.popup = Some(at);
            assert!(screen.find("Copy address").is_some());
            if leave {
                screen.key(Named::Escape);
            } else {
                screen.click(Point::new(390.0, 290.0));
            }
            assert_eq!(screen.state.popup, None);
            assert_eq!(screen.find("Copy address"), None);
        }
        assert_eq!(said(&mut screen), []);
    }

    #[test]
    fn the_marked_line_is_painted_and_what_cannot_be_chosen_is_paler() {
        let mut screen = screen();
        // Beside the text of the line.
        let at = |place: Rectangle| {
            (place.y as usize + 3) * WINDOW.width as usize + place.x as usize + 4
        };
        screen.click_on("Window");
        let (info, peers) = (
            screen.find("Information").unwrap(),
            screen.find("Peers").unwrap(),
        );
        let before = screen.paint();
        assert_eq!(before[at(info)], before[at(peers)]);
        screen.point(info.center());
        let mark = screen.paint()[at(info)];
        assert_ne!(mark, before[at(info)]);
        assert_eq!(screen.paint()[at(peers)], before[at(peers)]);
        screen.point(peers.center());
        let pale = screen.paint()[at(peers)];
        assert!(pale != mark && pale != before[at(peers)]);
        // The darkest spot of each text.
        let darkest = |place: Rectangle| {
            let lines = place.y as usize + 1..(place.y + place.height) as usize - 1;
            let from = place.x as usize + BEFORE as usize;
            let spots = lines.flat_map(|y| (from..from + 60).map(move |x| (x, y)));
            let spots = spots.map(|(x, y)| before[y * WINDOW.width as usize + x]);
            spots
                .map(|[red, green, blue, _]| u32::from(red) + u32::from(green) + u32::from(blue))
                .min()
        };
        assert!(darkest(info) < darkest(peers));
    }
}
