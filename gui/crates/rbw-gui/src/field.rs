//! A line to type in (`QLineEdit`), with its menu, and with the words that complete it (`QCompleter`).
//!
//! The toolkit's own cannot be the console's: it takes its text apart into signs whenever the program says its view
//! again, and the console takes 16 MiB. It has no undo either, no menu, and nothing for the middle button.
//!
//! The text is the program's, an [`Edit`]. This widget lays out what is in view of it, and says what the user did as an
//! [`Action`]. It has the clipboard: every copy goes to the clipboard and to the selection that the middle button
//! pastes, and what the mouse marks goes to the latter.

use std::ops::Range;
use std::time::{Duration, Instant};

use iced::advanced::text::Renderer as _;
use iced::advanced::{
    Clipboard, InputMethod, Layout, Shell, Widget, clipboard, input_method, layout, mouse, overlay,
    renderer, widget,
};
use iced::keyboard::key::{Named, Physical};
use iced::keyboard::{self, Key, Modifiers};
use iced::{
    Element, Event, Font, Length, Pixels, Point, Rectangle, Renderer, Size, Theme, Vector, window,
};
use rbw_gui_core::edit::{Action, Edit, Motion};
use rbw_gui_core::text::Tr;
use rbw_gui_core::texts::line_edit as texts;

use crate::keys::is_letter;
use crate::list::{self, List};
use crate::look::{Paragraph, area, fill, line_height, middle, outline};
use crate::menu::{self, Entry, Own};
use crate::words::{Elide, Line, Style, Words};

/// The space on both sides of the text.
const BESIDE: f32 = 5.0;
/// The space above and below it, together.
const ABOVE: f32 = 4.0;
/// How long the cursor is seen, and how long it is not (`QStyleHints::cursorFlashTime`).
const BLINK: Duration = Duration::from_millis(500);
/// It stops blinking when nothing was typed for so long.
const REST: Duration = Duration::from_secs(10);
/// How long the text stands still when the pointer rests beside the field with the button held.
const SCROLL: Duration = Duration::from_millis(50);
/// How far the pointer must go after a double click to mark something else than the word.
const AWAY: f32 = 4.0;

/// What a key means to the program.
type OnKey<'a, Message> = Box<dyn Fn(&Key, Modifiers) -> Option<Message> + 'a>;

/// A line to type in.
#[expect(missing_debug_implementations, reason = "it is made of closures")]
pub struct Field<'a, Message> {
    id: Option<widget::Id>,
    edit: &'a Edit,
    tr: &'a Tr,
    hint: &'a str,
    font: Option<Font>,
    size: Option<Pixels>,
    enabled: bool,
    on_act: Box<dyn Fn(Action) -> Message + 'a>,
    on_enter: Option<Message>,
    on_key: Option<OnKey<'a, Message>>,
    list: Option<List<'a, Message>>,
}

impl<'a, Message> Field<'a, Message> {
    /// A line with this text. The program hears what the user does with it.
    pub fn new(
        edit: &'a Edit,
        tr: &'a Tr,
        on_act: impl Fn(Action) -> Message + 'a,
    ) -> Field<'a, Message> {
        Field {
            id: None,
            edit,
            tr,
            hint: "",
            font: None,
            size: None,
            enabled: true,
            on_act: Box::new(on_act),
            on_enter: None,
            on_key: None,
            list: None,
        }
    }

    /// Its name, to give it the keyboard.
    #[must_use]
    pub fn id(mut self, id: impl Into<widget::Id>) -> Field<'a, Message> {
        self.id = Some(id.into());
        self
    }

    /// What stands there while it is empty.
    #[must_use]
    pub fn hint(mut self, hint: &'a str) -> Field<'a, Message> {
        self.hint = hint;
        self
    }

    /// Another font than the window's.
    #[must_use]
    pub fn font(mut self, font: Font, size: impl Into<Pixels>) -> Field<'a, Message> {
        self.font = Some(font);
        self.size = Some(size.into());
        self
    }

    /// Whether anything can be typed.
    #[must_use]
    pub fn enabled(mut self, enabled: bool) -> Field<'a, Message> {
        self.enabled = enabled;
        self
    }

    /// Enter was pressed.
    #[must_use]
    pub fn on_enter(mut self, message: Message) -> Field<'a, Message> {
        self.on_enter = Some(message);
        self
    }

    /// The keys that a line has no use for, such as Up. `None`: neither has the program, and they are for others.
    #[must_use]
    pub fn on_key(
        mut self,
        on_key: impl Fn(&Key, Modifiers) -> Option<Message> + 'a,
    ) -> Field<'a, Message> {
        self.on_key = Some(Box::new(on_key));
        self
    }

    /// The words that complete the line, the one that is marked, and what a click on one means. While there are any
    /// they are shown below the line, or above it where there is no room.
    #[must_use]
    pub fn completions(
        mut self,
        words: &'a [String],
        marked: Option<usize>,
        on_pick: impl Fn(usize) -> Message + 'a,
    ) -> Field<'a, Message> {
        self.list = (!words.is_empty()).then(|| List::new(words, marked, on_pick));
        self
    }

    fn style(&self, renderer: &Renderer) -> Style {
        Style {
            font: self.font.unwrap_or_else(|| renderer.default_font()),
            size: self.size.unwrap_or_else(|| renderer.default_size()),
        }
    }
}

/// What the user wants: what the line does by itself, or something with the clipboard.
#[derive(Clone, Debug, PartialEq)]
enum Wish {
    Act(Action),
    Clear,
    Cut,
    Copy,
    Paste,
}

/// What a key means in a line of text (`QKeySequence::StandardKey`).
fn wish(key: &Key, physical_key: Physical, held: Modifiers) -> Option<Wish> {
    let (ctrl, shift) = (held.control(), held.shift());
    if held.alt() || held.logo() {
        return None;
    }
    let go = |motion| Some(Wish::Act(Action::Move(motion, shift)));
    let delete = |motion| Some(Wish::Act(Action::Delete(motion)));
    match key {
        Key::Named(Named::ArrowLeft) if ctrl => go(Motion::WordLeft),
        Key::Named(Named::ArrowLeft) => go(Motion::Left),
        Key::Named(Named::ArrowRight) if ctrl => go(Motion::WordRight),
        Key::Named(Named::ArrowRight) => go(Motion::Right),
        Key::Named(Named::Home) => go(Motion::Home),
        Key::Named(Named::End) => go(Motion::End),
        Key::Named(Named::Backspace) if ctrl => delete(Motion::WordLeft),
        Key::Named(Named::Backspace) => delete(Motion::Left),
        Key::Named(Named::Delete) if ctrl => delete(Motion::WordRight),
        Key::Named(Named::Delete) if shift => Some(Wish::Cut),
        Key::Named(Named::Delete) => delete(Motion::Right),
        Key::Named(Named::Insert) if ctrl => Some(Wish::Copy),
        Key::Named(Named::Insert) if shift => Some(Wish::Paste),
        Key::Named(Named::Cut) => Some(Wish::Cut),
        Key::Named(Named::Copy) => Some(Wish::Copy),
        Key::Named(Named::Paste) => Some(Wish::Paste),
        Key::Named(_) | Key::Unidentified => None,
        Key::Character(_) => {
            let is = |letter| ctrl && is_letter(key, physical_key, letter);
            match shift {
                true if is('z') => Some(Wish::Act(Action::Redo)),
                true => None,
                false if is('a') => Some(Wish::Act(Action::All)),
                false if is('c') => Some(Wish::Copy),
                false if is('x') => Some(Wish::Cut),
                false if is('v') => Some(Wish::Paste),
                false if is('z') => Some(Wish::Act(Action::Undo)),
                false if is('y') => Some(Wish::Act(Action::Redo)),
                false if is('k') => delete(Motion::End),
                false if is('u') => Some(Wish::Clear),
                false => None,
            }
        }
    }
}

/// The menu of a line (`QLineEdit::createStandardContextMenu`).
fn entries(tr: &Tr, edit: &Edit, can_paste: bool) -> Vec<Entry<Wish>> {
    let (is_marked, marked) = (!edit.marked().is_empty(), edit.marked().len());
    let length = edit.text().len();
    let entry = |text, wish, keys: &str, enabled| {
        let action = menu::Action::new(tr.text(text), wish);
        let action = if keys.is_empty() {
            action
        } else {
            action.keys(keys)
        };
        Entry::Action(action.enabled(enabled))
    };
    let (undo, redo) = (Wish::Act(Action::Undo), Wish::Act(Action::Redo));
    let delete = Wish::Act(Action::Delete(Motion::Right));
    vec![
        entry(&texts::UNDO, undo, "Ctrl+Z", edit.can_undo()),
        entry(&texts::REDO, redo, "Ctrl+Shift+Z", edit.can_redo()),
        Entry::Separator,
        entry(&texts::CUT, Wish::Cut, "Ctrl+X", is_marked),
        entry(&texts::COPY, Wish::Copy, "Ctrl+C", is_marked),
        entry(&texts::PASTE, Wish::Paste, "Ctrl+V", can_paste),
        entry(&texts::DELETE, delete, "", is_marked),
        Entry::Separator,
        entry(
            &texts::SELECT_ALL,
            Wish::Act(Action::All),
            "Ctrl+A",
            marked < length,
        ),
    ]
}

/// Copies what is marked, and says whether something is.
fn copy(edit: &Edit, clipboard: &mut dyn Clipboard) -> bool {
    let text = edit.marked_text();
    if !text.is_empty() {
        clipboard.write(clipboard::Kind::Standard, text.to_owned());
        clipboard.write(clipboard::Kind::Primary, text.to_owned());
    }
    !text.is_empty()
}

/// Does what the user wants.
fn grant<Message>(
    wish: Wish,
    edit: &Edit,
    on_act: &dyn Fn(Action) -> Message,
    clipboard: &mut dyn Clipboard,
    shell: &mut Shell<'_, Message>,
) {
    match wish {
        Wish::Act(action) => shell.publish(on_act(action)),
        Wish::Clear => {
            shell.publish(on_act(Action::All));
            shell.publish(on_act(Action::Delete(Motion::Left)));
        }
        Wish::Cut => {
            if copy(edit, clipboard) {
                shell.publish(on_act(Action::Delete(Motion::Left)));
            }
        }
        Wish::Copy => {
            copy(edit, clipboard);
        }
        Wish::Paste => {
            if let Some(text) = clipboard.read(clipboard::Kind::Standard) {
                shell.publish(on_act(Action::Insert(text)));
            }
        }
    }
}

/// Whether the cursor is seen so long after the last key, and when that changes.
fn blink(age: Duration) -> (bool, Option<Duration>) {
    if age >= REST {
        return (true, None);
    }
    let turns = age.as_millis() / BLINK.as_millis();
    let rest = age.as_millis() % BLINK.as_millis();
    let left = BLINK.saturating_sub(Duration::from_millis(rest as u64));
    (turns.is_multiple_of(2), Some(left))
}

/// What the pointer does while the button is held.
#[derive(Clone, Copy, Debug)]
enum Drag {
    /// It was pressed twice or more here. What that marked stays until the pointer goes away.
    Held(Point),
    Marking,
}

/// What is kept between two drawings.
struct State {
    words: Words<Paragraph>,
    /// The bytes in view, and how they look.
    seen: Range<usize>,
    line: Option<Line<Paragraph>>,
    hint: Option<Line<Paragraph>>,
    focused: bool,
    /// The window has the keyboard.
    active: bool,
    modifiers: Modifiers,
    click: Option<mouse::Click>,
    drag: Option<Drag>,
    /// When the text goes on for a pointer that rests beside the field.
    next: Option<Instant>,
    /// The mouse marked something: it goes to the selection as soon as the program has it.
    select: bool,
    /// When the last key was pressed, and what time it is.
    since: Option<(Instant, Instant)>,
    preedit: Option<input_method::Preedit>,
    menu: menu::State,
    can_paste: bool,
    list: list::State,
}

impl Default for State {
    fn default() -> State {
        State {
            words: Words::default(),
            seen: 0..0,
            line: None,
            hint: None,
            focused: false,
            active: true,
            modifiers: Modifiers::default(),
            click: None,
            drag: None,
            next: None,
            select: false,
            since: None,
            preedit: None,
            menu: menu::State::default(),
            can_paste: false,
            list: list::State::default(),
        }
    }
}

impl State {
    /// Lays out what is in view: as before, but so that the cursor is, and no room is left at the end.
    fn show(&mut self, edit: &Edit, room: f32) {
        let (text, cursor) = (edit.text(), edit.cursor());
        let words = &mut self.words;
        if text.len() <= 1024 {
            let line = words.line(text);
            if line.size().width <= room {
                self.seen = 0..text.len();
                self.line = Some(line);
                return;
            }
        }
        let before = text.get(..cursor).unwrap_or_default();
        let first = text.floor_char_boundary(self.seen.start);
        let first = first.max(words.reach_back(before, room)).min(cursor);
        let first = first.min(words.reach_back(text, room));
        let rest = text.get(first..).unwrap_or_default();
        let end = first + words.reach(rest, room);
        self.seen = first..end;
        self.line = Some(words.line(text.get(first..end).unwrap_or_default()));
    }

    /// Where the sign at this byte is, from the left edge of the text.
    fn place(&self, at: usize) -> f32 {
        let line = self.line.as_ref();
        line.map_or(0.0, |line| line.place(at.saturating_sub(self.seen.start)))
    }

    /// The byte that is nearest to this place.
    fn nearest(&self, x: f32) -> usize {
        let line = self.line.as_ref();
        self.seen.start + line.map_or(0, |line| line.nearest(x))
    }

    /// The cursor is seen, and blinks from now on.
    fn wake(&mut self) {
        self.since = None;
    }
}

impl widget::operation::Focusable for State {
    fn is_focused(&self) -> bool {
        self.focused
    }

    fn focus(&mut self) {
        self.focused = true;
        self.wake();
    }

    fn unfocus(&mut self) {
        self.focused = false;
        self.drag = None;
        self.preedit = None;
    }
}

/// Where the text is.
fn inside(bounds: Rectangle) -> Rectangle {
    let width = (bounds.width - 2.0 * BESIDE).max(0.0);
    area(bounds.x + BESIDE, bounds.y, width, bounds.height)
}

impl<Message: Clone> Field<'_, Message> {
    /// A button of the mouse went down.
    fn pressed(
        &self,
        state: &mut State,
        button: mouse::Button,
        at: Point,
        x: f32,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        let on_act = &self.on_act;
        let place = state.nearest(x);
        match button {
            mouse::Button::Left => {
                let click = mouse::Click::new(at, button, state.click);
                state.click = Some(click);
                let (action, drag) = match click.kind() {
                    mouse::click::Kind::Single => {
                        let mark = state.modifiers.shift();
                        (Action::Point(place, mark), Drag::Marking)
                    }
                    mouse::click::Kind::Double => (Action::Word(place), Drag::Held(at)),
                    mouse::click::Kind::Triple => (Action::All, Drag::Held(at)),
                };
                state.drag = Some(drag);
                shell.publish(on_act(action));
            }
            mouse::Button::Middle => {
                shell.publish(on_act(Action::Point(place, false)));
                if let Some(text) = clipboard.read(clipboard::Kind::Primary) {
                    shell.publish(on_act(Action::Insert(text)));
                }
            }
            mouse::Button::Right => {
                let copied = clipboard.read(clipboard::Kind::Standard);
                state.can_paste = copied.is_some_and(|text| !text.is_empty());
                state.menu.pop_up(Some(at));
            }
            _ => {}
        }
    }

    /// The pointer moved, or rests, with the button held. Beside the field the text goes on by more signs the farther
    /// away it is.
    fn dragged(
        &self,
        state: &mut State,
        at: Point,
        inside: Rectangle,
        shell: &mut Shell<'_, Message>,
    ) {
        match state.drag {
            None => return,
            Some(Drag::Held(from)) if at.distance(from) < AWAY => return,
            Some(_) => state.drag = Some(Drag::Marking),
        }
        let text = self.edit.text();
        let far = |by: f32| (by / 8.0) as usize + 1;
        let place = if at.x < inside.x {
            let before = text.get(..state.seen.start).unwrap_or_default();
            let mut signs = before.char_indices().rev();
            signs.nth(far(inside.x - at.x)).map_or(0, |(at, _)| at)
        } else if at.x > inside.x + inside.width {
            let after = text.get(state.seen.end..).unwrap_or_default();
            let mut signs = after.char_indices();
            let sign = signs.nth(far(at.x - inside.x - inside.width));
            sign.map_or(text.len(), |(at, _)| state.seen.end + at)
        } else {
            state.nearest(at.x - inside.x)
        };
        if place != self.edit.cursor() {
            shell.publish((self.on_act)(Action::Point(place, true)));
        }
    }

    /// A key was pressed. Says whether it was for the line.
    fn typed(
        &self,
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
        if let Some(wish) = wish(key, *physical_key, *modifiers) {
            grant(wish, self.edit, &self.on_act, clipboard, shell);
            return true;
        }
        if matches!(key, Key::Named(Named::Enter))
            && let Some(message) = &self.on_enter
        {
            shell.publish(message.clone());
            return true;
        }
        let held = modifiers.control() || modifiers.alt() || modifiers.logo();
        let typed = text
            .as_ref()
            .filter(|text| !held && !text.is_empty() && !text.chars().any(char::is_control));
        if let Some(typed) = typed {
            shell.publish((self.on_act)(Action::Insert(typed.to_string())));
            return true;
        }
        let message = self
            .on_key
            .as_ref()
            .and_then(|on_key| on_key(key, *modifiers));
        let is_ours = message.is_some();
        if let Some(message) = message {
            shell.publish(message);
        }
        is_ours
    }

    /// The window is drawn now: what goes by the time, and what waited for the program.
    fn redrawn(
        &self,
        state: &mut State,
        now: Instant,
        inside: Rectangle,
        cursor: mouse::Cursor,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        if std::mem::take(&mut state.select) && !self.edit.marked().is_empty() {
            let text = self.edit.marked_text().to_owned();
            clipboard.write(clipboard::Kind::Primary, text);
        }
        let beside = |at: &Point| at.x < inside.x || at.x > inside.x + inside.width;
        match cursor
            .position()
            .filter(beside)
            .filter(|_| state.drag.is_some())
        {
            None => state.next = None,
            Some(at) => {
                let next = match state.next {
                    Some(next) if now < next => next,
                    due => {
                        if due.is_some() {
                            self.dragged(state, at, inside, shell);
                        }
                        now + SCROLL
                    }
                };
                state.next = Some(next);
                shell.request_redraw_at(next);
            }
        }
        if !state.focused || !state.active {
            return;
        }
        let since = state.since.map_or(now, |(since, _)| since);
        state.since = Some((since, now));
        if let (_, Some(next)) = blink(now.duration_since(since)) {
            shell.request_redraw_at(now + next);
        }
        let x = inside.x + state.place(self.edit.cursor());
        shell.request_input_method(&InputMethod::Enabled {
            cursor: area(x, inside.y, 1.0, inside.height),
            purpose: input_method::Purpose::Normal,
            preedit: state.preedit.as_ref().map(input_method::Preedit::as_ref),
        });
    }
}

impl<Message: Clone> Widget<Message, Theme, Renderer> for Field<'_, Message> {
    fn tag(&self) -> widget::tree::Tag {
        widget::tree::Tag::of::<State>()
    }

    fn state(&self) -> widget::tree::State {
        widget::tree::State::new(State::default())
    }

    fn diff(&self, tree: &mut widget::Tree) {
        let state = tree.state.downcast_mut::<State>();
        if !self.enabled && state.focused {
            widget::operation::Focusable::unfocus(state);
            state.menu.pop_up(None);
        }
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
        let state = tree.state.downcast_mut::<State>();
        let style = self.style(renderer);
        let height = line_height(style) + ABOVE;
        let size = limits
            .height(height)
            .resolve(Length::Fill, height, Size::ZERO);
        let inside = inside(Rectangle::with_size(size));
        // The cursor is one pixel wide, also behind the last sign.
        let room = (inside.width - 1.0).max(0.0);
        state.words.look(style);
        state.show(self.edit, room);
        state.hint = (self.edit.text().is_empty() && !self.hint.is_empty())
            .then(|| state.words.fit(self.hint, room, Elide::Right));
        state.words.sweep();
        layout::Node::new(size)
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
        if self.enabled {
            operation.focusable(self.id.as_ref(), bounds, state);
        }
        let seen = self.edit.text().get(state.seen.clone());
        operation.text(self.id.as_ref(), bounds, seen.unwrap_or_default());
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
        let inside = inside(bounds);
        if !self.enabled {
            return;
        }
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(button)) => {
                let was = state.focused;
                let over = cursor.position_over(bounds);
                if let Some(at) = over {
                    state.focused = true;
                    state.wake();
                    self.pressed(state, *button, at, at.x - inside.x, clipboard, shell);
                    shell.capture_event();
                } else if was {
                    widget::operation::Focusable::unfocus(state);
                }
                if was || over.is_some() {
                    shell.request_redraw();
                }
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                if state.drag.take().is_some() {
                    state.select = true;
                    shell.request_redraw();
                }
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) if state.drag.is_some() => {
                if let Some(at) = cursor.position() {
                    self.dragged(state, at, inside, shell);
                    shell.request_redraw();
                }
            }
            Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)) => {
                state.modifiers = *modifiers;
            }
            Event::Keyboard(event) if state.focused && !shell.is_event_captured() => {
                if self.typed(event, clipboard, shell) {
                    state.wake();
                    shell.request_redraw();
                    shell.capture_event();
                }
            }
            Event::InputMethod(event) if state.focused => {
                state.wake();
                shell.request_redraw();
                match event {
                    input_method::Event::Opened => {
                        state.preedit = Some(input_method::Preedit::new());
                    }
                    input_method::Event::Closed => state.preedit = None,
                    input_method::Event::Preedit(content, selection) => {
                        state.preedit = Some(input_method::Preedit {
                            content: content.clone(),
                            selection: selection.clone(),
                            text_size: self.size,
                        });
                    }
                    input_method::Event::Commit(text) => {
                        shell.publish((self.on_act)(Action::Insert(text.clone())));
                        shell.capture_event();
                    }
                }
            }
            Event::Window(window::Event::Unfocused | window::Event::Focused) => {
                state.active = matches!(event, Event::Window(window::Event::Focused));
                state.wake();
                shell.request_redraw();
            }
            Event::Window(window::Event::RedrawRequested(now)) => {
                self.redrawn(state, *now, inside, cursor, clipboard, shell);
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
        if self.enabled && cursor.is_over(layout.bounds()) {
            mouse::Interaction::Text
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
        let inside = inside(bounds);
        let (ground, frame) = if !self.enabled {
            (palette.background.weakest, palette.background.weak.color)
        } else if state.focused {
            (palette.background.base, palette.primary.base.color)
        } else {
            (palette.background.base, palette.background.strong.color)
        };
        fill(renderer, bounds, ground.color);
        outline(renderer, bounds, frame);
        let Some(line) = &state.line else {
            return;
        };
        let height = line.size().height;
        let at = Point::new(inside.x, middle(bounds, height));
        let marked = self.edit.marked();
        let from = marked.start.clamp(state.seen.start, state.seen.end);
        let to = marked.end.clamp(state.seen.start, state.seen.end);
        if state.focused && from < to {
            let (from, to) = (state.place(from), state.place(to));
            let mark = area(at.x + from, bounds.y + 2.0, to - from, bounds.height - 4.0);
            fill(renderer, mark, palette.primary.weak.color);
        }
        let color = if self.enabled {
            ground.text
        } else {
            ground.text.scale_alpha(0.45)
        };
        match &state.hint {
            Some(hint) => hint.draw(renderer, at, ground.text.scale_alpha(0.45), bounds),
            None => line.draw(renderer, at, color, bounds),
        }
        let (seen, _) = state.since.map_or((true, None), |(since, now)| {
            blink(now.duration_since(since))
        });
        if self.enabled && state.focused && state.active && seen {
            let x = (at.x + state.place(self.edit.cursor())).round();
            let cursor = area(x, bounds.y + 3.0, 1.0, bounds.height - 6.0);
            fill(renderer, cursor, ground.text);
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut widget::Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        _viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let state = tree.state.downcast_mut::<State>();
        let style = self.style(renderer);
        let (edit, on_act) = (self.edit, &self.on_act);
        if state.menu.is_open() {
            let entries = entries(self.tr, edit, state.can_paste);
            return Some(Own::overlay(
                &mut state.menu,
                entries,
                move |wish, clipboard, shell| {
                    grant(wish, edit, on_act, clipboard, shell);
                },
            ));
        }
        let list = self.list.as_ref().filter(|_| state.focused)?;
        let beside = layout.bounds() + translation;
        Some(list.overlay(&mut state.list, style, beside))
    }
}

impl<'a, Message: Clone + 'a> From<Field<'a, Message>> for Element<'a, Message> {
    fn from(field: Field<'a, Message>) -> Element<'a, Message> {
        Element::new(field)
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::{Space, column};

    use super::*;
    use crate::screen::{Focus, Screen};

    const EN: Tr = Tr::english();

    /// What the program heard.
    #[derive(Clone, Debug)]
    enum Heard {
        Act(Action),
        Enter,
        Key(Named),
        Pick(usize),
    }

    /// A program with one line.
    struct Form {
        edit: Edit,
        enabled: bool,
        words: Vec<String>,
        marked: Option<usize>,
        /// All but what was done with the text.
        heard: Vec<String>,
    }

    impl Form {
        fn view(&self) -> Element<'_, Heard> {
            let field = Field::new(&self.edit, &EN, Heard::Act)
                .hint("Enter a command")
                .enabled(self.enabled)
                .on_enter(Heard::Enter)
                .on_key(|key, _| match key {
                    Key::Named(named @ (Named::ArrowUp | Named::ArrowDown)) => {
                        Some(Heard::Key(*named))
                    }
                    _ => None,
                })
                .completions(&self.words, self.marked, Heard::Pick);
            column![Space::new().height(40), field, Space::new().height(200)].into()
        }

        fn update(&mut self, heard: Heard) {
            match heard {
                Heard::Act(action) => {
                    self.edit.perform(action);
                }
                Heard::Enter => self.heard.push("enter".to_owned()),
                Heard::Key(key) => self.heard.push(format!("{key:?}")),
                Heard::Pick(word) => self.heard.push(format!("pick {word}")),
            }
        }
    }

    /// The middle of the line.
    const LINE: f32 = 52.0;

    /// A window 300 pixels wide with the line in it, which has the keyboard.
    fn form(text: &str) -> Screen<Form, Heard> {
        let mut edit = Edit::new(16 << 20);
        edit.set(text);
        let form = Form {
            edit,
            enabled: true,
            words: Vec::new(),
            marked: None,
            heard: Vec::new(),
        };
        let size = Size::new(300.0, 300.0);
        let mut screen = Screen::new(size, form, Form::view, Form::update);
        screen.operate(&mut Focus(0));
        screen
    }

    impl Screen<Form, Heard> {
        /// The part of the text that is in view.
        fn seen(&mut self) -> String {
            let texts = self.texts().into_iter();
            let mut line = texts.filter(|(_, at)| at.y == 40.0);
            line.next().expect("the line").0
        }

        /// Where the cursor is, by the window of an input method.
        fn at(&self) -> f32 {
            self.ime.expect("it has the keyboard").x
        }

        fn typed(&mut self, text: &str) {
            for sign in text.chars() {
                let key = if sign == ' ' {
                    Key::Named(Named::Space)
                } else {
                    Key::Character(sign.to_string().into())
                };
                assert_eq!(self.key(key), iced::event::Status::Captured);
            }
        }

        fn held(&mut self, held: Modifiers, key: impl Into<Key>) {
            self.hold(held);
            self.key(key);
            self.hold(Modifiers::empty());
        }
    }

    #[test]
    fn what_is_typed_stands_there_and_the_cursor_after_it() {
        let mut screen = form("");
        assert_eq!(screen.at(), BESIDE);
        screen.typed("Get é 1");
        assert_eq!(screen.state.edit.text(), "Get é 1");
        let end = screen.at();
        assert!((40.0..60.0).contains(&end), "{end}");
        screen.key(Named::ArrowLeft);
        assert!(screen.at() < end);
        screen.key(Named::Backspace);
        screen.key(Named::Home);
        assert_eq!(screen.at(), BESIDE);
        screen.typed("x");
        assert_eq!(screen.state.edit.text(), "xGet é1");
        screen.key(Named::Enter);
        // Keys the line has no use for go to the program, and the others to nobody.
        screen.key(Named::ArrowUp);
        assert_eq!(screen.key(Named::Escape), iced::event::Status::Ignored);
        assert_eq!(screen.key(Named::Tab), iced::event::Status::Ignored);
        assert_eq!(screen.state.heard, ["enter", "ArrowUp"]);
        assert_eq!(screen.state.edit.text(), "xGet é1");
    }

    #[test]
    fn a_key_means_what_it_means_in_qt() {
        use Motion::{End, Home, Left, Right, WordLeft, WordRight};
        let nowhere = Physical::Unidentified(keyboard::key::NativeCode::Unidentified);
        let (none, ctrl, shift) = (Modifiers::empty(), Modifiers::CTRL, Modifiers::SHIFT);
        let go = |motion, mark| Some(Wish::Act(Action::Move(motion, mark)));
        let delete = |motion| Some(Wish::Act(Action::Delete(motion)));
        for (key, held, meaning) in [
            (Named::ArrowLeft, none, go(Left, false)),
            (Named::ArrowLeft, shift, go(Left, true)),
            (Named::ArrowLeft, ctrl | shift, go(WordLeft, true)),
            (Named::ArrowRight, none, go(Right, false)),
            (Named::ArrowRight, ctrl, go(WordRight, false)),
            (Named::Home, none, go(Home, false)),
            (Named::End, shift, go(End, true)),
            (Named::Backspace, none, delete(Left)),
            (Named::Backspace, ctrl, delete(WordLeft)),
            (Named::Delete, none, delete(Right)),
            (Named::Delete, ctrl, delete(WordRight)),
            (Named::Delete, shift, Some(Wish::Cut)),
            (Named::Insert, none, None),
            (Named::Insert, ctrl, Some(Wish::Copy)),
            (Named::Insert, shift, Some(Wish::Paste)),
            (Named::Escape, none, None),
            (Named::ArrowLeft, Modifiers::ALT, None),
        ] {
            assert_eq!(
                wish(&Key::Named(key), nowhere, held),
                meaning,
                "{key:?} {held:?}"
            );
        }
        for (letter, held, meaning) in [
            ("a", ctrl, Some(Wish::Act(Action::All))),
            ("c", ctrl, Some(Wish::Copy)),
            ("x", ctrl, Some(Wish::Cut)),
            ("v", ctrl, Some(Wish::Paste)),
            ("z", ctrl, Some(Wish::Act(Action::Undo))),
            ("z", ctrl | shift, Some(Wish::Act(Action::Redo))),
            ("y", ctrl, Some(Wish::Act(Action::Redo))),
            ("k", ctrl, delete(End)),
            ("u", ctrl, Some(Wish::Clear)),
            // Such as the keys that open the console.
            ("c", ctrl | shift, None),
            ("l", ctrl, None),
            ("a", none, None),
            ("a", Modifiers::ALT, None),
        ] {
            let key = Key::Character(letter.into());
            assert_eq!(wish(&key, nowhere, held), meaning, "{letter} {held:?}");
        }
    }

    #[test]
    fn the_mouse_puts_the_cursor_and_marks() {
        let mut screen = form("getblockhash 42");
        let at = |x: f32| Point::new(x, LINE);
        screen.click(at(BESIDE - 2.0));
        assert_eq!(screen.state.edit.cursor(), 0);
        screen.click(at(290.0));
        assert_eq!(screen.state.edit.cursor(), 15);
        // From behind the text to its beginning. What is marked is what the middle button pastes. The click before it
        // is elsewhere, as two at one place mark a word.
        screen.click(at(6.0));
        screen.drag(&[at(290.0), at(150.0), at(6.0)]);
        assert_eq!(screen.state.edit.marked_text(), "getblockhash 42");
        assert_eq!(screen.board.selected.as_deref(), Some("getblockhash 42"));
        assert_eq!(screen.board.copied, None);
        // With Shift from the cursor on, which a click put behind the text.
        screen.click(at(280.0));
        screen.hold(Modifiers::SHIFT);
        screen.click(at(6.0));
        screen.hold(Modifiers::empty());
        assert_eq!(screen.state.edit.marked_text(), "getblockhash 42");
        // The selection stays what it was while nothing is marked.
        screen.click(at(290.0));
        assert_eq!(screen.board.selected.as_deref(), Some("getblockhash 42"));
        screen.board.selected = Some("!".to_owned());
        screen.event(Event::Mouse(mouse::Event::ButtonPressed(
            mouse::Button::Middle,
        )));
        assert_eq!(screen.state.edit.text(), "getblockhash 42!");
        assert_eq!(screen.pointer, mouse::Interaction::Text);
    }

    #[test]
    fn two_clicks_mark_a_word_and_three_everything() {
        let mut screen = form("getblockhash 42");
        let word = Point::new(30.0, LINE);
        screen.click(word);
        screen.click(word);
        assert_eq!(screen.state.edit.marked_text(), "getblockhash");
        assert_eq!(screen.board.selected.as_deref(), Some("getblockhash"));
        // A hand that shakes marks nothing else.
        screen.point(word + Vector::new(1.0, 1.0));
        screen.click(word);
        assert_eq!(screen.state.edit.marked_text(), "getblockhash 42");
        assert_eq!(screen.board.selected.as_deref(), Some("getblockhash 42"));
    }

    #[test]
    fn the_keys_and_the_menu_copy_and_paste() {
        let mut screen = form("one two");
        screen.held(Modifiers::CTRL, Key::Character("c".into()));
        screen.held(Modifiers::CTRL, Key::Character("x".into()));
        assert_eq!(screen.board.copied, None);
        assert_eq!(screen.state.edit.text(), "one two");
        screen.held(Modifiers::CTRL | Modifiers::SHIFT, Named::ArrowLeft);
        screen.held(Modifiers::CTRL, Key::Character("x".into()));
        assert_eq!(screen.state.edit.text(), "one ");
        assert_eq!(screen.board.copied.as_deref(), Some("two"));
        assert_eq!(screen.board.selected.as_deref(), Some("two"));
        screen.held(Modifiers::SHIFT, Named::Insert);
        screen.held(Modifiers::CTRL, Key::Character("v".into()));
        assert_eq!(screen.state.edit.text(), "one twotwo");
        screen.held(Modifiers::CTRL, Key::Character("u".into()));
        assert_eq!(screen.state.edit.text(), "");

        // The menu says which keys do the same. It leaves the keyboard where it was.
        screen.right_click(Point::new(30.0, LINE));
        let texts = screen.texts().into_iter().map(|(text, _)| text);
        let texts: Vec<String> = texts.skip(1).collect();
        assert_eq!(
            texts,
            [
                "Undo",
                "Ctrl+Z",
                "Redo",
                "Ctrl+Shift+Z",
                "Cut",
                "Ctrl+X",
                "Copy",
                "Ctrl+C",
                "Paste",
                "Ctrl+V",
                "Delete",
                "Select All",
                "Ctrl+A"
            ]
        );
        screen.click_on("Paste");
        assert_eq!(screen.state.edit.text(), "two");
        assert!(screen.find("Paste").is_none());
        screen.right_click(Point::new(30.0, LINE));
        screen.click_on("Select All");
        screen.right_click(Point::new(30.0, LINE));
        // Nothing is left to be marked, so the menu stays.
        screen.click_on("Select All");
        assert_eq!(screen.state.edit.marked_text(), "two");
        screen.click_on("Delete");
        assert_eq!(screen.state.edit.text(), "");
        screen.right_click(Point::new(30.0, LINE));
        screen.key(Named::Escape);
        screen.typed("x");
        assert_eq!(screen.state.edit.text(), "x");
    }

    #[test]
    fn of_a_long_text_the_part_with_the_cursor_is_in_view() {
        let long: String = (0..200).map(|n| format!("{n:03} ")).collect();
        let mut screen = form(&long);
        let seen = screen.seen();
        assert!(long.ends_with(&seen) && seen.len() < 80, "{seen}");
        assert!(screen.at() <= 295.0);
        screen.typed("999");
        assert!(screen.seen().ends_with("199 999"));
        screen.key(Named::Home);
        let seen = screen.seen();
        assert!(seen.starts_with("000 001"), "{seen}");
        // The cursor moves within what is in view, which goes on when it comes to the edge.
        screen.key(Named::ArrowRight);
        assert_eq!(screen.seen(), seen);
        for _ in 0..seen.len() {
            screen.key(Named::ArrowRight);
        }
        assert_ne!(screen.seen(), seen);
        assert_eq!(screen.state.edit.cursor(), seen.len() + 1);
        assert!((250.0..=295.0).contains(&screen.at()), "{}", screen.at());
        // What is deleted at the end makes room, and the text before it comes into view.
        screen.key(Named::End);
        for _ in 0..200 {
            screen.held(Modifiers::CTRL, Named::Backspace);
        }
        assert_eq!(screen.state.edit.text(), "000 ");
        assert_eq!(screen.seen(), "000 ");
    }

    #[test]
    fn beside_the_line_the_text_goes_on_while_the_button_is_held() {
        let long: String = (0..200).map(|n| format!("{n:03} ")).collect();
        let mut screen = form(&long);
        screen.key(Named::Home);
        let seen = screen.seen().len();
        screen.point(Point::new(100.0, LINE));
        screen.press();
        screen.point(Point::new(299.0, LINE));
        let marked = |screen: &Screen<Form, Heard>| screen.state.edit.marked().len();
        for _ in 0..20 {
            let before = marked(&screen);
            screen.wait(SCROLL);
            screen.wait(SCROLL);
            assert!(marked(&screen) > before);
        }
        assert!(screen.state.edit.cursor() > seen);
        // Back within it nothing moves by itself.
        screen.point(Point::new(200.0, LINE));
        let before = marked(&screen);
        screen.wait(SCROLL);
        screen.wait(SCROLL);
        assert_eq!(marked(&screen), before);
        screen.release();
        let selected = screen.board.selected.clone().expect("something is marked");
        assert_eq!(selected, screen.state.edit.marked_text());
    }

    #[test]
    fn sixteen_megabytes_are_a_line_like_any_other() {
        let mut screen = form(&"0123456789abcdef".repeat(1 << 20));
        // It is full.
        screen.key(Key::Character("x".into()));
        assert_eq!(screen.state.edit.text().len(), 16 << 20);
        screen.key(Named::Backspace);
        screen.typed("x");
        assert!(screen.seen().ends_with("abcdex"));
        screen.key(Named::Home);
        assert!(screen.seen().starts_with("0123456789"));
        screen.held(Modifiers::CTRL, Key::Character("a".into()));
        assert_eq!(screen.state.edit.marked().len(), 16 << 20);
        assert!(screen.seen().len() < 100);
    }

    #[test]
    fn an_input_method_writes_where_the_cursor_is() {
        use input_method::Event::{Commit, Opened, Preedit};
        let mut screen = form("ab");
        screen.key(Named::ArrowLeft);
        screen.event(Event::InputMethod(Opened));
        screen.event(Event::InputMethod(Preedit("ni".to_owned(), Some(2..2))));
        assert_eq!(screen.state.edit.text(), "ab");
        screen.event(Event::InputMethod(Preedit(String::new(), None)));
        screen.event(Event::InputMethod(Commit("你".to_owned())));
        assert_eq!(screen.state.edit.text(), "a你b");
        // Without the keyboard it hears nothing.
        screen.operate(&mut Focus(9));
        screen.wait(Duration::ZERO);
        assert_eq!(screen.ime, None);
        screen.event(Event::InputMethod(Commit("x".to_owned())));
        assert_eq!(screen.state.edit.text(), "a你b");
    }

    #[test]
    fn the_words_that_complete_a_line_are_shown_beside_it() {
        let mut screen = form("get");
        screen.state.words = (0..20).map(|n| format!("get{n:02}")).collect();
        let words = |screen: &mut Screen<Form, Heard>| -> Vec<String> {
            let texts = screen.texts().into_iter();
            texts.map(|(text, _)| text).skip(1).collect()
        };
        assert_eq!(
            words(&mut screen).first().map(String::as_str),
            Some("get00")
        );
        assert_eq!(words(&mut screen).len(), 7);
        // They are below the line and cover nothing of it.
        let first = screen.find("get00").unwrap();
        assert!((62.0..70.0).contains(&first.y), "{first:?}");
        // The keyboard goes on typing.
        screen.typed("x");
        screen.key(Named::ArrowDown);
        assert_eq!(screen.state.heard, ["ArrowDown"]);
        screen.state.marked = Some(9);
        assert_eq!(words(&mut screen).last().map(String::as_str), Some("get09"));
        // One that is in view already moves nothing.
        screen.state.marked = Some(4);
        assert_eq!(words(&mut screen).last().map(String::as_str), Some("get09"));
        screen.click_on("get05");
        assert_eq!(screen.state.heard, ["ArrowDown", "pick 5"]);
        screen.wheel(100.0);
        assert_eq!(words(&mut screen).last().map(String::as_str), Some("get19"));
        // A click elsewhere takes the keyboard away, and with it the words.
        screen.click(Point::new(150.0, 20.0));
        assert_eq!(words(&mut screen), Vec::<String>::new());
        // At the lower edge of the window they are above the line.
        screen.operate(&mut Focus(0));
        screen.resize(Size::new(300.0, 100.0));
        screen.state.marked = None;
        let first = screen.find("get00").unwrap();
        assert!(first.y < 40.0, "{first:?}");
    }

    #[test]
    fn a_line_that_takes_nothing_looks_so() {
        let mut screen = form("");
        assert_eq!(screen.seen(), "");
        let empty = screen.paint();
        screen.state.enabled = false;
        assert_ne!(screen.paint(), empty);
        screen.click(Point::new(30.0, LINE));
        assert_eq!(
            screen.key(Key::Character("x".into())),
            iced::event::Status::Ignored
        );
        assert_eq!(screen.state.edit.text(), "");
        assert_eq!(screen.pointer, mouse::Interaction::None);
    }

    #[test]
    fn the_cursor_blinks_and_what_is_marked_is_seen() {
        let half = BLINK.as_millis() as u64;
        for (age, seen, next) in [
            (0, true, Some(half)),
            (half - 1, true, Some(1)),
            (half, false, Some(half)),
            (2 * half + 100, true, Some(half - 100)),
            (9_999, false, Some(1)),
            (10_000, true, None),
            (1_000_000, true, None),
        ] {
            let next = next.map(Duration::from_millis);
            assert_eq!(blink(Duration::from_millis(age)), (seen, next), "{age}");
        }
        let mut screen = form("one two");
        screen.key(Named::Home);
        // The column of the cursor, and one within the first letter's box.
        let row = |painted: &[[u8; 4]], x: usize| painted.get(300 * 44 + x).copied();
        let cursor = BESIDE as usize;
        let shown = screen.paint();
        assert_ne!(row(&shown, cursor), row(&shown, cursor + 1));
        screen.wait(BLINK);
        let hidden = screen.paint();
        assert_eq!(row(&hidden, cursor), row(&hidden, cursor + 1));
        // It is there again as soon as something happens.
        screen.key(Named::ArrowRight);
        screen.key(Named::Home);
        assert_eq!(row(&screen.paint(), cursor), row(&shown, cursor));
        screen.held(Modifiers::CTRL, Key::Character("a".into()));
        let marked = screen.paint();
        assert_ne!(row(&marked, cursor + 1), row(&shown, cursor + 1));
        // In a window without the keyboard there is no cursor.
        screen.key(Named::Home);
        screen.event(Event::Window(window::Event::Unfocused));
        assert_eq!(row(&screen.paint(), cursor), row(&hidden, cursor));
    }
}
