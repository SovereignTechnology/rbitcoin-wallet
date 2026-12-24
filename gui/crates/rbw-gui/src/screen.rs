//! A window for the tests: what the toolkit's loop does with a program, without a screen and without its threads.
//!
//! The toolkit's own simulator forgets with every message what the widgets know (which row is in view, who has the
//! keyboard), has no right button and holds no key down.

use std::time::{Duration, Instant};

use iced::advanced::renderer::{Headless, Style};
use iced::advanced::widget::operation::{Focusable, Operation};
use iced::advanced::{Clipboard, InputMethod, clipboard, mouse, widget};
use iced::event::Status;
use iced::keyboard::key::Named;
use iced::{Color, Element, Event, Font, Pixels, Point, Rectangle, Size, Theme, keyboard, window};
use iced_test::runtime::user_interface::{Cache, UserInterface};

/// The clipboard and the selection of X11 and Wayland.
#[derive(Debug, Default)]
pub(crate) struct Board {
    /// What Ctrl+V gives.
    pub(crate) copied: Option<String>,
    /// What the middle button gives.
    pub(crate) selected: Option<String>,
}

impl Clipboard for Board {
    fn read(&self, kind: clipboard::Kind) -> Option<String> {
        match kind {
            clipboard::Kind::Standard => self.copied.clone(),
            clipboard::Kind::Primary => self.selected.clone(),
        }
    }

    fn write(&mut self, kind: clipboard::Kind, contents: String) {
        match kind {
            clipboard::Kind::Standard => self.copied = Some(contents),
            clipboard::Kind::Primary => self.selected = Some(contents),
        }
    }
}

/// A window that shows what `view` makes of the state, and hands each message to `update`.
pub(crate) struct Screen<State, Message> {
    /// The program's state.
    pub(crate) state: State,
    /// What was copied.
    pub(crate) board: Board,
    /// What the pointer looks like.
    pub(crate) pointer: mouse::Interaction,
    /// Where the window of an input method belongs, while there is a use for one.
    pub(crate) ime: Option<Rectangle>,
    view: fn(&State) -> Element<'_, Message>,
    update: fn(&mut State, Message),
    renderer: iced::Renderer,
    cache: Cache,
    size: Size,
    cursor: mouse::Cursor,
    held: keyboard::Modifiers,
    /// The time, which stands still until a test lets it go by.
    now: Instant,
}

impl<State, Message> Screen<State, Message> {
    /// Opens a window.
    pub(crate) fn new(
        size: Size,
        state: State,
        view: fn(&State) -> Element<'_, Message>,
        update: fn(&mut State, Message),
    ) -> Screen<State, Message> {
        let font = Font::with_name("Fira Sans");
        let renderer = <iced::Renderer as Headless>::new(font, Pixels(13.0), None);
        let mut screen = Screen {
            state,
            board: Board::default(),
            pointer: mouse::Interaction::default(),
            ime: None,
            view,
            update,
            renderer: iced::futures::executor::block_on(renderer).expect("the software renderer"),
            cache: Cache::default(),
            size,
            cursor: mouse::Cursor::Unavailable,
            held: keyboard::Modifiers::default(),
            now: Instant::now(),
        };
        screen.frame();
        screen
    }

    /// One turn: the widgets are made anew and hear an event, then the program hears what they say about it.
    fn turn(&mut self, event: Event) -> Status {
        let mut messages = Vec::new();
        let is_frame = matches!(event, Event::Window(window::Event::RedrawRequested(_)));
        let cache = std::mem::take(&mut self.cache);
        let view = (self.view)(&self.state);
        let mut ui = UserInterface::build(view, self.size, cache, &mut self.renderer);
        let (state, heard) = ui.update(
            &[event],
            self.cursor,
            &mut self.renderer,
            &mut self.board,
            &mut messages,
        );
        if let iced_test::runtime::user_interface::State::Updated {
            mouse_interaction,
            input_method,
            ..
        } = state
        {
            self.pointer = mouse_interaction;
            if is_frame {
                self.ime = match input_method {
                    InputMethod::Enabled { cursor, .. } => Some(cursor),
                    InputMethod::Disabled => None,
                };
            }
        }
        let text_color = Color::BLACK;
        ui.draw(
            &mut self.renderer,
            &Theme::Light,
            &Style { text_color },
            self.cursor,
        );
        self.cache = ui.into_cache();
        for message in messages {
            (self.update)(&mut self.state, message);
        }
        heard.first().copied().unwrap_or(Status::Ignored)
    }

    fn frame(&mut self) {
        self.turn(Event::Window(window::Event::RedrawRequested(self.now)));
    }

    /// Time goes by, and the window is drawn again.
    pub(crate) fn wait(&mut self, time: Duration) {
        self.now += time;
        self.frame();
    }

    /// The window as it is painted: a color for each pixel, line by line.
    pub(crate) fn paint(&mut self) -> Vec<[u8; 4]> {
        self.frame();
        let size = Size::new(self.size.width as u32, self.size.height as u32);
        let painted = self.renderer.screenshot(size, 1.0, Color::WHITE);
        painted.as_chunks().0.to_vec()
    }

    /// Something happens in the window, which is then drawn anew. Says whether a widget took it for itself.
    pub(crate) fn event(&mut self, event: Event) -> Status {
        let heard = self.turn(event);
        self.frame();
        heard
    }

    /// The window has another size.
    pub(crate) fn resize(&mut self, size: Size) {
        self.size = size;
        self.event(Event::Window(window::Event::Resized(size)));
    }

    /// The pointer goes there.
    pub(crate) fn point(&mut self, at: Point) {
        self.cursor = mouse::Cursor::Available(at);
        self.event(Event::Mouse(mouse::Event::CursorMoved { position: at }));
    }

    /// The left button goes down where the pointer is.
    pub(crate) fn press(&mut self) -> Status {
        self.event(Event::Mouse(mouse::Event::ButtonPressed(
            mouse::Button::Left,
        )))
    }

    /// It is let go.
    pub(crate) fn release(&mut self) {
        self.event(Event::Mouse(mouse::Event::ButtonReleased(
            mouse::Button::Left,
        )));
    }

    /// A click there.
    pub(crate) fn click(&mut self, at: Point) -> Status {
        self.point(at);
        let heard = self.press();
        self.release();
        heard
    }

    /// A click with the right button there.
    pub(crate) fn right_click(&mut self, at: Point) {
        self.point(at);
        self.event(Event::Mouse(mouse::Event::ButtonPressed(
            mouse::Button::Right,
        )));
        self.event(Event::Mouse(mouse::Event::ButtonReleased(
            mouse::Button::Right,
        )));
    }

    /// The button goes down at the first place and up at the last one.
    pub(crate) fn drag(&mut self, way: &[Point]) {
        for (step, at) in way.iter().enumerate() {
            self.point(*at);
            if step == 0 {
                self.press();
            }
        }
        self.release();
    }

    /// The wheel turns: so many notches towards the user.
    pub(crate) fn wheel(&mut self, notches: f32) {
        let delta = mouse::ScrollDelta::Lines {
            x: 0.0,
            y: -notches,
        };
        self.event(Event::Mouse(mouse::Event::WheelScrolled { delta }));
    }

    /// These keys are held down from now on.
    pub(crate) fn hold(&mut self, held: keyboard::Modifiers) {
        self.held = held;
        self.event(Event::Keyboard(keyboard::Event::ModifiersChanged(held)));
    }

    /// A key is typed.
    pub(crate) fn key(&mut self, key: impl Into<keyboard::Key>) -> Status {
        let key = key.into();
        // Some of the keys with a name have a text too, as winit gives it.
        let text = match &key {
            _ if self.held.command() || self.held.alt() => None,
            keyboard::Key::Character(sign) => Some(sign.to_string()),
            keyboard::Key::Named(Named::Space) => Some(" ".to_owned()),
            keyboard::Key::Named(Named::Enter) => Some("\r".to_owned()),
            keyboard::Key::Named(Named::Tab) => Some("\t".to_owned()),
            keyboard::Key::Named(Named::Backspace) => Some("\u{8}".to_owned()),
            keyboard::Key::Named(Named::Escape) => Some("\u{1b}".to_owned()),
            keyboard::Key::Named(Named::Delete) => Some("\u{7f}".to_owned()),
            _ => None,
        };
        let physical_key =
            keyboard::key::Physical::Unidentified(keyboard::key::NativeCode::Unidentified);
        let heard = self.event(Event::Keyboard(keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key.clone(),
            physical_key,
            location: keyboard::Location::Standard,
            modifiers: self.held,
            text: text.map(Into::into),
            repeat: false,
        }));
        self.event(Event::Keyboard(keyboard::Event::KeyReleased {
            key: key.clone(),
            modified_key: key,
            physical_key,
            location: keyboard::Location::Standard,
            modifiers: self.held,
        }));
        heard
    }

    /// The key of a letter or another sign is typed.
    pub(crate) fn letter(&mut self, sign: char) -> Status {
        self.key(keyboard::Key::Character(sign.to_string().into()))
    }

    /// Asks the widgets something, or tells them something.
    pub(crate) fn operate(&mut self, operation: &mut dyn Operation) {
        let cache = std::mem::take(&mut self.cache);
        let view = (self.view)(&self.state);
        let mut ui = UserInterface::build(view, self.size, cache, &mut self.renderer);
        ui.operate(&self.renderer, operation);
        self.cache = ui.into_cache();
    }

    /// Everything written in the window, and where.
    pub(crate) fn texts(&mut self) -> Vec<(String, Rectangle)> {
        let mut read = Read::default();
        self.operate(&mut read);
        read.texts
    }

    /// Where this is written, if it is.
    pub(crate) fn find(&mut self, text: &str) -> Option<Rectangle> {
        let texts = self.texts();
        let found = texts.into_iter().find(|(written, _)| written == text);
        found.map(|(_, at)| at)
    }

    /// A click on this text.
    pub(crate) fn click_on(&mut self, text: &str) {
        let at = self.find(text).unwrap_or_else(|| {
            let texts = self.texts().into_iter().map(|(text, _)| text);
            panic!("no {text:?} in {:?}", texts.collect::<Vec<_>>())
        });
        self.click(at.center());
    }
}

/// Reads what is written.
#[derive(Default)]
struct Read {
    texts: Vec<(String, Rectangle)>,
}

impl Operation for Read {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }

    fn text(&mut self, _id: Option<&widget::Id>, bounds: Rectangle, text: &str) {
        self.texts.push((text.to_owned(), bounds));
    }
}

/// Gives the keyboard to the widget at this place among those that can have it.
pub(crate) struct Focus(pub(crate) usize);

impl Operation for Focus {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }

    fn focusable(
        &mut self,
        _id: Option<&widget::Id>,
        _bounds: Rectangle,
        state: &mut dyn Focusable,
    ) {
        if self.0 == 0 {
            state.focus();
        } else {
            state.unfocus();
        }
        self.0 = self.0.wrapping_sub(1);
    }
}
