//! The whole program beside a real node, in a window that nobody sees: another program is its user.
//!
//! The one test here is run by `conformance/oracles/gui.py` alone (`spec/09-conformance.md` CF-100). That says what the
//! user does, one line of JSON for each thing, such as `["click", "Peers"]`, and gets back what the window shows then.
//! So what the window should show is worked out by somebody else than the program, from what the node says to them.
//!
//! All of it is the program's own but for `run.rs`, the few lines that open a window and do things outside of it. The
//! node is asked here too, one question after the other.

use std::collections::VecDeque;
use std::env;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::thread::sleep;
use std::time::Duration;

use iced::advanced::widget::Id;
use iced::advanced::widget::operation::focusable::focus;
use iced::keyboard::key::Named;
use iced::keyboard::{Key, Modifiers};
use iced::{Point, Rectangle, Size};
use rbw_gui_core::rpc::Call;
use rbw_gui_core::text::Tr;
use rbw_gui_core::window::Request;
use rbw_gui_link::Link;
use rbw_json::Value;

use crate::app::{App, Effect, Message};
use crate::cli::{self, Asked};
use crate::clock;
use crate::reader::page;
use crate::run::Ready;
use crate::screen::Screen;
use crate::settings::File;
use crate::views;

/// The environment variable with the socket that the user is at.
const USER: &str = "RBW_GUI_USER";
/// How large the window is at first.
const SIZE: Size = Size::new(1200.0, 900.0);

/// The program, with the node that it shows.
struct Live {
    app: App,
    link: Link,
    file: File,
    /// When it is to be woken.
    wake: Option<i64>,
    /// What else was to be done.
    done: Vec<Effect>,
}

type Window = Screen<Live, Message>;

impl Live {
    fn open(line: &[&str]) -> Result<Window, String> {
        let tr = Tr::english();
        let line = [&["rbw-gui"], line].concat();
        let options = match cli::read(&tr, line.into_iter().map(OsString::from)) {
            Ok(Asked::Run(options)) => options,
            Ok(Asked::Print(text)) => return Err(text),
            Err(wrong) => return Err(wrong.line),
        };
        let Ready { setup, link, file } = Ready::new(&tr, options)?;
        let mut app = App::new(setup);
        let effects = app.start();
        let mut live = Live {
            app,
            link,
            file,
            wake: None,
            done: Vec::new(),
        };
        live.follow(effects);
        let window = Screen::new(SIZE, live, |live| views::window(&live.app), Live::hear);
        let mut window = window.of_the_program();
        settle(&mut window);
        Ok(window)
    }

    fn hear(&mut self, message: Message) {
        let effects = self.app.update(message, clock::now());
        self.follow(effects);
    }

    fn follow(&mut self, effects: Vec<Effect>) {
        let mut effects = VecDeque::from(effects);
        while let Some(effect) = effects.pop_front() {
            let message = match effect {
                Effect::Ask(ask, request) => Message::Heard(ask, self.link.ask(&request)),
                Effect::Run(command) => Message::Answered(self.link.run(&command)),
                Effect::Stop => {
                    // Nobody waits for what it says.
                    let _ = self.link.ask(&Request::Call(Call::new("stop", [])));
                    continue;
                }
                Effect::Wake(at) => {
                    self.wake = at;
                    continue;
                }
                Effect::Save => {
                    self.file.write(&self.app.kept()).expect("a file");
                    continue;
                }
                effect => {
                    self.done.push(effect);
                    continue;
                }
            };
            effects.extend(self.app.update(message, clock::now()));
        }
    }
}

/// Does what the toolkit would do with the widgets.
fn settle(window: &mut Window) {
    for effect in std::mem::take(&mut window.state.done) {
        match effect {
            Effect::Focus(id) => window.operate(&mut focus::<()>(Id::new(id))),
            Effect::Page(id, by) => window.operate(&mut page::<()>(id, by)),
            Effect::Copy(text) => window.board.copied = Some(text),
            effect => window.state.done.push(effect),
        }
    }
}

/// So much time goes by.
fn wait(window: &mut Window, millis: i64) {
    let until = clock::now().millis + millis;
    loop {
        let next = window.state.wake.map_or(until, |wake| wake.min(until));
        let left = next.saturating_sub(clock::now().millis).max(0);
        sleep(Duration::from_millis(left.unsigned_abs()));
        let now = clock::now().millis;
        // It rings once.
        if window.state.wake.take_if(|wake| *wake <= now).is_some() {
            window.state.hear(Message::Woke);
            settle(window);
        }
        if now >= until {
            break;
        }
    }
    window.wait(Duration::from_millis(millis.unsigned_abs()));
}

/// A key as a menu writes it, such as `Ctrl+T`.
fn press(window: &mut Window, keys: &str) -> Result<(), String> {
    let mut held = Modifiers::empty();
    let mut name = keys;
    while let Some((modifier, rest)) = name.split_once('+').filter(|(_, rest)| !rest.is_empty()) {
        held |= match modifier {
            "Ctrl" => Modifiers::CTRL,
            "Shift" => Modifiers::SHIFT,
            "Alt" => Modifiers::ALT,
            _ => return Err(format!("no modifier {modifier:?}")),
        };
        name = rest;
    }
    let key = match name {
        "Enter" => Key::Named(Named::Enter),
        "Escape" => Key::Named(Named::Escape),
        "Tab" => Key::Named(Named::Tab),
        "Up" => Key::Named(Named::ArrowUp),
        "Down" => Key::Named(Named::ArrowDown),
        "PageUp" => Key::Named(Named::PageUp),
        "PageDown" => Key::Named(Named::PageDown),
        sign if sign.chars().count() == 1 => Key::Character(sign.to_lowercase().into()),
        _ => return Err(format!("no key {name:?}")),
    };
    window.hold(held);
    window.key(key);
    window.hold(Modifiers::empty());
    Ok(())
}

/// Where this is written: the first of these texts, or the last one, which is above all others.
fn find(window: &mut Window, text: &str, is_last: bool) -> Result<Point, String> {
    let mut places = window
        .texts()
        .into_iter()
        .filter(|(written, _)| written == text);
    let place = if is_last {
        places.next_back()
    } else {
        places.next()
    };
    let (_, place): (String, Rectangle) =
        place.ok_or_else(|| format!("{text:?} is not in the window"))?;
    Ok(place.center())
}

fn number<T: std::str::FromStr>(text: &str) -> Result<T, String> {
    text.parse()
        .map_err(|_| format!("{text:?} is not a number"))
}

fn act(window: &mut Window, line: &[&str]) -> Result<(), String> {
    match line {
        ["click", text] => {
            let at = find(window, text, false)?;
            window.click(at);
        }
        ["click above", text] => {
            let at = find(window, text, true)?;
            window.click(at);
        }
        ["right click", text] => {
            let at = find(window, text, false)?;
            window.right_click(at);
        }
        ["click at", x, y] => {
            window.click(Point::new(number(x)?, number(y)?));
        }
        ["point at", text] => {
            let at = find(window, text, true)?;
            window.point(at);
        }
        ["write", text] => {
            for sign in text.chars() {
                window.letter(sign);
            }
        }
        ["press", keys] => press(window, keys)?,
        ["wait", millis] => wait(window, number(millis)?),
        ["size", width, height] => window.resize(Size::new(number(width)?, number(height)?)),
        _ => return Err(format!("no such thing to do: {line:?}")),
    }
    settle(window);
    Ok(())
}

/// What there is to see.
fn seen(window: &mut Window) -> Value {
    let mut texts = Value::array();
    for (text, place) in window.texts() {
        let mut one = Value::array();
        let place = [place.x, place.y, place.width, place.height];
        let place = place.map(|length| Value::int(length.round() as i64));
        one.push(Value::str(text)).expect("an array");
        one.push_all(place).expect("an array");
        texts.push(one).expect("an array");
    }
    let mut done = Value::array();
    for effect in std::mem::take(&mut window.state.done) {
        done.push(Value::str(format!("{effect:?}")))
            .expect("an array");
    }
    let mut seen = Value::object();
    let copied = window
        .board
        .copied
        .clone()
        .map_or_else(Value::default, Value::str);
    for (name, value) in [
        ("title", Value::str(window.state.app.title())),
        ("texts", texts),
        ("copied", copied),
        ("done", done),
    ] {
        seen.push_kv(name, value).expect("an object");
    }
    seen
}

#[test]
#[ignore = "it needs a user and a node: conformance/oracles/gui.py has both"]
fn a_user_beside_a_real_node() {
    let user = env::var_os(USER).expect("RBW_GUI_USER, the socket of who uses the program");
    let mut answers = UnixStream::connect(user).expect("the user's socket");
    let lines = BufReader::new(answers.try_clone().expect("the user's socket"));
    let mut window = None;
    for line in lines.lines() {
        let line = Value::read(line.expect("a line")).expect("JSON");
        let line = line.values().iter().map(|word| word.get_str());
        let line: Vec<&str> = line.collect::<Result<_, _>>().expect("words");
        let done = match (&mut window, line.as_slice()) {
            // The one before goes away.
            (_, ["open", line @ ..]) => Live::open(line).map(|new| window = Some(new)),
            (Some(window), line) => act(window, line),
            (None, _) => Err("there is no window yet".to_owned()),
        };
        let mut answer = window.as_mut().map_or_else(Value::object, seen);
        if let Err(why) = done {
            answer.push_kv("wrong", Value::str(why)).expect("an object");
        }
        answers.write_all(&answer.write()).expect("the user");
        answers.write_all(b"\n").expect("the user");
    }
}
