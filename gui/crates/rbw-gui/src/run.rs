//! The program: the toolkit's window around [`App`], and everything that is done outside of it.
//!
//! [`App`] says what is to be done, and this does it. So there is nothing to decide here, and what is here cannot be
//! tested without a screen.

use std::any::Any;
use std::cell::{Cell, OnceCell};
use std::env;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;
use std::rc::Rc;

use iced::advanced::widget::operate;
use iced::widget::operation::focus;
use iced::widget::space;
use iced::{Element, Point, Settings, Size, Task, Theme, clipboard, window};
use rbw_gui_core::console::{Answer, Failure};
use rbw_gui_core::rpc::Call;
use rbw_gui_core::text::Tr;
use rbw_gui_core::texts::{application, button, main_window, own};
use rbw_gui_core::window::{Reply, Request};
use rbw_gui_link::{Link, attach};
use rustix::process::{
    DumpableBehavior, Resource, Rlimit, getrlimit, set_dumpable_behavior, setrlimit,
};

use crate::app::{App, Effect, Message, Setup};
use crate::ask::{Alarm, Lost, blocking};
use crate::button::Button;
use crate::cli::{self, Asked, Options, PRODUCT, VERSION};
use crate::modal::Modal;
use crate::panics::{self, said};
use crate::reader::{Reader, page};
use crate::settings::{File, Geometry};
use crate::whole::Whole;
use crate::{clock, desktop, output, views};

/// The height of the window's letters, in pixels.
const LETTERS: f32 = 13.0;
/// The smallest main window.
const LEAST: Size = Size::new(640.0, 360.0);
/// A window that has nothing but something to say.
const NOTICE: Size = Size::new(520.0, 260.0);

/// Runs the program from its command line to its end.
#[must_use]
pub fn program() -> ExitCode {
    panics::watch();
    catch_unwind(start).unwrap_or_else(|panic| broke(&Tr::english(), &*panic))
}

/// Says that the code broke, and how.
fn broke(tr: &Tr, panic: &(dyn Any + Send)) -> ExitCode {
    let why = [tr.with(&application::FATAL, &[PRODUCT]), said(panic)];
    output::complain(&format!("Error: {}", why.join("\n")));
    ExitCode::FAILURE
}

fn start() -> ExitCode {
    let tr = Tr::english();
    if let Err(error) = keep_to_itself() {
        // GU-908 is no wish.
        output::complain(&format!("Error: {error}"));
        return ExitCode::FAILURE;
    }
    match cli::read(&tr, env::args_os()) {
        Ok(Asked::Print(text)) => {
            output::say(&text);
            ExitCode::SUCCESS
        }
        Ok(Asked::Run(options)) => run(tr, options),
        Err(wrong) => refuse(tr, &wrong.line, wrong.window),
    }
}

/// Nobody may look into the program's memory, and it is not written to a file when it breaks: a password is in it
/// (spec/08 GU-908).
fn keep_to_itself() -> io::Result<()> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    // Only the limit that a program can raise again, for those that are opened from here have it too.
    let limit = Rlimit {
        current: Some(0),
        ..getrlimit(Resource::Core)
    };
    setrlimit(Resource::Core, limit)?;
    Ok(())
}

/// Says what is wrong where the program was started from, and in a window for who started it from none.
fn refuse(tr: Tr, line: &str, text: String) -> ExitCode {
    output::complain(&format!("Error: {line}"));
    if desktop::has_a_screen() {
        let text = tr.with(&main_window::ERROR_IS, &[&text]);
        // It was said already.
        let _ = catch_unwind(AssertUnwindSafe(|| say(tr, text)));
    }
    ExitCode::FAILURE
}

/// The program before its window is opened: its state, and what it reaches the node and its own file with.
#[derive(Clone, Debug)]
pub(crate) struct Ready {
    pub(crate) setup: Setup,
    pub(crate) link: Link,
    pub(crate) file: File,
}

impl Ready {
    /// Finds the node that is to be shown.
    ///
    /// # Errors
    /// Why there is none, for the user.
    pub(crate) fn new(tr: &Tr, options: Options) -> Result<Ready, String> {
        let connect = options.connect.as_deref();
        let (chain, endpoint) = attach(tr, &options.datadir, options.chain, connect)?;
        let (file, kept) = File::open(PRODUCT, chain);
        let datadir = options.datadir.join(chain.base_params().data_dir());
        let setup = Setup {
            tr: tr.clone(),
            now: clock::now(),
            local: clock::local,
            product: PRODUCT,
            version: VERSION,
            chain: chain.as_str(),
            help: options.help,
            datadir: Some(datadir.display().to_string()),
            kept,
            pays: options.pays,
        };
        let link = Link {
            tr: tr.clone(),
            endpoint,
            health: None,
        };
        Ok(Ready { setup, link, file })
    }
}

fn run(tr: Tr, options: Options) -> ExitCode {
    let minimized = options.minimized;
    let ready = match Ready::new(&tr, options) {
        Ok(ready) => ready,
        Err(why) => return refuse(tr, &why, why.clone()),
    };
    if !desktop::has_a_screen() {
        output::complain("Error: there is no screen (neither WAYLAND_DISPLAY nor DISPLAY is set)");
        return ExitCode::FAILURE;
    }
    let start = Start {
        ready,
        minimized,
        failed: Rc::default(),
    };
    let failed = Rc::clone(&start.failed);
    let has_begun = Rc::new(Cell::new(false));
    let begun = Rc::clone(&has_begun);
    let boot = move || {
        begun.set(true);
        Program::start(start.clone())
    };
    let done = catch_unwind(AssertUnwindSafe(|| {
        iced::daemon(boot, Program::update, Program::view)
            .settings(settings())
            .title(Program::title)
            .theme(theme)
            .subscription(|_: &Program| window::events().map(|(id, event)| Say::Window(id, event)))
            .run()
    }));
    match done {
        Ok(Ok(())) if !failed.get() => ExitCode::SUCCESS,
        // The window has said why.
        Ok(Ok(())) => ExitCode::FAILURE,
        Ok(Err(error)) => {
            output::complain(&format!("Error: {error}"));
            ExitCode::FAILURE
        }
        // The toolkit has no other way to say that nobody answers at the screen.
        Err(panic) if !has_begun.get() => {
            output::complain(&format!(
                "Error: the screen that WAYLAND_DISPLAY or DISPLAY names cannot be used\n{}",
                said(&*panic)
            ));
            ExitCode::FAILURE
        }
        Err(panic) => broke(&tr, &*panic),
    }
}

fn settings() -> Settings {
    Settings {
        id: Some(PRODUCT.to_owned()),
        default_text_size: LETTERS.into(),
        ..Settings::default()
    }
}

fn theme<State>(_: &State, _: window::Id) -> Theme {
    Theme::Light
}

/// A window of this program.
fn a_window(size: Size) -> window::Settings {
    let mut settings = window::Settings {
        size,
        position: window::Position::Centered,
        exit_on_close_request: false,
        ..window::Settings::default()
    };
    // The name of the file that tells the desktop about the program.
    settings.platform_specific.application_id = PRODUCT.to_owned();
    settings
}

fn main_window(geometry: Geometry) -> window::Settings {
    let (width, height) = geometry.size;
    let size = Size::new(width as f32, height as f32);
    let corner = geometry.corner.map(|(x, y)| Point::new(x as f32, y as f32));
    window::Settings {
        position: corner.map_or(window::Position::Centered, window::Position::Specific),
        maximized: geometry.maximized,
        min_size: Some(LEAST),
        ..a_window(size.max(LEAST))
    }
}

/// What the window is opened with.
#[derive(Clone, Debug)]
struct Start {
    ready: Ready,
    minimized: bool,
    failed: Rc<Cell<bool>>,
}

/// Something happened.
#[derive(Clone, Debug)]
enum Say {
    /// To the program's state.
    App(Message),
    /// To a window.
    Window(window::Id, window::Event),
    /// What the program broke with was read.
    Quit,
}

struct Program {
    app: App,
    main: window::Id,
    link: Link,
    /// Without one the window asks nothing by itself, and has said so.
    alarm: Option<Alarm>,
    file: File,
    /// The keyboard is with the window, so the window can be seen.
    is_active: bool,
    /// What the program broke with. Nothing happens in it afterwards.
    broken: OnceCell<String>,
    failed: Rc<Cell<bool>>,
}

impl Program {
    fn start(start: Start) -> (Program, Task<Say>) {
        let Ready { setup, link, file } = start.ready;
        let mut app = App::new(setup);
        let geometry = app.geometry();
        let (main, opened) = window::open(main_window(geometry));
        // The toolkit asks for the whole screen before the window is on it, where X11's window managers do not hear it.
        let maximized = geometry.maximized.then(|| window::maximize(main, true));
        let minimized = start.minimized.then(|| window::minimize(main, true));
        let then = maximized.into_iter().chain(minimized);
        let opened = opened.discard().chain(Task::batch(then));
        let mut tasks = vec![opened];
        let alarm = match Alarm::new(|| clock::now().millis) {
            Ok((alarm, rings)) => {
                tasks.push(Task::run(rings, |()| Say::App(Message::Woke)));
                Some(alarm)
            }
            Err(_) => {
                app.update(failure(&app.tr, Lost::NoThread), clock::now());
                None
            }
        };
        let effects = app.start();
        let program = Program {
            app,
            main,
            link,
            alarm,
            file,
            is_active: true,
            broken: OnceCell::new(),
            failed: start.failed,
        };
        tasks.extend(effects.into_iter().map(|effect| program.act(effect)));
        (program, Task::batch(tasks))
    }

    fn title(&self, _: window::Id) -> String {
        self.app.title()
    }

    fn update(&mut self, say: Say) -> Task<Say> {
        if self.broken.get().is_some() {
            return match say {
                Say::Quit | Say::Window(_, window::Event::CloseRequested) => iced::exit(),
                _ => Task::none(),
            };
        }
        let done = catch_unwind(AssertUnwindSafe(|| self.hear(say)));
        done.unwrap_or_else(|panic| {
            self.stop(&*panic);
            Task::none()
        })
    }

    fn view(&self, _: window::Id) -> Element<'_, Say> {
        if self.broken.get().is_none() {
            match catch_unwind(AssertUnwindSafe(|| views::window(&self.app))) {
                Ok(view) => return view.map(Say::App),
                Err(panic) => self.stop(&*panic),
            }
        }
        let tr = &self.app.tr;
        let why = self.broken.get().map_or("", String::as_str);
        let why = [&tr.with(&application::FATAL, &[PRODUCT]), why].join("\n\n");
        notice(tr, tr.text(&application::RUNAWAY), why, Say::Quit)
    }

    /// The program broke. What it was doing is half done, so it goes no further.
    fn stop(&self, panic: &(dyn Any + Send)) {
        self.failed.set(true);
        let _ = self.broken.set(said(panic));
    }

    fn hear(&mut self, say: Say) -> Task<Say> {
        match say {
            Say::App(message) => {
                // A window that is minimized is told nothing about it.
                let is_woken = matches!(message, Message::Woke) && !self.is_active;
                let look = is_woken.then(|| self.look());
                Task::batch(look.into_iter().chain([self.tell(message)]))
            }
            Say::Window(id, event) if id == self.main => match event {
                window::Event::CloseRequested => self.tell(Message::Exit),
                window::Event::Resized(size) => window::is_maximized(id)
                    .map(move |is_large| Say::App(Message::Resized(size, is_large))),
                window::Event::Moved(corner) => window::is_maximized(id)
                    .map(move |is_large| Say::App(Message::Moved(corner, is_large))),
                window::Event::Focused => {
                    self.is_active = true;
                    self.tell(Message::Visible(true))
                }
                window::Event::Unfocused => {
                    self.is_active = false;
                    self.look()
                }
                _ => Task::none(),
            },
            Say::Window(..) | Say::Quit => Task::none(),
        }
    }

    /// Whether the window can be seen, as far as the desktop tells that.
    fn look(&self) -> Task<Say> {
        window::is_minimized(self.main)
            .map(|is_minimized| Say::App(Message::Visible(is_minimized != Some(true))))
    }

    fn tell(&mut self, message: Message) -> Task<Say> {
        let effects = self.app.update(message, clock::now());
        Task::batch(effects.into_iter().map(|effect| self.act(effect)))
    }

    fn act(&self, effect: Effect) -> Task<Say> {
        let tr = self.app.tr.clone();
        let link = self.link.clone();
        match effect {
            Effect::Ask(ask, request) => {
                let is_call = matches!(request, Request::Call(_));
                let answer = blocking(move || link.ask(&request));
                answer.map(move |reply| {
                    let reply = reply.unwrap_or_else(|lost| match is_call {
                        true => Reply::Call(Err(Failure::Local(why(&tr, lost)))),
                        false => Reply::Get(None),
                    });
                    Say::App(Message::Heard(ask, reply))
                })
            }
            Effect::Run(command) => blocking(move || link.run(&command)).map(move |answer| {
                let answer = answer.unwrap_or_else(|lost| Answer::Error(why(&tr, lost)));
                Say::App(Message::Answered(answer))
            }),
            Effect::Stop => {
                let stop = Request::Call(Call::new("stop", []));
                blocking(move || link.ask(&stop)).discard()
            }
            Effect::Wake(at) => {
                if let Some(alarm) = &self.alarm {
                    alarm.set(at);
                }
                Task::none()
            }
            Effect::Focus(id) => focus(id),
            Effect::Page(id, pages) => {
                let scroll: Task<()> = operate(page(id, pages));
                scroll.discard()
            }
            Effect::Copy(text) => Task::batch([
                clipboard::write(text.clone()),
                clipboard::write_primary(text),
            ]),
            Effect::Open(file) => {
                let names = tr.clone();
                let opened = blocking(move || desktop::open(&names, &file));
                opened.then(move |opened| match opened {
                    Ok(Ok(())) => Task::none(),
                    Ok(Err(why)) => Task::done(Say::App(Message::Failed(why))),
                    Err(lost) => Task::done(Say::App(failure(&tr, lost))),
                })
            }
            Effect::Minimize => window::minimize(self.main, true),
            Effect::Save => {
                // The window works without it.
                if let Err(error) = self.file.write(&self.app.kept()) {
                    output::complain(&error);
                }
                Task::none()
            }
            Effect::Exit => iced::exit(),
        }
    }
}

/// Why something in the background gave nothing.
fn why(tr: &Tr, lost: Lost) -> String {
    let why = match lost {
        Lost::NoThread => &own::NO_THREAD,
        Lost::Broke => &application::RUNAWAY,
    };
    tr.text(why).to_owned()
}

fn failure(tr: &Tr, lost: Lost) -> Message {
    Message::Failed(why(tr, lost))
}

/// A window with a text and a button, and nothing else.
fn notice<'a, Said: Clone + 'a>(
    tr: &'a Tr,
    title: &str,
    text: String,
    close: Said,
) -> Element<'a, Said> {
    let ok = Button::new(tr.text(&button::OK)).on_press(close.clone());
    let text = Reader::value(text, tr).width(iced::Fill);
    let frame = views::frame(title.to_owned(), NOTICE.width, text.into(), ok);
    let window = Modal::new(space(), Some(frame))
        .window()
        .on_escape(close.clone())
        .on_enter(close);
    Whole::new(window).into()
}

/// Shows that window until it was read.
fn say(tr: Tr, text: String) -> iced::Result {
    /// What is said, and in which language.
    type Said = (Tr, String);
    fn view((tr, text): &Said, _: window::Id) -> Element<'_, ()> {
        notice(tr, PRODUCT, text.clone(), ())
    }
    let boot = move || {
        let (_, opened) = window::open(a_window(NOTICE));
        ((tr.clone(), text.clone()), opened.discard())
    };
    iced::daemon(boot, |_: &mut Said, ()| iced::exit(), view)
        .settings(settings())
        .title(PRODUCT)
        .theme(theme)
        .subscription(|_| window::close_requests().map(|_| ()))
        .run()
}
