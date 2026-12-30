//! How long the table takes per frame, at two sizes of table and three of window: the numbers of `docs/gui-spikes.md`,
//! S1. It needs no screen. Everything of a frame is measured but the last step, the copy to the window: the table is
//! made anew, laid out and drawn, and the whole window is painted, not only what changed.
#![expect(clippy::print_stdout, reason = "it prints what it measured")]
#![expect(clippy::expect_used, reason = "a measurement that cannot be made ends")]

use std::time::{Duration, Instant};

use iced::advanced::graphics::Viewport;
use iced::advanced::renderer::Style;
use iced::advanced::{clipboard, mouse, renderer::Headless};
use iced::{Alignment, Color, Element, Event, Font, Pixels, Point, Rectangle, Size, Theme};
use iced_test::runtime::user_interface::{Cache, UserInterface};
use rbw_gui::table::{Act, Column, Table, Width};
use rustix::time::{ClockId, clock_gettime};

const FRAMES: usize = 100;

/// What a run is called, and what happens before each of its frames.
type Run<'a> = (&'a str, &'a dyn Fn(usize) -> Option<Event>);

/// A row as the Transactions tab has them: a date, a kind, a label and an amount, different in every row.
fn cell(row: usize, column: usize) -> String {
    match column {
        0 => format!(
            "{:02}/{:02}/{:02} {:02}:{:02}",
            row % 28 + 1,
            row % 12 + 1,
            row % 90,
            row % 24,
            row % 60
        ),
        1 => ["Received with", "Sent to", "Mined", "Payment to yourself"][row % 4].to_owned(),
        2 => format!(
            "label number {} of somebody with a longer name than fits",
            row.wrapping_mul(2_654_435_761) % 9973
        ),
        _ => format!("{}.{:08}", row % 21, row.wrapping_mul(48_271) % 100_000_000),
    }
}

/// The time this thread ran, as the kernel counts it: what else the machine does is not in it.
fn ran() -> Duration {
    let ran = clock_gettime(ClockId::ThreadCPUTime);
    Duration::new(
        ran.tv_sec.try_into().expect("seconds"),
        ran.tv_nsec.try_into().expect("nanoseconds"),
    )
}

fn table<'a>(rows: usize, current: usize) -> Element<'a, Act> {
    let column = |title: &str, width, align| Column {
        title: title.to_owned(),
        width,
        align,
    };
    let columns = vec![
        column("Date", Width::Content, Alignment::Start),
        column("Type", Width::Fixed(140.0), Alignment::Start),
        column("Label", Width::Fixed(260.0), Alignment::Start),
        column("Amount (BTC)", Width::Fixed(160.0), Alignment::End),
    ];
    Table::new(columns, rows, cell, |act| act)
        .chosen(move |row| row == current, Some(current))
        .order(0, false)
        .striped()
        .into()
}

/// Draws so many frames, each after the event that `event` gives, and returns how long each took.
fn frames(
    rows: usize,
    size: Size<u32>,
    scale: f32,
    event: impl Fn(usize) -> Option<Event>,
) -> Vec<[Duration; 2]> {
    let viewport = Viewport::with_physical_size(size, scale);
    let bounds = viewport.logical_size();
    let theme = Theme::Light;
    let new = <iced::Renderer as Headless>::new(Font::with_name("Fira Sans"), Pixels(13.0), None);
    let mut renderer = iced::futures::executor::block_on(new).expect("the software renderer");
    let mut buffer = vec![0_u8; size.width as usize * size.height as usize * 4];
    let mut mask = tiny_skia::Mask::new(size.width, size.height).expect("a mask");
    let cursor = mouse::Cursor::Available(Point::new(bounds.width / 2.0, bounds.height / 2.0));
    let mut cache = Cache::default();
    let mut times = Vec::new();
    for frame in 0..FRAMES + 20 {
        let started = ran();
        let mut messages = Vec::new();
        let mut ui = UserInterface::build(table(rows, 3), bounds, cache, &mut renderer);
        let redraw = Event::Window(iced::window::Event::RedrawRequested(Instant::now()));
        let events: Vec<Event> = event(frame).into_iter().chain([redraw]).collect();
        let _ = ui.update(
            &events,
            cursor,
            &mut renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        ui.draw(
            &mut renderer,
            &theme,
            &Style {
                text_color: Color::BLACK,
            },
            cursor,
        );
        cache = ui.into_cache();
        let made = ran() - started;
        let mut pixels =
            tiny_skia::PixmapMut::from_bytes(&mut buffer, size.width, size.height).expect("pixels");
        renderer.draw(
            &mut pixels,
            &mut mask,
            &viewport,
            &[Rectangle::with_size(bounds)],
            Color::WHITE,
        );
        // The first frames load the fonts.
        if frame >= 20 {
            times.push([made, ran() - started]);
        }
    }
    times
}

fn main() {
    let wheel = |lines: f32| {
        Event::Mouse(mouse::Event::WheelScrolled {
            delta: mouse::ScrollDelta::Lines { x: 0.0, y: lines },
        })
    };
    println!(
        "rows      window        what                     made p50   frame p50   p95     max  (ms)"
    );
    for rows in [0, 1_000, 100_000] {
        for (size, scale) in [((1000, 700), 1.0), ((1920, 1080), 1.0), ((2880, 1800), 2.0)] {
            let size = Size::new(size.0, size.1);
            // Three rows a notch, there and back again, so that a short table does not come to its end.
            let there = |frame: usize| {
                if (frame / 25).is_multiple_of(2) {
                    -1.0
                } else {
                    1.0
                }
            };
            let step = |frame| Some(wheel(there(frame)));
            let page = |frame| Some(wheel(there(frame) * 13.0));
            let still = |_| None;
            let runs: [Run<'_>; 3] = [
                ("nothing changes", &still),
                ("the wheel, 3 rows", &step),
                ("a page, all rows new", &page),
            ];
            for (what, event) in runs {
                let mut times = frames(rows, size, scale, event);
                let pick = |times: &[[Duration; 2]], part: usize, of: usize| {
                    times
                        .get(times.len() * of / 100)
                        .map_or(0.0, |time| time[part].as_secs_f64() * 1000.0)
                };
                times.sort_by_key(|time| time[0]);
                let made = pick(&times, 0, 50);
                times.sort_by_key(|time| time[1]);
                let window = format!("{}x{}@{scale}", size.width, size.height);
                println!(
                    "{rows:<9} {window:<13} {what:<24} {made:>7.2} {:>10.2} {:>8.2} {:>7.2}",
                    pick(&times, 1, 50),
                    pick(&times, 1, 95),
                    pick(&times, 1, 99),
                );
            }
        }
    }
}
