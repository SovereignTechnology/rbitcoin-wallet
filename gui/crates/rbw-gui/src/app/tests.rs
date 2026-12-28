//! The program as a user has it: clicks and keys in its window, with a node that is played.

use std::time::Duration;

use iced::advanced::widget::Id;
use iced::advanced::widget::operation::focusable::focus;
use iced::keyboard::key::Named;
use iced::keyboard::{Key, Modifiers};

use super::*;
use crate::played::{Node, Played, SIZE, behind, core, error, ours};
use crate::reader::page;
use crate::screen::Screen;

type Window = Screen<Played, Message>;

/// How many things happen in each window of the last test here.
const STEPS: usize = 60;

fn open(node: Node) -> Window {
    Played::new(node, |_| {}).screen()
}

/// Does what the toolkit would do with the widgets, and gives the rest of what was to be done.
fn done(window: &mut Window) -> Vec<Effect> {
    let mut rest = Vec::new();
    for effect in std::mem::take(&mut window.state.done) {
        match effect {
            Effect::Focus(id) => window.operate(&mut focus::<()>(Id::new(id))),
            Effect::Page(id, by) => window.operate(&mut page::<()>(id, by)),
            effect => rest.push(effect),
        }
    }
    rest
}

fn with_ctrl(window: &mut Window, key: impl Into<Key>) {
    window.hold(Modifiers::CTRL);
    window.key(key);
    window.hold(Modifiers::empty());
}

fn write(window: &mut Window, text: &str) {
    for sign in text.chars() {
        window.letter(sign);
    }
}

fn is_there(window: &mut Window, text: &str) -> bool {
    window.says(text)
}

/// A click on what is written above everything else that says the same: a menu's line, a dialog's button.
fn click_above(window: &mut Window, text: &str) {
    let Some(at) = window.reach(text, true) else {
        panic!("no {text:?} in {:?}", window.texts());
    };
    window.click(at);
}

/// Chooses a line of the menu bar.
fn choose(window: &mut Window, menu: &str, line: &str) {
    window.click_on(menu);
    click_above(window, line);
}

/// A click with the right button on this text, and on that line of the menu that opens.
fn choose_at(window: &mut Window, text: &str, line: &str) {
    let at = window.find(text).expect("a text").center();
    window.right_click(at);
    click_above(window, line);
}

fn app(window: &Window) -> &App {
    &window.state.app
}

fn chosen_peers(window: &Window) -> Vec<i64> {
    let peers = &app(window).node.peers;
    let ids = peers.rows().iter().map(|peer| peer.id);
    ids.filter(|id| peers.is_chosen(*id)).collect()
}

fn line(window: &Window) -> &str {
    app(window).node.console.input().text()
}

#[test]
fn each_tab_opens_by_a_click_by_its_keys_and_from_the_menu() {
    let mut window = open(core);
    assert_eq!(app(&window).title(), "rbitcoin-wallet - [signet]");
    assert_eq!(app(&window).node.tab, Tab::Information);
    assert!(is_there(&mut window, "/Satoshi:32.1.0/") && is_there(&mut window, "/srv/node/signet"));
    let tabs = [
        (Tab::Console, "Console", 't', Tab::Peers),
        (Tab::Traffic, "Network Traffic", 'n', Tab::Console),
        (Tab::Peers, "Peers", 'p', Tab::Console),
        (Tab::Information, "Information", 'i', Tab::Console),
    ];
    for (tab, title, key, other) in tabs {
        window.click_on(title);
        assert_eq!(app(&window).node.tab, tab);
        window.state.hear(Message::Show(other));
        // Also while the keyboard is with the console's line.
        done(&mut window);
        with_ctrl(&mut window, Key::Character(key.to_string().into()));
        assert_eq!(app(&window).node.tab, tab);
        window.state.hear(Message::Show(other));
        choose(&mut window, "Window", title);
        assert_eq!(app(&window).node.tab, tab);
    }
    window.hold(Modifiers::CTRL | Modifiers::SHIFT);
    window.letter('c');
    assert_eq!(app(&window).node.tab, Tab::Console);
}

#[test]
fn a_command_is_typed_and_run_and_its_answer_shown() {
    let mut window = open(core);
    window.click_on("Console");
    assert_eq!(done(&mut window), []);
    write(&mut window, "uptime ");
    window.key(Named::Enter);
    let [Effect::Run(command)] = &done(&mut window)[..] else {
        panic!("no command");
    };
    assert_eq!(
        (command.line.as_str(), command.path.as_str()),
        ("uptime", "/")
    );
    window
        .state
        .hear(Message::Answered(Answer::Reply("90000".to_owned())));
    assert!(is_there(&mut window, "90000") && line(&window).is_empty());
    // The line has the keyboard still, and what was typed comes back.
    window.key(Named::ArrowUp);
    assert_eq!(line(&window), "uptime");
    window.key(Named::ArrowDown);
    assert_eq!(line(&window), "");
    // The node's own end is no command that runs.
    write(&mut window, "stop");
    window.key(Named::Escape);
    window.key(Named::Enter);
    assert_eq!(done(&mut window), [Effect::Stop]);
}

#[test]
fn words_that_complete_the_line_are_offered_to_who_types() {
    let mut window = open(core);
    window.click_on("Console");
    done(&mut window);
    write(&mut window, "getb");
    let words = ["getbestblockhash", "getblock", "getblockcount"];
    assert!(words.iter().all(|word| is_there(&mut window, word)));
    window.key(Named::ArrowDown);
    window.key(Named::ArrowDown);
    assert_eq!(app(&window).node.console.completion(), Some(1));
    window.key(Named::Escape);
    assert!(!is_there(&mut window, "getbestblockhash"));
    // A click takes one.
    let mut window = open(core);
    window.click_on("Console");
    done(&mut window);
    write(&mut window, "getb");
    window.click_on("getblockcount");
    assert_eq!(line(&window), "getblockcount");
    assert!(app(&window).node.console.completions().is_empty());
    // They are gone when the user looks elsewhere.
    window.key(Named::Backspace);
    assert!(!app(&window).node.console.completions().is_empty());
    window.key(Named::Home);
    assert!(app(&window).node.console.completions().is_empty());
}

#[test]
fn what_is_typed_where_the_answers_are_goes_to_the_line() {
    let mut window = open(core);
    window.click_on("Console");
    done(&mut window);
    for line in 0..200 {
        window
            .state
            .hear(Message::Answered(Answer::Reply(format!("answer {line}"))));
    }
    assert!(is_there(&mut window, "answer 199") && !is_there(&mut window, "answer 150"));
    // PageUp in the line scrolls the answers.
    window.key(Named::PageUp);
    window.key(Named::PageUp);
    done(&mut window);
    window.wait(std::time::Duration::from_millis(1));
    assert!(!is_there(&mut window, "answer 199"));
    // The keyboard goes to the answers with a click, and comes back with a letter.
    window.click(Point::new(400.0, 200.0));
    window.letter('x');
    assert_eq!(line(&window), "x");
    done(&mut window);
    window.letter('y');
    assert_eq!(line(&window), "xy");
}

#[test]
fn the_buttons_of_the_console_leave_the_keyboard_with_its_line() {
    let mut window = open(core);
    window.click_on("Console");
    done(&mut window);
    let size = app(&window).node.console.font_size();
    for key in ['+', '='] {
        with_ctrl(&mut window, Key::Character(key.to_string().into()));
        assert_eq!(done(&mut window), [Effect::Save]);
    }
    assert_eq!(app(&window).node.console.font_size(), size + 2);
    assert_eq!(app(&window).kept().font_size, Some(size + 2));
    for key in ['-', '_', '-'] {
        with_ctrl(&mut window, Key::Character(key.to_string().into()));
    }
    assert_eq!(app(&window).node.console.font_size(), size - 1);
    done(&mut window);
    window
        .state
        .hear(Message::Answered(Answer::Reply("an answer".to_owned())));
    assert!(is_there(&mut window, "an answer"));
    with_ctrl(&mut window, Key::Character("l".into()));
    assert!(!is_there(&mut window, "an answer"));
    done(&mut window);
    write(&mut window, "z");
    assert_eq!(line(&window), "z");
    // On another tab the same keys mean nothing.
    window.click_on("Peers");
    with_ctrl(&mut window, Key::Character("+".into()));
    assert_eq!(app(&window).node.console.font_size(), size - 1);
}

#[test]
fn the_traffic_is_shown_for_as_long_as_the_slider_says() {
    let mut window = open(core);
    window.click_on("Network Traffic");
    assert!(is_there(&mut window, "30 m") && is_there(&mut window, "2 MB"));
    let below = window.find("30 m").expect("a text").center().y;
    window.click(Point::new(400.0, below));
    assert!(app(&window).node.traffic.slider() > 100);
    assert!(!is_there(&mut window, "30 m"));
    window.click_on("Reset");
    assert!(is_there(&mut window, "Totals"));
}

#[test]
fn the_detail_is_that_of_the_one_peer_that_is_chosen() {
    let mut window = open(core);
    window.click_on("Peers");
    let address = "203.0.113.4:38333";
    assert!(!is_there(&mut window, "Session ID"));
    window.click_on(address);
    assert_eq!(chosen_peers(&window), [2]);
    assert!(is_there(&mut window, "Session ID"));
    assert!(is_there(&mut window, "203.0.113.4:38333 (peer: 2)"));
    window.hold(Modifiers::SHIFT);
    window.key(Named::ArrowUp);
    window.hold(Modifiers::empty());
    assert_eq!(chosen_peers(&window).len(), 2);
    assert!(!is_there(&mut window, "Session ID"));
    window.click_on(address);
    assert!(is_there(&mut window, "Session ID"));
    with_ctrl(&mut window, Key::Character("x".into()));
    assert_eq!(chosen_peers(&window), [0; 0]);
    // The width of that part is for the user to say.
    window.click_on(address);
    let handle = SIZE.width - DETAIL as f32 - 3.0;
    window.drag(&[Point::new(handle, 200.0), Point::new(handle - 50.0, 200.0)]);
    assert_eq!(app(&window).kept().detail, Some(DETAIL + 50));
}

#[test]
fn the_menu_of_a_peer_does_what_it_says() {
    let mut window = open(core);
    window.click_on("Peers");
    let address = "203.0.113.4:38333";
    choose_at(&mut window, address, "Copy address");
    assert_eq!(done(&mut window), [Effect::Copy(address.to_owned())]);
    choose_at(&mut window, address, "Disconnect");
    choose_at(&mut window, address, "Ban for 1 week");
    let called = std::mem::take(&mut window.state.called);
    assert!(called[0].starts_with("disconnectnode "), "{called:?}");
    assert!(called[1].starts_with("setban \"203.0.113.4") && called[1].contains("604800"));
    // It is closed by a click beside it, and by Escape.
    for close in [true, false] {
        let at = window.find(address).expect("a text").center();
        window.right_click(at);
        assert!(app(&window).popup.is_some() && is_there(&mut window, "Ban for 1 day"));
        if close {
            window.click(Point::new(700.0, 400.0));
        } else {
            window.key(Named::Escape);
        }
        assert_eq!(app(&window).popup, None);
        assert!(!is_there(&mut window, "Ban for 1 day"));
    }
}

#[test]
fn what_the_node_cannot_do_is_not_offered() {
    let mut window = open(ours);
    window.click_on("Peers");
    let address = "203.0.113.4:38333";
    assert!(!is_there(&mut window, "Banned peers"));
    choose_at(&mut window, address, "Ban for 1 week");
    assert_eq!(window.state.called, [""; 0]);
    window.key(Named::Escape);
    // What it refuses is said in a dialog, which a key closes.
    choose_at(&mut window, address, "Disconnect");
    assert_eq!(window.state.called.len(), 1);
    assert!(
        matches!(&app(&window).dialog, Some(Dialog::Problem(why)) if why.contains("not found"))
    );
    assert!(is_there(&mut window, "Error"));
    window.key(Named::Enter);
    assert_eq!(app(&window).dialog, None);
    // Nor can it leave the network.
    window
        .state
        .hear(Message::Connections(Point::new(700.0, 500.0)));
    window.wait(std::time::Duration::from_millis(1));
    click_above(&mut window, "Disable network activity");
    assert_eq!(window.state.called.len(), 1);
}

#[test]
fn a_banned_address_can_be_copied_and_forgiven() {
    let mut window = open(core);
    window.click_on("Peers");
    window.click_on("203.0.113.4:38333");
    assert_eq!(chosen_peers(&window), [2]);
    // The detail of a peer goes away with a click on a banned one.
    window.click_on("203.0.113.9/32");
    assert_eq!(chosen_peers(&window), [0; 0]);
    assert_eq!(app(&window).node.bans.chosen(), Some("203.0.113.9/32"));
    window.key(Named::ArrowDown);
    assert_eq!(app(&window).node.bans.chosen(), Some("203.0.113.6/32"));
    window.key(Named::ArrowDown);
    assert_eq!(app(&window).node.bans.chosen(), Some("203.0.113.6/32"));
    choose_at(&mut window, "203.0.113.9/32", "Copy IP/Netmask");
    assert_eq!(
        done(&mut window),
        [Effect::Copy("203.0.113.9/32".to_owned())]
    );
    choose_at(&mut window, "203.0.113.6/32", "Unban");
    assert_eq!(window.state.called, [r#"setban "203.0.113.6/32" "remove""#]);
}

#[test]
fn a_table_is_sorted_and_its_columns_are_as_wide_as_the_user_wants() {
    let mut window = open(core);
    window.click_on("Peers");
    let first = |window: &Window| app(window).node.peers.rows()[0].id;
    assert_eq!(first(&window), 9);
    window.click_on("Peer");
    assert_eq!(first(&window), 2);
    window.click_on("Address");
    assert_eq!(app(&window).node.peers.order(), (Column::Address, false));
    window.click_on("Address");
    assert_eq!(app(&window).node.peers.order(), (Column::Address, true));
    let title = window.find("Direction").expect("a title");
    let edge = Point::new(title.x - 2.0, title.center().y);
    window.drag(&[edge, Point::new(edge.x + 40.0, edge.y)]);
    assert_eq!(app(&window).peers[2], Width::Fixed(240.0));
    // All of it is there at the next start.
    let kept = app(&window).kept();
    assert_eq!(kept.peers.order, Some((2, true)));
    assert_eq!(kept.peers.widths[..3], [Some(100), None, Some(240)]);
    let next = Played::new(core, |setup| setup.kept = kept.clone());
    assert_eq!(next.app.node.peers.order(), (Column::Address, true));
    assert_eq!(next.app.peers[1..3], [Width::Content, Width::Fixed(240.0)]);
    assert_eq!(next.app.kept(), kept);
}

#[test]
fn the_status_bar_says_how_far_the_node_is() {
    let mut window = open(behind);
    for text in [
        "This is one.",
        "This is another.",
        "Synchronizing with network…",
        "16 weeks behind",
    ] {
        assert!(is_there(&mut window, text), "{text}");
    }
    let blocks = Point::new(SIZE.width - 18.0, SIZE.height - 12.0);
    for _ in 0..2 {
        window.click(blocks);
        assert!(is_there(&mut window, "Number of blocks left"));
        // It covers the node window alone.
        choose(&mut window, "Window", "Peers");
        assert_eq!(app(&window).node.tab, Tab::Peers);
        window.click(Point::new(80.0, 100.0));
        assert_eq!(chosen_peers(&window), [0; 0]);
        window.click_on("Hide");
        assert!(!is_there(&mut window, "Number of blocks left"));
    }
    window.click_on("16 weeks behind");
    assert!(app(&window).node.sync.is_shown());
    // The dot goes round with each answer.
    let dot = app(&window).turning;
    window.state.wait(10_000);
    assert_eq!(app(&window).turning, (dot + 1) % DOTS);
    // One that has caught up has nothing to say there.
    let mut window = open(core);
    window.click(blocks);
    assert!(!app(&window).node.sync.is_shown());
}

#[test]
fn the_symbol_of_the_connections_has_a_menu() {
    let mut window = open(behind);
    let symbol = Point::new(SIZE.width - 46.0, SIZE.height - 12.0);
    window.click(symbol);
    click_above(&mut window, "Show Peers tab");
    assert_eq!(app(&window).node.tab, Tab::Peers);
    window.click(symbol);
    click_above(&mut window, "Enable network activity");
    assert_eq!(window.state.called, ["setnetworkactive true"]);
    let mut window = open(core);
    window.click(symbol);
    click_above(&mut window, "Disable network activity");
    assert_eq!(window.state.called, ["setnetworkactive false"]);
}

#[test]
fn a_dialog_is_read_before_anything_else_is_done() {
    let mut window = open(core);
    for (line, text) in [
        ("About rbitcoin-wallet", "rbitcoin-wallet version v0.0.1"),
        ("Command-line options", "Start minimized"),
        ("About the toolkit", "iced 0.14.0"),
    ] {
        choose(&mut window, "Help", line);
        assert!(app(&window).dialog.is_some());
        if line != "About the toolkit" {
            assert!(is_there(&mut window, text), "{text}");
        }
        // However long it is, all of its button is there.
        let button = window.find("OK").expect("a button");
        let end = button.y + button.height;
        assert!(
            button.height > 10.0 && end < SIZE.height - 20.0,
            "{line}: {button:?}"
        );
        // Neither a click beside it nor a key of the window does anything.
        window.click(Point::new(140.0, 37.0));
        with_ctrl(&mut window, Key::Character("p".into()));
        assert_eq!(app(&window).node.tab, Tab::Information);
        window.key(Named::Escape);
        assert_eq!(app(&window).dialog, None);
        choose(&mut window, "Help", line);
        click_above(&mut window, "OK");
        assert_eq!(app(&window).dialog, None);
    }
    // GU-108: who made it, and what it is.
    choose(&mut window, "Help", "About rbitcoin-wallet");
    let texts = window.texts().into_iter().map(|(text, _)| text);
    let texts = texts.collect::<Vec<_>>().join(" ");
    // Where a line ends is of no matter.
    let texts = texts.split_whitespace().collect::<Vec<_>>().join(" ");
    for text in [
        "experimental",
        "not part of Bitcoin Core or",
        "real funds",
        "/Satoshi:32.1.0/",
    ] {
        assert!(texts.contains(text), "{text}: {texts}");
    }
}

#[test]
fn the_log_is_opened_where_the_node_has_it() {
    let mut window = open(core);
    window.click_on("Open");
    let log = Effect::Open("/srv/node/signet/debug.log".into());
    assert_eq!(done(&mut window), [log]);
    window.state.hear(Message::Failed(
        "xdg-open cannot open it (exit status: 3)".to_owned(),
    ));
    window.wait(std::time::Duration::from_millis(1));
    assert!(is_there(
        &mut window,
        "xdg-open cannot open it (exit status: 3)"
    ));
    // One that is not known cannot be opened.
    let mut window = open(|_| error(-28, "Loading block index…"));
    window.click_on("Open");
    assert_eq!(done(&mut window), []);
}

#[test]
fn the_window_ends_and_keeps_where_it_was() {
    let mut window = open(core);
    choose(&mut window, "Window", "Minimize");
    assert_eq!(done(&mut window), [Effect::Minimize]);
    window
        .state
        .hear(Message::Moved(Point::new(30.4, 40.0), false));
    window
        .state
        .hear(Message::Resized(Size::new(900.0, 600.0), false));
    window
        .state
        .hear(Message::Resized(Size::new(1920.0, 1080.0), true));
    window
        .state
        .hear(Message::Moved(Point::new(0.0, 0.0), true));
    let geometry = Geometry {
        corner: Some((30, 40)),
        size: (900, 600),
        maximized: true,
    };
    assert_eq!(app(&window).kept().window, Some(geometry));
    choose(&mut window, "File", "Exit");
    assert_eq!(done(&mut window), [Effect::Save, Effect::Exit]);
    with_ctrl(&mut window, Key::Character("q".into()));
    assert_eq!(done(&mut window), [Effect::Save, Effect::Exit]);
    let next = Played::new(core, |setup| setup.kept.window = Some(geometry));
    assert_eq!(next.app.geometry(), geometry);
}

#[test]
fn what_the_program_cannot_do_yet_is_said() {
    let mut window = open(core);
    // A line that cannot be chosen leaves its menu open.
    for (menu, line) in [("File", "Open URI…"), ("Settings", "Options…")] {
        choose(&mut window, menu, line);
        assert_eq!(app(&window).dialog, None);
        window.key(Named::Escape);
    }
    // Nor can it pay what the command line asks for.
    let mut window = Played::new(core, |setup| setup.pays = true).screen();
    assert!(matches!(app(&window).dialog, Some(Dialog::Problem(_))));
    click_above(&mut window, "OK");
    assert_eq!(app(&window).dialog, None);
}

#[test]
fn it_asks_the_node_again_when_the_time_has_come() {
    let mut app = Played::new(core, |_| {}).app;
    let now = app.now;
    let later = Now {
        millis: now.millis + 60_000,
        unix_millis: now.unix_millis + 60_000,
    };
    let effects = app.update(Message::Woke, later);
    assert!(
        matches!(effects[0], Effect::Ask(Ask::Chain, _)),
        "{effects:?}"
    );
    assert!(matches!(effects.last(), Some(Effect::Wake(_))));
}

/// The painter repaints only what it takes for changed, and [`Screen::paint`] holds each picture against a new one.
#[test]
fn nothing_stays_on_the_screen_from_before() {
    let mut last = 0x9E37_79B9_7F4A_7C15_u64;
    // A number below this one, always the same row of them.
    let mut any = |below: usize| {
        last ^= last << 13;
        last ^= last >> 7;
        last ^= last << 17;
        (last % below as u64) as usize
    };
    let keys = [
        Named::Tab,
        Named::Escape,
        Named::Enter,
        Named::ArrowUp,
        Named::ArrowDown,
        Named::ArrowLeft,
        Named::ArrowRight,
        Named::PageUp,
        Named::End,
    ];
    for node in [core as Node, behind, ours] {
        let mut window = open(node);
        window.paint();
        for step in 0..STEPS {
            let at = Point::new(
                any(SIZE.width as usize) as f32,
                any(SIZE.height as usize) as f32,
            );
            match any(12) {
                0..4 => {
                    window.click(at);
                }
                4 => window.right_click(at),
                5 | 6 => window.point(at),
                7 => window.wheel(any(7) as f32 - 3.0),
                8 => {
                    window.key(keys[any(keys.len())]);
                }
                9 => write(&mut window, ["g", "getblock", " ", "7"][any(4)]),
                10 => window
                    .state
                    .hear(Message::Show(Tab::ALL[step % Tab::ALL.len()])),
                _ => {
                    window.state.wait(700 * any(9) as i64);
                    window.wait(Duration::from_millis(700));
                }
            }
            done(&mut window);
            window.paint();
        }
    }
}
