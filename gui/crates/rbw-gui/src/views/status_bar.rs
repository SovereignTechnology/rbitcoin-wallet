//! The status bar (`core:src/qt/bitcoingui.cpp:195-229`).

use iced::widget::{container, mouse_area, progress_bar, row, stack};
use iced::{Alignment, Length, Point};

use super::{View, tip};
use crate::app::{App, Message};
use crate::button::Button;
use crate::caption::Caption;
use crate::icons::{Icon, Picture};

/// How wide the bar is that says how far the node is.
const BAR: f32 = 220.0;
/// How high.
const HEIGHT: f32 = 18.0;

pub(super) fn view(app: &App) -> View<'_> {
    let tr = &app.tr;
    let bar = app.node.bar(tr, app.now);
    let blocks = match &bar.progress {
        Some(_) => Picture::Turning(app.turning),
        None => Picture::UpToDate,
    };
    let (doing, part) = match bar.progress {
        Some((doing, behind, part)) => {
            let filled = progress_bar(0.0..=1.0, part as f32)
                .length(BAR)
                .girth(HEIGHT);
            let part = stack![filled, container(Caption::new(behind)).center(Length::Fill)];
            let part = mouse_area(part).on_press(Message::ToggleOverlay);
            (doing, Some(tip(part, Some(bar.tip.clone()))))
        }
        None => (String::new(), None),
    };
    let proxy = app.node.proxy(tr);
    let proxy = proxy.map(|proxy| tip(Icon::new(Picture::Proxy), Some(proxy)));
    let (signal, connections) = app.node.signal(tr);
    let signal = Button::with(Icon::new(Picture::Signal(signal)))
        .flat()
        .on_press_at(|at| Message::Connections(Point::new(at.x, at.y)));
    let blocks = Button::with(Icon::new(blocks))
        .flat()
        .on_press(Message::ToggleOverlay);
    row![
        Caption::new(doing).width(Length::Fill),
        View::from(part),
        View::from(proxy),
        tip(signal, Some(connections)),
        tip(blocks, Some(bar.tip)),
    ]
    .spacing(4)
    .padding([2, 6])
    .align_y(Alignment::Center)
    .into()
}
