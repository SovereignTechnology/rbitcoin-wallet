//! The `&Network Traffic` tab.

use iced::widget::{canvas, column, container, row, space};
use iced::{Alignment, Color, Length};
use rbw_gui_core::text::Msg;
use rbw_gui_core::texts::node_window as texts;
use rbw_gui_core::traffic::SLIDER;

use super::{MARGIN, View, heading};
use crate::app::{App, Message};
use crate::button::Button;
use crate::caption::Caption;
use crate::graph::{Chart, RECEIVED, SENT};
use crate::reader::Reader;
use crate::slider::Slider;

/// An hour, for the page keys (`core:src/qt/forms/debugwindow.ui`).
const PAGE: u16 = 12;
/// How wide the text beside the slider is at least there.
const RANGE: f32 = 100.0;
/// How wide the box with the sums is.
const TOTALS: f32 = 150.0;

pub(super) fn view(app: &App) -> View<'_> {
    let (tr, traffic) = (&app.tr, &app.node.traffic);
    let graph = canvas(Chart::new(traffic.graph(tr)))
        .width(Length::Fill)
        .height(Length::Fill);
    let slider = Slider::new(SLIDER, traffic.slider(), Message::Slide).page(PAGE);
    let reset = Button::new(tr.text(&texts::RESET)).on_press(Message::ResetTraffic);
    let below = row![
        slider,
        container(Caption::new(traffic.range(tr))).center_x(RANGE),
        reset
    ];
    let left = column![graph, below.spacing(6).align_y(Alignment::Center)].spacing(6);

    let (received, sent) = app.node.totals(tr).unwrap_or_default();
    let line = |color: Color, name: &Msg, value: String| {
        let sample = container(space().width(10).height(2))
            .style(move |_| container::Style::default().background(color));
        row![
            sample,
            Caption::new(tr.text(name)),
            space::horizontal(),
            Reader::value(value, tr)
        ]
        .spacing(6)
        .align_y(Alignment::Center)
    };
    let totals = column![
        heading(tr, &texts::TOTALS),
        line(RECEIVED, &texts::RECEIVED, received),
        line(SENT, &texts::SENT, sent),
    ]
    .spacing(6)
    .width(TOTALS);
    row![left, totals].spacing(12).padding(MARGIN).into()
}
