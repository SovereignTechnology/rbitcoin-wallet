//! What covers the node window while the node catches up, when the user asks for it (`core:src/qt/modaloverlay.cpp`).

use iced::widget::{column, container, row, space, text};
use iced::{Length, Padding};
use rbw_gui_core::texts::overlay as texts;

use super::{View, fields, raised};
use crate::app::{App, Message};
use crate::button::Button;
use crate::form::Form;

/// How wide it is, where there is room.
const WIDTH: f32 = 560.0;

pub(super) fn view(app: &App) -> View<'_> {
    let tr = &app.tr;
    let lines = app.node.sync.overlay(tr, app.now.unix(), &app.local);
    let hide = Button::new(tr.text(&texts::HIDE)).on_press(Message::HideOverlay);
    let content = column![
        text(tr.with(&texts::SYNCING, &[app.product])),
        fields(tr, Form::new(), lines),
        row![space::horizontal(), hide],
    ];
    let content = container(content.spacing(12)).padding(14).style(raised);
    // The shade around it is the dialog's.
    container(content.max_width(WIDTH))
        .padding(Padding::new(12.0))
        .center(Length::Fill)
        .into()
}
