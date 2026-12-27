//! The `&Peers` tab: the peers, those that are banned, and the detail of one peer.

use iced::alignment::Horizontal;
use iced::widget::{column, container, row, scrollable};
use iced::{Alignment, Length};
use rbw_gui_core::peers::{Align, BanColumn, Column, Peer};
use rbw_gui_core::texts::node_window as texts;

use super::{MARGIN, View, fields, heading, tip};
use crate::app::{App, Message, current_ban};
use crate::button::Button;
use crate::caption::Caption;
use crate::form::Form;
use crate::icons::{Icon, Picture};
use crate::reader::Reader;
use crate::split::Split;
use crate::table::{self, Table};
use crate::words::Elide;

/// How narrow each part can get.
const LEAST: f32 = 200.0;

pub(super) fn view(app: &App) -> View<'_> {
    let left = match app.node.no_peers(&app.tr) {
        Some(why) => container(Caption::new(why)).center(Length::Fill).into(),
        None => tables(app),
    };
    let peer = app.node.peers.detailed();
    let right = peer.map(|peer| detail(app, peer));
    Split::new(left, right, app.detail, Message::Split)
        .least(LEAST, LEAST)
        .into()
}

fn tables(app: &App) -> View<'_> {
    let banned = (!app.node.bans.rows().is_empty()).then(|| {
        let title = container(heading(&app.tr, &texts::BANNED_PEERS)).padding(6);
        column![title, bans(app)]
    });
    column![peers(app), View::from(banned)].into()
}

fn peers(app: &App) -> View<'_> {
    let (tr, peers) = (&app.tr, &app.node.peers);
    let (rows, now) = (peers.rows(), app.now.unix());
    let columns = Column::ALL.iter().zip(app.peers);
    let columns = columns.map(|(column, width)| table::Column {
        title: tr.text(column.title()).to_owned(),
        width,
        align: match column.align() {
            Align::Left => Alignment::Start,
            Align::Center => Alignment::Center,
            Align::Right => Alignment::End,
        },
    });
    let cell = move |row: usize, column: usize| {
        let cell = rows.get(row).zip(Column::ALL.get(column));
        cell.map(|(peer, column)| peer.cell(tr, *column, now))
            .unwrap_or_default()
    };
    let is_chosen = |row: usize| rows.get(row).is_some_and(|peer| peers.is_chosen(peer.id));
    let (column, descending) = peers.order();
    let mut table = Table::new(columns.collect(), rows.len(), cell, Message::Peers)
        .chosen(is_chosen, peers.current())
        .elide(Elide::Middle)
        .striped();
    if let Some(column) = Column::ALL.iter().position(|other| *other == column) {
        table = table.order(column, !descending);
    }
    table.into()
}

fn bans(app: &App) -> View<'_> {
    let (tr, bans) = (&app.tr, &app.node.bans);
    let rows = bans.rows();
    let columns = BanColumn::ALL.iter().zip(app.bans);
    let columns = columns.map(|(column, width)| table::Column {
        title: tr.text(column.title()).to_owned(),
        width,
        align: Alignment::Start,
    });
    let cell = move |row: usize, column: usize| {
        let cell = rows.get(row).zip(BanColumn::ALL.get(column));
        cell.map(|(ban, column)| match column {
            BanColumn::Netmask => ban.subnet.clone(),
            BanColumn::Until => (app.local)(ban.until).text(),
        })
        .unwrap_or_default()
    };
    let current = current_ban(bans);
    let (column, descending) = bans.order();
    let mut table = Table::new(columns.collect(), rows.len(), cell, Message::Bans)
        .chosen(move |row| Some(row) == current, current)
        .elide(Elide::Middle)
        .striped();
    if let Some(column) = BanColumn::ALL.iter().position(|other| *other == column) {
        table = table.order(column, !descending);
    }
    table.into()
}

fn detail<'a>(app: &'a App, peer: &Peer) -> View<'a> {
    let tr = &app.tr;
    let hide = Button::with(Icon::new(Picture::Cross))
        .flat()
        .keys(tr.text(&texts::HIDE_DETAIL_KEYS))
        .on_press(Message::HideDetail);
    let title = container(Reader::value(peer.heading(tr), tr))
        .width(Length::Fill)
        .align_x(Horizontal::Center);
    let title = row![title, tip(hide, Some(tr.text(&texts::HIDE_DETAIL)))];
    let detail = peer.detail(tr, app.now.unix(), app.node.is_stock());
    let detail = container(fields(tr, Form::new(), detail)).padding(MARGIN);
    let detail = scrollable(detail).width(Length::Fill).height(Length::Fill);
    column![title.padding(4), detail].into()
}
