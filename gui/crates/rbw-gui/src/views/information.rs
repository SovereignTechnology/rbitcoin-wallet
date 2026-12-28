//! The `&Information` tab.

use iced::Length;
use iced::widget::{container, scrollable};
use rbw_gui_core::texts::node_window as texts;

use super::{MARGIN, View, fields, heading, tip};
use crate::app::{App, Message};
use crate::button::Button;
use crate::caption::Caption;
use crate::form::Form;

pub(super) fn view(app: &App) -> View<'_> {
    let tr = &app.tr;
    let mut form = Form::new();
    for group in app.node.information(tr, &app.local) {
        form = fields(tr, form.whole(heading(tr, group.title)), group.fields);
        if *group.title == texts::MEMORY_POOL {
            // In Qt it stands at the right of these rows.
            let open = app.node.log_file().map(|_| Message::OpenLog);
            let open = Button::new(tr.text(&texts::OPEN)).on_press(open);
            let more = tr.with(&texts::OPEN_TIP, &[app.product]);
            form = form.row(
                Caption::new(tr.text(&texts::DEBUG_LOG)),
                tip(open, Some(more)),
            );
        }
    }
    scrollable(container(form).padding(MARGIN))
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}
