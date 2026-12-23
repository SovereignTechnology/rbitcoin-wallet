//! A table that costs the same with ten rows and with a hundred thousand.
//!
//! The toolkit's own table lays out every row. This one asks for the text of the rows in view and draws those, as Qt's
//! views do: whole rows scroll, a text that does not fit its column is cut with "…", the last column takes the space
//! that is left, a click on a title sorts, and the arrow keys move through the rows.
//!
//! The software renderer does not clip a plain text at its column, and to clip one it refills a mask of the size of the
//! window. So every text here is cut to fit before it is drawn, and the cut texts are kept while they are in view. It
//! also blends a background that nobody sees like any other: a frame is drawn as four lines, and the table has no
//! background of its own but stands on the window's.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use iced::advanced::text;
use iced::advanced::{Clipboard, Layout, Shell, Widget, layout, mouse, renderer, widget};
use iced::{
    Alignment, Background, Color, Element, Event, Font, Length, Pixels, Point, Rectangle, Size,
    Theme, alignment, keyboard, window,
};
use rbw_gui_core::select::Pick;

use crate::words::{Elide, Line, Style, Words};

/// How thick a scroll bar is.
const BAR: f32 = 12.0;
/// The shortest a scroll bar's handle gets.
const HANDLE: f32 = 24.0;
/// The narrowest a column gets.
const NARROWEST: f32 = 24.0;
/// The space between a column's edge and its text.
const GAP: f32 = 5.0;
/// How near the pointer must be to the edge of a title to move it.
const EDGE: f32 = 4.0;
/// The rows that one notch of the wheel moves, as Qt's `wheelScrollLines`.
const WHEEL: f32 = 3.0;
/// How long a row stays when the pointer rests above or below the rows with the button held.
const SCROLL: Duration = Duration::from_millis(50);

/// How wide a column is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Width {
    /// As wide as this, until the user moves its edge.
    Fixed(f32),
    /// As wide as its title and the texts in view need.
    Content,
}

/// A column.
#[derive(Clone, Debug)]
pub struct Column {
    /// Its title.
    pub title: String,
    /// Its width.
    pub width: Width,
    /// On which side its texts are.
    pub align: Alignment,
}

/// What the user did.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Act {
    /// A click on this column's title.
    Order(usize),
    /// The edge of this column was moved: its width now.
    Resize(usize, f32),
    /// A click on this row.
    Pick(usize, Pick),
    /// A click below the last row.
    Clear,
    /// The arrow keys and their kind: so many rows down, and whether the rows between are chosen too.
    Step(isize, bool),
    /// Ctrl+A.
    All,
    /// A double click on this row, or Enter.
    Open(usize),
    /// A right click on this row, at this place in the window.
    Menu(usize, Point),
}

/// A table.
#[expect(missing_debug_implementations, reason = "it is made of closures")]
pub struct Table<'a, Message> {
    id: Option<widget::Id>,
    columns: Vec<Column>,
    rows: usize,
    cell: Box<dyn Fn(usize, usize) -> String + 'a>,
    chosen: Box<dyn Fn(usize) -> bool + 'a>,
    current: Option<usize>,
    order: Option<(usize, bool)>,
    elide: Elide,
    striped: bool,
    on_act: Box<dyn Fn(Act) -> Message + 'a>,
}

impl<'a, Message> Table<'a, Message> {
    /// A table of so many rows. `cell` gives the text of a row and a column, and is only asked for the rows in view.
    pub fn new(
        columns: Vec<Column>,
        rows: usize,
        cell: impl Fn(usize, usize) -> String + 'a,
        on_act: impl Fn(Act) -> Message + 'a,
    ) -> Table<'a, Message> {
        Table {
            id: None,
            columns,
            rows,
            cell: Box::new(cell),
            chosen: Box::new(|_| false),
            current: None,
            order: None,
            elide: Elide::default(),
            striped: false,
            on_act: Box::new(on_act),
        }
    }

    /// Its name, to give it the keyboard.
    #[must_use]
    pub fn id(mut self, id: impl Into<widget::Id>) -> Table<'a, Message> {
        self.id = Some(id.into());
        self
    }

    /// Which rows are chosen, and the one the arrow keys go on from.
    #[must_use]
    pub fn chosen(
        mut self,
        chosen: impl Fn(usize) -> bool + 'a,
        current: Option<usize>,
    ) -> Table<'a, Message> {
        self.chosen = Box::new(chosen);
        self.current = current;
        self
    }

    /// The column the rows are in the order of, and whether from low to high.
    #[must_use]
    pub fn order(mut self, column: usize, ascending: bool) -> Table<'a, Message> {
        self.order = Some((column, ascending));
        self
    }

    /// Where texts that are too long are cut.
    #[must_use]
    pub fn elide(mut self, elide: Elide) -> Table<'a, Message> {
        self.elide = elide;
        self
    }

    /// Every other row has another background.
    #[must_use]
    pub fn striped(mut self) -> Table<'a, Message> {
        self.striped = true;
        self
    }
}

/// The measures of a table as it was laid out, from its own top left corner.
#[derive(Clone, Debug, Default)]
struct Frame {
    /// The height of a row.
    line: f32,
    /// The height of the titles.
    head: f32,
    /// The widths of the columns.
    widths: Vec<f32>,
    /// What is left for the rows.
    body: Size,
    /// How many rows there are.
    rows: usize,
}

/// What is at a place of the table.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Hit {
    Title(usize),
    Edge(usize),
    Row(usize),
    Below,
    RowsBar,
    ColumnsBar,
    Nothing,
}

impl Frame {
    /// How many rows fit whole.
    fn whole(&self) -> usize {
        if self.line > 0.0 {
            (self.body.height / self.line).floor() as usize
        } else {
            0
        }
    }

    /// The last row that can be the first in view.
    fn last_top(&self) -> usize {
        self.rows.saturating_sub(self.whole().max(1))
    }

    /// The width of all columns.
    fn total(&self) -> f32 {
        self.widths.iter().sum()
    }

    fn last_left(&self) -> f32 {
        (self.total() - self.body.width).max(0.0)
    }

    /// The columns with their left edges, scrolled by `left`.
    fn columns(&self, left: f32) -> impl Iterator<Item = (usize, f32, f32)> {
        let mut x = -left;
        self.widths.iter().enumerate().map(move |(column, width)| {
            let at = x;
            x += width;
            (column, at, *width)
        })
    }

    /// The length and the offset of a scroll bar's handle: how much of all is in view, and where in it.
    fn handle(length: f32, view: f32, all: f32, at: f32) -> (f32, f32) {
        let handle = (length * view / all.max(view)).clamp(HANDLE.min(length), length);
        let last = all - view;
        (
            handle,
            if last > 0.0 {
                (length - handle) * (at / last).clamp(0.0, 1.0)
            } else {
                0.0
            },
        )
    }

    fn rows_handle(&self, top: usize) -> Option<(f32, f32)> {
        let (whole, rows) = (self.whole() as f32, self.rows as f32);
        (self.rows > self.whole()).then(|| Frame::handle(self.body.height, whole, rows, top as f32))
    }

    fn columns_handle(&self, left: f32) -> Option<(f32, f32)> {
        let total = self.total();
        (total > self.body.width)
            .then(|| Frame::handle(self.body.width, self.body.width, total, left))
    }

    fn hit(&self, at: Point, top: usize, left: f32) -> Hit {
        if at.y < self.head {
            // The edge of a column belongs to the column at its left, so the last of those near the pointer counts.
            let near = |(_, x, width): &(usize, f32, f32)| (at.x - x - width).abs() <= EDGE;
            let last = self.widths.len().saturating_sub(1);
            if let Some((column, ..)) = self.columns(left).filter(near).last()
                && column < last
            {
                return Hit::Edge(column);
            }
            let over = |(_, x, width): &(usize, f32, f32)| at.x >= *x && at.x < x + width;
            return self
                .columns(left)
                .find(over)
                .map_or(Hit::Nothing, |(column, ..)| Hit::Title(column));
        }
        let y = at.y - self.head;
        match (at.x < self.body.width, y < self.body.height) {
            (true, true) => {
                let row = top + (y / self.line.max(1.0)) as usize;
                if row < self.rows {
                    Hit::Row(row)
                } else {
                    Hit::Below
                }
            }
            (false, true) => Hit::RowsBar,
            (true, false) => Hit::ColumnsBar,
            (false, false) => Hit::Nothing,
        }
    }
}

/// What the pressed button moves.
#[derive(Clone, Copy, Debug)]
enum Drag {
    /// The rows: where on the handle it was taken.
    Rows(f32),
    /// The columns: where on the handle it was taken.
    Columns(f32),
    /// The edge of a column: where the pointer was, and the width then.
    Edge(usize, f32, f32),
    /// The end of a range of rows.
    Range(usize),
}

/// The texts in view, each with the drawing that last used it.
struct Texts<P> {
    words: Words<P>,
    lines: HashMap<(String, u32), (Line<P>, u64)>,
    drawing: u64,
}

impl<P> Default for Texts<P> {
    fn default() -> Texts<P> {
        Texts {
            words: Words::default(),
            lines: HashMap::new(),
            drawing: 0,
        }
    }
}

impl<P: text::Paragraph<Font = Font>> Texts<P> {
    fn look(&mut self, style: Style) {
        if self.words.look(style) {
            self.lines.clear();
        }
    }

    /// Starts a drawing: what neither this one nor the one before it uses is dropped.
    fn start(&mut self) {
        let last = self.drawing;
        self.lines.retain(|_, (_, used)| *used == last);
        self.words.sweep();
        self.drawing = last.wrapping_add(1);
    }

    /// The text, cut to the width.
    fn fit(&mut self, content: String, width: f32, elide: Elide) -> &Line<P> {
        let (words, drawing) = (&mut self.words, self.drawing);
        let line = self.lines.entry((content, width.to_bits()));
        let (line, used) =
            line.or_insert_with_key(|(content, _)| (words.fit(content, width, elide), drawing));
        *used = drawing;
        line
    }
}

/// The height of a row and that of the titles.
fn heights(style: Style) -> (f32, f32) {
    let line = (style.size.0 * 1.6).round();
    (line, line + 2.0)
}

/// What the table keeps between two drawings.
struct State<P> {
    focused: bool,
    modifiers: keyboard::Modifiers,
    /// The first row in view.
    top: usize,
    /// How far the columns are scrolled.
    left: f32,
    /// What a touch pad moved short of a row.
    wheel: f32,
    drag: Option<Drag>,
    /// When the next row comes to a pointer that rests beside the rows with the button held.
    next: Option<Instant>,
    /// A key moved the current row: it is brought into view once the table has it.
    follow: bool,
    click: Option<mouse::Click>,
    frame: Frame,
    texts: RefCell<Texts<P>>,
}

impl<P> Default for State<P> {
    fn default() -> State<P> {
        State {
            focused: false,
            modifiers: keyboard::Modifiers::default(),
            top: 0,
            left: 0.0,
            wheel: 0.0,
            drag: None,
            next: None,
            follow: false,
            click: None,
            frame: Frame::default(),
            texts: RefCell::default(),
        }
    }
}

impl<P> State<P> {
    /// Keeps the offsets within what there is.
    fn settle(&mut self) {
        self.top = self.top.min(self.frame.last_top());
        self.left = self.left.clamp(0.0, self.frame.last_left());
    }

    /// Moves the rows, and says whether that changed anything.
    fn scroll_to(&mut self, top: usize) -> bool {
        let before = self.top;
        self.top = top.min(self.frame.last_top());
        self.top != before
    }

    fn slide_to(&mut self, left: f32) -> bool {
        let before = self.left;
        self.left = left.clamp(0.0, self.frame.last_left()).round();
        self.left != before
    }

    /// Moves the rows as little as needed to have this one in view.
    fn reveal(&mut self, row: usize) {
        let whole = self.frame.whole().max(1);
        self.top = self.top.clamp(row.saturating_sub(whole - 1), row);
    }
}

impl<P> widget::operation::Focusable for State<P> {
    fn is_focused(&self) -> bool {
        self.focused
    }

    fn focus(&mut self) {
        self.focused = true;
    }

    fn unfocus(&mut self) {
        self.focused = false;
    }
}

impl<Message> Table<'_, Message> {
    /// The widths of the columns: the user's, the texts', and the rest for the last one.
    fn widths<P: text::Paragraph<Font = Font>>(
        &self,
        state: &State<P>,
        line: f32,
        size: Size,
        style: Style,
    ) -> Vec<f32> {
        let mut texts = state.texts.borrow_mut();
        texts.look(style);
        let mut width = |content: String| {
            let line = texts.fit(content, f32::INFINITY, self.elide);
            line.size().width
        };
        let mut widths = Vec::with_capacity(self.columns.len());
        for (index, column) in self.columns.iter().enumerate() {
            widths.push(match column.width {
                Width::Fixed(width) => width.max(NARROWEST),
                Width::Content => {
                    let title = width(column.title.clone()) + style.size.0;
                    let end = state
                        .top
                        .saturating_add((size.height / line).ceil() as usize)
                        .min(self.rows);
                    let cells = (state.top..end).map(|row| width((self.cell)(row, index)));
                    let widest = cells.fold(title, f32::max);
                    (widest + 2.0 * GAP).ceil()
                }
            });
        }
        widths
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for Table<'_, Message>
where
    Renderer: text::Renderer<Font = Font>,
{
    fn tag(&self) -> widget::tree::Tag {
        widget::tree::Tag::of::<State<Renderer::Paragraph>>()
    }

    fn state(&self) -> widget::tree::State {
        widget::tree::State::new(State::<Renderer::Paragraph>::default())
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(
        &mut self,
        tree: &mut widget::Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let state = tree.state.downcast_mut::<State<Renderer::Paragraph>>();
        let style = Style {
            font: renderer.default_font(),
            size: renderer.default_size(),
        };
        let size = limits.resolve(Length::Fill, Length::Fill, Size::ZERO);
        let (line, head) = heights(style);
        let mut widths = self.widths(state, line, size, style);
        let total: f32 = widths.iter().sum();

        // A bar for the rows takes width from the columns, and one for the columns height from the rows.
        let mut body = Size::new(size.width, (size.height - head).max(0.0));
        let needed = self.rows as f32 * line;
        let mut tall = needed > body.height;
        if total > size.width - if tall { BAR } else { 0.0 } {
            body.height = (body.height - BAR).max(0.0);
            tall = needed > body.height;
        }
        if tall {
            body.width = (body.width - BAR).max(0.0);
        }
        if let Some(last) = widths.last_mut() {
            *last += (body.width - total).max(0.0);
        }
        state.frame = Frame {
            line,
            head,
            widths,
            body,
            rows: self.rows,
        };
        state.settle();
        if std::mem::take(&mut state.follow)
            && let Some(row) = self.current
        {
            state.reveal(row);
        }
        layout::Node::new(size)
    }

    fn operate(
        &mut self,
        tree: &mut widget::Tree,
        layout: Layout<'_>,
        _renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        let state = tree.state.downcast_mut::<State<Renderer::Paragraph>>();
        let bounds = layout.bounds();
        operation.focusable(self.id.as_ref(), bounds, state);
        // What is written where: for the tests, and for whoever reads the screen to somebody.
        let frame = &state.frame;
        for (column, x, width) in frame.columns(state.left) {
            let at = Point::new(bounds.x + x, bounds.y);
            let title = self.columns.get(column).map_or("", |column| &column.title);
            operation.text(
                None,
                Rectangle::new(at, Size::new(width, frame.head)),
                title,
            );
            for row in state.top..state.top.saturating_add(frame.whole()).min(self.rows) {
                let y = frame.head + (row - state.top) as f32 * frame.line;
                let cell =
                    Rectangle::new(Point::new(at.x, bounds.y + y), Size::new(width, frame.line));
                operation.text(None, cell, &(self.cell)(row, column));
            }
        }
    }

    fn update(
        &mut self,
        tree: &mut widget::Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &Renderer,
        _clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        _viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_mut::<State<Renderer::Paragraph>>();
        let bounds = layout.bounds();
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(button)) => {
                let Some(at) = cursor.position_in(bounds) else {
                    if state.focused {
                        state.focused = false;
                        shell.request_redraw();
                    }
                    return;
                };
                state.focused = true;
                self.pressed(state, *button, at, bounds, shell);
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                if state.drag.take().is_some() {
                    shell.request_redraw();
                }
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                if let (Some(drag), Some(at)) = (state.drag, cursor.position()) {
                    self.dragged(
                        state,
                        drag,
                        Point::new(at.x - bounds.x, at.y - bounds.y),
                        shell,
                    );
                }
            }
            Event::Window(window::Event::RedrawRequested(now)) => {
                let above = bounds.y + state.frame.head;
                let rows = above..above + state.frame.body.height;
                let beside = cursor.position().filter(|at| !rows.contains(&at.y));
                let (Some(drag @ Drag::Range(_)), Some(at)) = (state.drag, beside) else {
                    state.next = None;
                    return;
                };
                let next = match state.next {
                    Some(next) if *now < next => next,
                    due => {
                        if due.is_some() {
                            let at = Point::new(at.x - bounds.x, at.y - bounds.y);
                            self.dragged(state, drag, at, shell);
                        }
                        *now + SCROLL
                    }
                };
                state.next = Some(next);
                shell.request_redraw_at(next);
            }
            Event::Mouse(mouse::Event::WheelScrolled { delta }) if cursor.is_over(bounds) => {
                let line = state.frame.line.max(1.0);
                let (x, y) = match *delta {
                    mouse::ScrollDelta::Lines { x, y } => (x * WHEEL * line, y * WHEEL),
                    mouse::ScrollDelta::Pixels { x, y } => (x, y / line),
                };
                // The wheel moves the columns with Alt held, as in Qt, and with Shift, as elsewhere.
                let sideways = state.modifiers.alt() || state.modifiers.shift();
                let (x, y) = if sideways && x == 0.0 {
                    (y * line, 0.0)
                } else {
                    (x, y)
                };
                state.wheel -= y;
                let rows = state.wheel.trunc();
                state.wheel -= rows;
                let top = state.top.saturating_add_signed(rows as isize);
                let moved = state.scroll_to(top);
                if state.slide_to(state.left - x) || moved {
                    shell.invalidate_layout();
                    shell.request_redraw();
                }
                shell.capture_event();
            }
            Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)) => {
                state.modifiers = *modifiers
            }
            Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. })
                if state.focused =>
            {
                self.typed(state, key, *modifiers, shell);
            }
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        tree: &widget::Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _viewport: &Rectangle,
        _renderer: &Renderer,
    ) -> mouse::Interaction {
        let state = tree.state.downcast_ref::<State<Renderer::Paragraph>>();
        if matches!(state.drag, Some(Drag::Edge(..))) {
            return mouse::Interaction::ResizingColumn;
        }
        let hit = cursor
            .position_in(layout.bounds())
            .map(|at| state.frame.hit(at, state.top, state.left));
        if matches!(hit, Some(Hit::Edge(_))) {
            mouse::Interaction::ResizingColumn
        } else {
            mouse::Interaction::None
        }
    }

    fn draw(
        &self,
        tree: &widget::Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let state = tree.state.downcast_ref::<State<Renderer::Paragraph>>();
        let bounds = layout.bounds();
        if !bounds.intersects(viewport) {
            return;
        }
        let palette = theme.extended_palette();
        let (size, frame) = (renderer.default_size().0, &state.frame);
        let mut texts = state.texts.borrow_mut();
        texts.start();
        let fill =
            |renderer: &mut Renderer, x: f32, y: f32, width: f32, height: f32, color: Color| {
                let bounds = Rectangle {
                    x: bounds.x + x,
                    y: bounds.y + y,
                    width,
                    height,
                };
                renderer.fill_quad(
                    renderer::Quad {
                        bounds,
                        ..renderer::Quad::default()
                    },
                    Background::Color(color),
                );
            };
        let border = |renderer: &mut Renderer, y: f32, size: Size, color: Color| {
            fill(renderer, 0.0, y, size.width, 1.0, color);
            fill(renderer, 0.0, y + size.height - 1.0, size.width, 1.0, color);
            fill(renderer, 0.0, y, 1.0, size.height, color);
            fill(renderer, size.width - 1.0, y, 1.0, size.height, color);
        };
        let line = palette.background.strong.color;
        let head = Rectangle {
            height: frame.head,
            ..bounds
        };
        renderer.with_layer(head, |renderer| {
            fill(
                renderer,
                0.0,
                0.0,
                bounds.width,
                frame.head,
                palette.background.weaker.color,
            );
            fill(renderer, 0.0, frame.head - 1.0, bounds.width, 1.0, line);
            for (index, x, width) in frame.columns(state.left) {
                let Some(column) = self
                    .columns
                    .get(index)
                    .filter(|_| x < bounds.width && x + width > 0.0)
                else {
                    continue;
                };
                fill(renderer, x + width - 1.0, 3.0, 1.0, frame.head - 7.0, line);
                let ordered = self.order.filter(|(ordered, _)| *ordered == index);
                let arrow = if ordered.is_some() { size } else { 0.0 };
                let room = width - 2.0 * GAP - arrow;
                let title = texts.fit(column.title.clone(), room, self.elide);
                let cell = Rectangle {
                    x: x + GAP,
                    y: 0.0,
                    width: room,
                    height: frame.head,
                };
                let at = place(title.size(), cell, Alignment::Start);
                let color = palette.background.weaker.text;
                title.draw(
                    renderer,
                    at + (bounds.position() - Point::ORIGIN),
                    color,
                    head,
                );
                if let Some((_, ascending)) = ordered {
                    let icon = if ascending {
                        Renderer::SCROLL_UP_ICON
                    } else {
                        Renderer::SCROLL_DOWN_ICON
                    };
                    let icon = text::Text {
                        content: icon.to_string(),
                        bounds: Size::new(arrow, frame.head),
                        size: Pixels(size * 0.7),
                        line_height: text::LineHeight::default(),
                        font: Renderer::ICON_FONT,
                        align_x: text::Alignment::Center,
                        align_y: alignment::Vertical::Center,
                        shaping: text::Shaping::Basic,
                        wrapping: text::Wrapping::None,
                    };
                    let at = Point::new(
                        bounds.x + x + width - GAP - arrow / 2.0,
                        bounds.y + frame.head / 2.0,
                    );
                    renderer.fill_text(icon, at, color, head);
                }
            }
        });

        let body = Rectangle::new(Point::new(bounds.x, bounds.y + frame.head), frame.body);
        let end = state
            .top
            .saturating_add((frame.body.height / frame.line).ceil() as usize)
            .min(self.rows);
        renderer.with_layer(body, |renderer| {
            for (place_in_view, row) in (state.top..end).enumerate() {
                let y = frame.head + place_in_view as f32 * frame.line;
                let chosen = (self.chosen)(row);
                let color = if chosen {
                    fill(
                        renderer,
                        0.0,
                        y,
                        frame.body.width,
                        frame.line,
                        palette.primary.base.color,
                    );
                    palette.primary.base.text
                } else {
                    if self.striped && row % 2 == 1 {
                        fill(
                            renderer,
                            0.0,
                            y,
                            frame.body.width,
                            frame.line,
                            palette.background.weakest.color,
                        );
                    }
                    palette.background.base.text
                };
                for (index, x, width) in frame.columns(state.left) {
                    let Some(column) = self
                        .columns
                        .get(index)
                        .filter(|_| x < frame.body.width && x + width > 0.0)
                    else {
                        continue;
                    };
                    let room = width - 2.0 * GAP;
                    let text = texts.fit((self.cell)(row, index), room, self.elide);
                    let cell = Rectangle {
                        x: x + GAP,
                        y,
                        width: room,
                        height: frame.line,
                    };
                    let at = place(text.size(), cell, column.align);
                    text.draw(
                        renderer,
                        at + (bounds.position() - Point::ORIGIN),
                        color,
                        body,
                    );
                }
                if state.focused && self.current == Some(row) {
                    let color = if chosen {
                        palette.primary.base.text
                    } else {
                        palette.primary.base.color
                    };
                    let size = Size::new(frame.body.width, frame.line);
                    border(renderer, y, size, color.scale_alpha(0.6));
                }
            }
        });

        let (track, handle) = (
            palette.background.weakest.color,
            palette.background.strong.color,
        );
        if let Some((length, at)) = frame.rows_handle(state.top) {
            fill(
                renderer,
                frame.body.width,
                frame.head,
                BAR,
                frame.body.height,
                track,
            );
            fill(
                renderer,
                frame.body.width + 2.0,
                frame.head + at,
                BAR - 4.0,
                length,
                handle,
            );
        }
        if let Some((length, at)) = frame.columns_handle(state.left) {
            let y = frame.head + frame.body.height;
            fill(renderer, 0.0, y, frame.body.width, BAR, track);
            fill(renderer, at, y + 2.0, length, BAR - 4.0, handle);
        }
        border(renderer, 0.0, bounds.size(), line);
    }
}

/// Where a text of this size goes in a cell.
fn place(text: Size, cell: Rectangle, align: Alignment) -> Point {
    let free = (cell.width - text.width).max(0.0);
    let shift = match align {
        Alignment::Start => 0.0,
        Alignment::Center => free / 2.0,
        Alignment::End => free,
    };
    Point::new(
        (cell.x + shift).round(),
        (cell.y + (cell.height - text.height) / 2.0).round(),
    )
}

impl<Message> Table<'_, Message> {
    fn pressed<P>(
        &self,
        state: &mut State<P>,
        button: mouse::Button,
        at: Point,
        bounds: Rectangle,
        shell: &mut Shell<'_, Message>,
    ) {
        let hit = state.frame.hit(at, state.top, state.left);
        let act = |act: Act| (self.on_act)(act);
        shell.capture_event();
        shell.request_redraw();
        match (button, hit) {
            (mouse::Button::Left, Hit::Title(column)) => shell.publish(act(Act::Order(column))),
            (mouse::Button::Left, Hit::Edge(column)) => {
                let width = state.frame.widths.get(column).copied().unwrap_or_default();
                state.drag = Some(Drag::Edge(column, at.x, width));
            }
            (mouse::Button::Left, Hit::Row(row)) => {
                let click = mouse::Click::new(at, button, state.click);
                state.click = Some(click);
                let pick = if state.modifiers.shift() {
                    Pick::Range
                } else if state.modifiers.command() {
                    Pick::Toggle
                } else {
                    Pick::Only
                };
                state.drag = Some(Drag::Range(row));
                shell.publish(act(Act::Pick(row, pick)));
                if click.kind() == mouse::click::Kind::Double {
                    shell.publish(act(Act::Open(row)));
                }
            }
            (mouse::Button::Right, Hit::Row(row)) => {
                if !(self.chosen)(row) {
                    shell.publish(act(Act::Pick(row, Pick::Only)));
                }
                shell.publish(act(Act::Menu(
                    row,
                    Point::new(bounds.x + at.x, bounds.y + at.y),
                )));
            }
            (mouse::Button::Left, Hit::Below) => shell.publish(act(Act::Clear)),
            (mouse::Button::Left, Hit::RowsBar) => {
                if let Some((length, start)) = state.frame.rows_handle(state.top) {
                    let y = at.y - state.frame.head;
                    if (start..start + length).contains(&y) {
                        state.drag = Some(Drag::Rows(y - start));
                    } else {
                        let page = state.frame.whole().max(1);
                        let top = if y < start {
                            state.top.saturating_sub(page)
                        } else {
                            state.top.saturating_add(page)
                        };
                        if state.scroll_to(top) {
                            shell.invalidate_layout();
                        }
                    }
                }
            }
            (mouse::Button::Left, Hit::ColumnsBar) => {
                if let Some((length, start)) = state.frame.columns_handle(state.left) {
                    if (start..start + length).contains(&at.x) {
                        state.drag = Some(Drag::Columns(at.x - start));
                    } else {
                        let page = state.frame.body.width;
                        state.slide_to(if at.x < start {
                            state.left - page
                        } else {
                            state.left + page
                        });
                    }
                }
            }
            _ => {}
        }
    }

    fn dragged<P>(
        &self,
        state: &mut State<P>,
        drag: Drag,
        at: Point,
        shell: &mut Shell<'_, Message>,
    ) {
        match drag {
            Drag::Edge(column, from, width) => {
                shell.publish((self.on_act)(Act::Resize(
                    column,
                    (width + at.x - from).max(NARROWEST).round(),
                )));
            }
            Drag::Rows(taken) => {
                let Some((length, _)) = state.frame.rows_handle(state.top) else {
                    return;
                };
                let room = (state.frame.body.height - length).max(1.0);
                let part = ((at.y - state.frame.head - taken) / room).clamp(0.0, 1.0);
                if state.scroll_to((part * state.frame.last_top() as f32).round() as usize) {
                    shell.invalidate_layout();
                    shell.request_redraw();
                }
            }
            Drag::Columns(taken) => {
                let Some((length, _)) = state.frame.columns_handle(state.left) else {
                    return;
                };
                let room = (state.frame.body.width - length).max(1.0);
                if state.slide_to((at.x - taken) / room * state.frame.last_left()) {
                    shell.request_redraw();
                }
            }
            Drag::Range(from) => {
                let below = ((at.y - state.frame.head) / state.frame.line.max(1.0)).floor();
                let last = self.rows.saturating_sub(1);
                let row = state.top.saturating_add_signed(below as isize).min(last);
                if row != from {
                    // Past the first or the last row in view, the rows move along.
                    state.reveal(row);
                    state.settle();
                    state.drag = Some(Drag::Range(row));
                    shell.publish((self.on_act)(Act::Pick(row, Pick::Range)));
                }
            }
        }
    }

    fn typed<P>(
        &self,
        state: &mut State<P>,
        key: &keyboard::Key,
        modifiers: keyboard::Modifiers,
        shell: &mut Shell<'_, Message>,
    ) {
        use keyboard::key::Named;
        let page = isize::try_from(state.frame.whole().max(1)).unwrap_or(isize::MAX);
        let by = match key.as_ref() {
            keyboard::Key::Named(Named::ArrowDown) => 1,
            keyboard::Key::Named(Named::ArrowUp) => -1,
            keyboard::Key::Named(Named::PageDown) => page,
            keyboard::Key::Named(Named::PageUp) => -page,
            keyboard::Key::Named(Named::Home) => isize::MIN,
            keyboard::Key::Named(Named::End) => isize::MAX,
            keyboard::Key::Named(Named::Enter) => {
                if let Some(row) = self.current {
                    shell.publish((self.on_act)(Act::Open(row)));
                    shell.capture_event();
                }
                return;
            }
            keyboard::Key::Named(side @ (Named::ArrowLeft | Named::ArrowRight)) => {
                let by = if side == Named::ArrowLeft {
                    -40.0
                } else {
                    40.0
                };
                if state.slide_to(state.left + by) {
                    shell.request_redraw();
                }
                shell.capture_event();
                return;
            }
            keyboard::Key::Character("a") if modifiers.command() => {
                shell.publish((self.on_act)(Act::All));
                shell.capture_event();
                return;
            }
            _ => return,
        };
        state.follow = true;
        shell.publish((self.on_act)(Act::Step(by, modifiers.shift())));
        shell.capture_event();
    }
}

impl<'a, Message, Renderer> From<Table<'a, Message>> for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: text::Renderer<Font = Font> + 'a,
{
    fn from(table: Table<'a, Message>) -> Element<'a, Message, Theme, Renderer> {
        Element::new(table)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use iced::keyboard::Modifiers;
    use iced::keyboard::key::Named;
    use rbw_gui_core::select::Selection;

    use super::*;
    use crate::screen::{Focus, Screen};

    /// A program with one table: numbers, and their names.
    struct Sheet {
        rows: Vec<usize>,
        chosen: Selection<usize>,
        widths: Vec<f32>,
        order: (usize, bool),
        opened: Option<usize>,
        menu: Option<(usize, Point)>,
        /// How many texts the table asked for.
        asked: Cell<usize>,
    }

    /// What the user sees in this program is stored and read again, as the program does with the settings.
    impl Sheet {
        fn new(rows: usize) -> Sheet {
            Sheet {
                rows: (0..rows).collect(),
                chosen: Selection::default(),
                widths: vec![80.0, 120.0, 150.0],
                order: (0, true),
                opened: None,
                menu: None,
                asked: Cell::new(0),
            }
        }

        fn chosen(&self) -> Vec<usize> {
            let rows = self.rows.iter().copied();
            rows.filter(|row| self.chosen.contains(row)).collect()
        }

        fn view(&self) -> Element<'_, Act> {
            let titles = ["Number", "Name", "Next"].iter().zip(&self.widths);
            let columns = titles.map(|(title, width)| Column {
                title: (*title).to_owned(),
                width: Width::Fixed(*width),
                align: Alignment::Start,
            });
            let cell = |row: usize, column| {
                self.asked.set(self.asked.get() + 1);
                match column {
                    0 => self.rows[row].to_string(),
                    1 => format!("name {}", self.rows[row]),
                    _ => format!("after {}", self.rows[row]),
                }
            };
            let current = self.chosen.current().copied();
            let current = current.and_then(|row| self.rows.iter().position(|at| *at == row));
            let chosen = |row: usize| self.chosen.contains(&self.rows[row]);
            Table::new(columns.collect(), self.rows.len(), cell, |act| act)
                .chosen(chosen, current)
                .order(self.order.0, self.order.1)
                .striped()
                .into()
        }

        fn update(&mut self, act: Act) {
            match act {
                Act::Order(column) => {
                    self.order = (column, self.order != (column, true));
                    self.rows.sort_unstable();
                    if !self.order.1 {
                        self.rows.reverse();
                    }
                }
                Act::Resize(column, width) => self.widths[column] = width,
                Act::Pick(row, pick) => self.chosen.pick(&self.rows, &self.rows[row], pick),
                Act::Clear => self.chosen.clear(),
                Act::Step(by, extend) => {
                    self.chosen.step(&self.rows, by, extend);
                }
                Act::All => self.chosen.all(&self.rows),
                Act::Open(row) => self.opened = Some(self.rows[row]),
                Act::Menu(row, at) => self.menu = Some((self.rows[row], at)),
            }
        }
    }

    /// Room for the titles, ten rows of 21 pixels, and no bar for the columns.
    fn sheet(rows: usize) -> Screen<Sheet, Act> {
        Screen::new(
            Size::new(400.0, 23.0 + 210.0),
            Sheet::new(rows),
            Sheet::view,
            Sheet::update,
        )
    }

    /// The numbers in view.
    fn numbers(screen: &mut Screen<Sheet, Act>) -> Vec<usize> {
        let texts = screen.texts().into_iter();
        texts.filter_map(|(text, _)| text.parse().ok()).collect()
    }

    #[test]
    fn a_title_sorts_and_what_was_chosen_stays_chosen() {
        let mut screen = sheet(100);
        assert_eq!(numbers(&mut screen), (0..10).collect::<Vec<_>>());
        screen.click_on("3");
        screen.click_on("Number");
        assert_eq!(screen.state.order, (0, false));
        assert_eq!(numbers(&mut screen), (90..100).rev().collect::<Vec<_>>());
        assert_eq!(screen.state.chosen(), [3]);
        screen.click_on("Name");
        assert_eq!(screen.state.order, (1, true));
    }

    #[test]
    fn a_click_chooses_a_row_and_keys_held_down_choose_more() {
        let mut screen = sheet(8);
        screen.click_on("2");
        assert_eq!(screen.state.chosen(), [2]);
        screen.hold(Modifiers::CTRL);
        screen.click_on("name 4");
        assert_eq!(screen.state.chosen(), [2, 4]);
        screen.hold(Modifiers::SHIFT);
        screen.click_on("after 6");
        assert_eq!(screen.state.chosen(), [4, 5, 6]);
        screen.hold(Modifiers::empty());
        screen.click_on("1");
        assert_eq!(screen.state.chosen(), [1]);
        // Below the last row nothing is chosen any more.
        screen.click(Point::new(50.0, 220.0));
        assert_eq!(screen.state.chosen(), [0_usize; 0]);
    }

    #[test]
    fn a_drag_chooses_all_rows_on_its_way_and_moves_those_out_of_view_in() {
        let mut screen = sheet(100);
        let row = |row: f32| Point::new(50.0, 23.0 + 21.0 * row + 10.0);
        screen.drag(&[row(2.0), row(3.0), row(5.0)]);
        assert_eq!(screen.state.chosen(), [2, 3, 4, 5]);
        // Below the table each movement brings the next row, and so does time.
        screen.point(row(8.0));
        screen.press();
        screen.point(row(10.0));
        assert_eq!(screen.state.chosen(), [8, 9, 10]);
        screen.point(row(10.1));
        assert_eq!(screen.state.chosen(), [8, 9, 10, 11]);
        assert_eq!(numbers(&mut screen).last(), Some(&11));
        screen.wait(SCROLL / 2);
        assert_eq!(screen.state.chosen().last(), Some(&11));
        screen.wait(SCROLL / 2);
        screen.wait(SCROLL);
        assert_eq!(screen.state.chosen(), (8..=13).collect::<Vec<_>>());
        assert_eq!(numbers(&mut screen).last(), Some(&13));
        // The button is up again, so nothing follows the pointer now.
        screen.release();
        screen.wait(SCROLL);
        screen.point(row(1.0));
        assert_eq!(screen.state.chosen(), (8..=13).collect::<Vec<_>>());
    }

    #[test]
    fn the_keyboard_moves_through_a_hundred_thousand_rows() {
        let mut screen = sheet(100_000);
        // A key counts only while the table has the keyboard.
        screen.key(Named::ArrowDown);
        assert_eq!(screen.state.chosen(), [0_usize; 0]);
        screen.operate(&mut Focus(0));
        let mut went = Vec::new();
        for key in [
            Named::ArrowDown,
            Named::ArrowDown,
            Named::PageDown,
            Named::ArrowUp,
            Named::End,
            Named::PageUp,
            Named::Home,
        ] {
            screen.key(key);
            let chosen = screen.state.chosen();
            assert_eq!(chosen.len(), 1, "{key:?}");
            assert!(numbers(&mut screen).contains(&chosen[0]), "{key:?}");
            went.extend(chosen);
        }
        assert_eq!(went, [0, 1, 11, 10, 99_999, 99_989, 0]);
        screen.hold(Modifiers::SHIFT);
        screen.key(Named::ArrowDown);
        screen.key(Named::ArrowDown);
        assert_eq!(screen.state.chosen(), [0, 1, 2]);
        screen.hold(Modifiers::CTRL);
        screen.letter('a');
        assert_eq!(screen.state.chosen().len(), 100_000);
        screen.hold(Modifiers::empty());
        screen.key(Named::Enter);
        assert_eq!(screen.state.opened, Some(2));
    }

    #[test]
    fn a_double_click_opens_a_row_and_the_right_button_its_menu() {
        let mut screen = sheet(100);
        let at = screen.find("name 3").unwrap().center();
        screen.click(at);
        assert_eq!(screen.state.opened, None);
        screen.click(at);
        assert_eq!(screen.state.opened, Some(3));
        // The right button chooses the row below it, but does not take a choice of several apart.
        let at = screen.find("name 5").unwrap().center();
        screen.right_click(at);
        assert_eq!(screen.state.menu, Some((5, at)));
        assert_eq!(screen.state.chosen(), [5]);
        screen.hold(Modifiers::SHIFT);
        screen.click_on("7");
        screen.hold(Modifiers::empty());
        let at = screen.find("name 6").unwrap().center();
        screen.right_click(at);
        assert_eq!(screen.state.menu, Some((6, at)));
        assert_eq!(screen.state.chosen(), [5, 6, 7]);
    }

    #[test]
    fn the_edge_of_a_title_moves_and_the_program_keeps_the_width() {
        let mut screen = sheet(100);
        screen.point(Point::new(81.0, 10.0));
        assert_eq!(screen.pointer, mouse::Interaction::ResizingColumn);
        screen.drag(&[Point::new(81.0, 10.0), Point::new(131.0, 40.0)]);
        assert_eq!(screen.state.widths, [130.0, 120.0, 150.0]);
        assert_eq!(screen.find("name 1").unwrap().x, 130.0);
        // It never gets so narrow that it cannot be found again.
        screen.drag(&[Point::new(130.0, 10.0), Point::new(-500.0, 10.0)]);
        assert_eq!(screen.state.widths, [NARROWEST, 120.0, 150.0]);
        // Neither the click on the edge nor its end sorted the table.
        assert_eq!(screen.state.order, (0, true));
        // The last column takes what is left beside the bar.
        assert_eq!(screen.find("Next").unwrap().width, 388.0 - 144.0);
        // A window that is opened with the stored widths and order looks the same.
        let mut again = sheet(100);
        again.state.widths = screen.state.widths.clone();
        again.resize(Size::new(400.0, 233.0));
        assert_eq!(again.texts(), screen.texts());
    }

    #[test]
    fn the_wheel_and_the_bar_move_the_rows_and_only_those_in_view_are_asked_for() {
        let mut screen = sheet(100_000);
        screen.point(Point::new(50.0, 100.0));
        screen.wheel(2.0);
        assert_eq!(numbers(&mut screen)[0], 6);
        screen.wheel(-1.0);
        assert_eq!(numbers(&mut screen)[0], 3);
        screen.wheel(-9.0);
        assert_eq!(numbers(&mut screen)[0], 0);
        // The bar's handle goes from its top to its bottom, and a click below it is a page.
        let bar = |y: f32| Point::new(394.0, 23.0 + y);
        screen.click(bar(200.0));
        assert_eq!(numbers(&mut screen)[0], 10);
        screen.drag(&[bar(10.0), bar(400.0)]);
        assert_eq!(numbers(&mut screen).last(), Some(&99_999));
        // Each time the window is drawn the ten rows in view are asked for and no other.
        screen.state.asked.set(0);
        screen.wait(SCROLL);
        assert_eq!(screen.state.asked.get(), 10 * 3);
    }

    #[test]
    fn a_chosen_row_looks_different() {
        let mut screen = sheet(3);
        let painted = |screen: &mut Screen<Sheet, Act>, row: usize| {
            screen.paint()[(23 + 21 * row + 2) * 400 + 390]
        };
        let (even, odd) = (painted(&mut screen, 0), painted(&mut screen, 1));
        assert_ne!(even, odd);
        screen.click_on("1");
        assert_eq!(painted(&mut screen, 0), even);
        assert!(![even, odd].contains(&painted(&mut screen, 1)));
        assert_eq!(painted(&mut screen, 2), even);
    }

    #[test]
    fn columns_that_do_not_fit_are_moved_sideways() {
        let mut screen = sheet(3);
        screen.resize(Size::new(200.0, 233.0));
        assert_eq!(screen.find("Next").unwrap().x, 200.0);
        screen.point(Point::new(50.0, 100.0));
        screen.hold(Modifiers::SHIFT);
        screen.wheel(50.0);
        assert_eq!(screen.find("Next").unwrap().x, 50.0);
        screen.hold(Modifiers::empty());
        screen.operate(&mut Focus(0));
        screen.key(Named::ArrowLeft);
        assert_eq!(screen.find("Next").unwrap().x, 90.0);
        // In a wider window there is room again.
        screen.resize(Size::new(400.0, 233.0));
        assert_eq!(screen.find("Number").unwrap().x, 0.0);
    }

    fn frame(rows: usize, widths: &[f32]) -> Frame {
        Frame {
            line: 20.0,
            head: 22.0,
            widths: widths.to_vec(),
            body: Size::new(300.0, 205.0),
            rows,
        }
    }

    #[test]
    fn a_place_belongs_to_a_title_an_edge_a_row_or_a_bar() {
        let frame = frame(100, &[100.0, 50.0, 200.0]);
        let hit = |x, y| frame.hit(Point::new(x, y), 7, 0.0);
        assert_eq!(
            (hit(5.0, 5.0), hit(120.0, 5.0), hit(200.0, 21.0)),
            (Hit::Title(0), Hit::Title(1), Hit::Title(2))
        );
        assert_eq!(
            (hit(97.0, 5.0), hit(103.0, 5.0), hit(150.0, 5.0)),
            (Hit::Edge(0), Hit::Edge(0), Hit::Edge(1))
        );
        assert_eq!(
            (hit(5.0, 22.0), hit(5.0, 41.9), hit(5.0, 42.0)),
            (Hit::Row(7), Hit::Row(7), Hit::Row(8))
        );
        assert_eq!(
            (hit(305.0, 100.0), hit(5.0, 230.0), hit(305.0, 230.0)),
            (Hit::RowsBar, Hit::ColumnsBar, Hit::Nothing)
        );
        // The columns move under the pointer, and below the last row there is none.
        assert_eq!(frame.hit(Point::new(5.0, 5.0), 0, 60.0), Hit::Title(0));
        assert_eq!(frame.hit(Point::new(45.0, 5.0), 0, 60.0), Hit::Title(1));
        let short = Frame { rows: 3, ..frame };
        assert_eq!(short.hit(Point::new(5.0, 90.0), 0, 0.0), Hit::Below);
        // The last column ends where the view does, so it has no edge to take.
        assert_eq!(
            Frame {
                widths: vec![100.0, 200.0],
                ..short
            }
            .hit(Point::new(299.0, 5.0), 0, 0.0),
            Hit::Title(1)
        );
        // A table that was never laid out has nothing anywhere.
        assert_eq!(
            Frame::default().hit(Point::new(5.0, 5.0), 0, 0.0),
            Hit::Nothing
        );
    }

    #[test]
    fn the_rows_end_at_the_last_one() {
        let mut state = State::<()> {
            frame: frame(100, &[100.0]),
            ..State::default()
        };
        assert_eq!((state.frame.whole(), state.frame.last_top()), (10, 90));
        assert!(state.scroll_to(500) && state.top == 90 && !state.scroll_to(91));
        // A row out of view comes to the nearer end; one in view moves nothing.
        state.reveal(50);
        assert_eq!(state.top, 50);
        state.reveal(59);
        assert_eq!(state.top, 50);
        state.reveal(60);
        assert_eq!(state.top, 51);
        // When rows go away, the view follows.
        state.frame.rows = 5;
        state.settle();
        assert_eq!(state.top, 0);
        // All of a hundred thousand rows are reached.
        let mut state = State::<()> {
            frame: frame(100_000, &[100.0]),
            ..State::default()
        };
        assert!(state.scroll_to(usize::MAX) && state.top == 99_990);
    }

    #[test]
    fn a_handle_shows_how_much_is_in_view_and_where() {
        assert_eq!(Frame::handle(200.0, 10.0, 20.0, 0.0), (100.0, 0.0));
        assert_eq!(Frame::handle(200.0, 10.0, 20.0, 10.0), (100.0, 100.0));
        assert_eq!(Frame::handle(200.0, 10.0, 20.0, 5.0), (100.0, 50.0));
        // It never gets too short to take, nor longer than its bar.
        assert_eq!(
            Frame::handle(200.0, 10.0, 100_000.0, 99_990.0),
            (24.0, 176.0)
        );
        assert_eq!(Frame::handle(10.0, 1.0, 100_000.0, 0.0), (10.0, 0.0));
        assert_eq!(frame(10, &[100.0]).rows_handle(0), None);
        assert_eq!(frame(100, &[100.0]).columns_handle(0.0), None);
        assert!(frame(100, &[400.0]).columns_handle(0.0).is_some());
    }
}
