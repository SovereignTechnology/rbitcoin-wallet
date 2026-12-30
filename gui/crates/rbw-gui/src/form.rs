//! Names with their values beside them (`QGridLayout` with two columns).

use iced::advanced::widget::Operation;
use iced::advanced::{Clipboard, Layout, Shell, Widget, layout, mouse, overlay, renderer, widget};
use iced::{Element, Event, Length, Point, Rectangle, Renderer, Size, Theme, Vector};

/// Between a name and its value.
const BETWEEN: f32 = 12.0;
/// Between two rows.
const SPACING: f32 = 5.0;

/// Rows of a name and a value. All names have the width of the widest one, and a value that needs more than one line
/// makes its row higher.
#[expect(missing_debug_implementations, reason = "it has other widgets in it")]
pub struct Form<'a, Message> {
    cells: Vec<Element<'a, Message>>,
    /// How many cells each row has: two, or one that takes all of it.
    rows: Vec<usize>,
}

impl<Message> Default for Form<'_, Message> {
    fn default() -> Self {
        Form {
            cells: Vec::new(),
            rows: Vec::new(),
        }
    }
}

impl<'a, Message> Form<'a, Message> {
    /// A form without rows.
    #[must_use]
    pub fn new() -> Form<'a, Message> {
        Form::default()
    }

    /// A name and its value.
    #[must_use]
    pub fn row(
        mut self,
        name: impl Into<Element<'a, Message>>,
        value: impl Into<Element<'a, Message>>,
    ) -> Form<'a, Message> {
        self.cells.extend([name.into(), value.into()]);
        self.rows.push(2);
        self
    }

    /// Something that takes a whole row, such as a heading.
    #[must_use]
    pub fn whole(mut self, cell: impl Into<Element<'a, Message>>) -> Form<'a, Message> {
        self.cells.push(cell.into());
        self.rows.push(1);
        self
    }
}

impl<Message> Widget<Message, Theme, Renderer> for Form<'_, Message> {
    fn children(&self) -> Vec<widget::Tree> {
        self.cells.iter().map(widget::Tree::new).collect()
    }

    fn diff(&self, tree: &mut widget::Tree) {
        tree.diff_children(&self.cells);
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Shrink)
    }

    fn layout(
        &mut self,
        tree: &mut widget::Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let all = limits.max().width;
        let mut cells = self.cells.iter_mut().zip(&mut tree.children);
        let lay = |width: f32, cell: Option<(&mut Element<'_, Message>, &mut widget::Tree)>| {
            let limits = layout::Limits::new(Size::ZERO, Size::new(width, f32::INFINITY));
            cell.map(|(cell, tree)| cell.as_widget_mut().layout(tree, renderer, &limits))
                .unwrap_or_default()
        };

        // The names first: how wide the widest is says how much is left for the values.
        let mut names = Vec::with_capacity(self.rows.len());
        let mut values = Vec::with_capacity(self.rows.len());
        for count in &self.rows {
            if *count == 1 {
                names.push(lay(all, cells.next()));
                values.push(None);
            } else {
                // However long a name is, half of the room is for the value.
                names.push(lay(all / 2.0, cells.next()));
                values.push(cells.next());
            }
        }
        let pairs = names.iter().zip(&values);
        let pairs = pairs.filter(|(_, value)| value.is_some());
        let widest = pairs.fold(0.0_f32, |widest, (name, _)| widest.max(name.size().width));
        let left = widest + BETWEEN;

        let mut nodes = Vec::with_capacity(self.rows.len() * 2);
        let mut y = 0.0;
        for (name, value) in names.into_iter().zip(values) {
            if y > 0.0 {
                y += SPACING;
            }
            let value = value.map(|value| lay((all - left).max(0.0), Some(value)));
            let height = value.as_ref().map_or(0.0, |value| value.size().height);
            let height = height.max(name.size().height);
            let middle = |node: &layout::Node| y + ((height - node.size().height) / 2.0).round();
            let at = Point::new(0.0, middle(&name));
            nodes.push(name.move_to(at));
            if let Some(value) = value {
                let at = Point::new(left, middle(&value));
                nodes.push(value.move_to(at));
            }
            y += height;
        }
        layout::Node::with_children(Size::new(all, y), nodes)
    }

    fn operate(
        &mut self,
        tree: &mut widget::Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        let cells = self.cells.iter_mut().zip(&mut tree.children);
        for ((cell, tree), layout) in cells.zip(layout.children()) {
            let cell = cell.as_widget_mut();
            cell.operate(tree, layout, renderer, operation);
        }
    }

    fn update(
        &mut self,
        tree: &mut widget::Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        let cells = self.cells.iter_mut().zip(&mut tree.children);
        for ((cell, tree), layout) in cells.zip(layout.children()) {
            let cell = cell.as_widget_mut();
            cell.update(
                tree, event, layout, cursor, renderer, clipboard, shell, viewport,
            );
        }
    }

    fn mouse_interaction(
        &self,
        tree: &widget::Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        let cells = self.cells.iter().zip(&tree.children).zip(layout.children());
        let cells = cells.map(|((cell, tree), layout)| {
            let cell = cell.as_widget();
            cell.mouse_interaction(tree, layout, cursor, viewport, renderer)
        });
        cells.max().unwrap_or_default()
    }

    fn draw(
        &self,
        tree: &widget::Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let cells = self.cells.iter().zip(&tree.children).zip(layout.children());
        let seen = |layout: &Layout<'_>| layout.bounds().intersects(viewport);
        for ((cell, tree), layout) in cells.filter(|(_, layout)| seen(layout)) {
            let cell = cell.as_widget();
            cell.draw(tree, renderer, theme, style, layout, cursor, viewport);
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut widget::Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        overlay::from_children(
            &mut self.cells,
            tree,
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a, Message: 'a> From<Form<'a, Message>> for Element<'a, Message> {
    fn from(form: Form<'a, Message>) -> Element<'a, Message> {
        Element::new(form)
    }
}

#[cfg(test)]
mod tests {
    use rbw_gui_core::text::Tr;

    use super::*;
    use crate::caption::Caption;
    use crate::reader::Reader;
    use crate::screen::Screen;

    const EN: Tr = Tr::english();
    const LONG: &str = "a value of so many words that it does not fit on one line";

    fn view(long: &bool) -> Element<'_, ()> {
        let value = |text| Reader::value(text, &EN);
        Form::new()
            .whole(Caption::new(
                "a heading that is wider than each of the names below it",
            ))
            .row(Caption::new("short"), value("one"))
            .row(
                Caption::new("a longer name"),
                value(if *long { LONG } else { "two" }),
            )
            .row(Caption::new("last"), value("three"))
            .into()
    }

    #[test]
    fn values_stand_in_a_column_beside_the_widest_name() {
        let mut screen = Screen::new(Size::new(420.0, 200.0), false, view, |_, ()| {});
        let mut at = |text: &str| screen.find(text).unwrap();
        let (one, two, three) = (at("one"), at("two"), at("three"));
        assert!(one.x == two.x && two.x == three.x);
        let widest = at("a longer name");
        assert_eq!(one.x, widest.x + widest.width + BETWEEN);
        assert!(at("short").x == 0.0 && at("last").x == 0.0);
        // A name stands beside its value.
        assert_eq!(at("short").center().y, one.center().y);
        assert!(one.y < two.y && two.y < three.y);
    }

    #[test]
    fn a_long_value_makes_its_row_higher() {
        let mut screen = Screen::new(Size::new(260.0, 200.0), false, view, |_, ()| {});
        let before = screen.find("last").unwrap();
        screen.state = true;
        let after = screen.find("last").unwrap();
        assert!(after.y > before.y + 10.0, "{before:?} {after:?}");
        // It is written in several lines, and its name stands beside the middle of them.
        let name = screen.find("a longer name").unwrap();
        let above = screen.find("one").unwrap();
        let texts = screen.texts().into_iter();
        let lines = texts.filter(|(text, at)| at.y > above.y && LONG.contains(text.as_str()));
        let lines: Vec<_> = lines.map(|(_, at)| at).collect();
        let [first, .., last] = lines[..] else {
            panic!("{lines:?}");
        };
        let middle = f32::midpoint(first.y, last.y + last.height);
        assert!((name.center().y - middle).abs() <= 1.0);
        assert!(lines.iter().all(|line| line.x + line.width <= 260.0));
    }
}
