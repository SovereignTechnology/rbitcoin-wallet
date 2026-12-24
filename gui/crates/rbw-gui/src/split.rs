//! Two parts of a window with a line between them that the mouse moves (`QSplitter`).

use iced::advanced::widget::Operation;
use iced::advanced::{Clipboard, Layout, Shell, Widget, layout, mouse, overlay, renderer, widget};
use iced::{Element, Event, Length, Point, Rectangle, Renderer, Size, Theme, Vector, window};

use crate::look::{area, fill};

/// How wide the line is for the mouse.
const HANDLE: f32 = 7.0;

/// Two parts side by side. The right one keeps its width when the window gets another size, and it can be absent.
#[expect(missing_debug_implementations, reason = "it is made of a closure")]
pub struct Split<'a, Message> {
    parts: Vec<Element<'a, Message>>,
    width: f32,
    least: (f32, f32),
    on_move: Box<dyn Fn(f32) -> Message + 'a>,
}

impl<'a, Message> Split<'a, Message> {
    /// These parts, the right one of this width. `on_move` hears of the width that the user gives it.
    #[must_use]
    pub fn new(
        left: impl Into<Element<'a, Message>>,
        right: Option<Element<'a, Message>>,
        width: f32,
        on_move: impl Fn(f32) -> Message + 'a,
    ) -> Split<'a, Message> {
        Split {
            parts: [left.into()].into_iter().chain(right).collect(),
            width,
            least: (0.0, 0.0),
            on_move: Box::new(on_move),
        }
    }

    /// The parts do not get narrower than this, the right one before the left one when there is no room for both.
    #[must_use]
    pub fn least(mut self, left: f32, right: f32) -> Split<'a, Message> {
        self.least = (left, right);
        self
    }

    /// The width that the right part gets of all this.
    fn right(&self, width: f32, all: f32) -> f32 {
        let (left, right) = self.least;
        let most = (all - HANDLE - left).max(right);
        width.clamp(right, most).min(all).round()
    }
}

#[derive(Default)]
struct State {
    /// How far right of the line's left edge it was taken.
    taken: Option<f32>,
    over: bool,
}

impl<Message> Split<'_, Message> {
    /// Where the line is.
    fn handle(layout: Layout<'_>) -> Option<Rectangle> {
        let right = layout.children().nth(1)?.bounds();
        Some(area(right.x - HANDLE, right.y, HANDLE, right.height))
    }
}

impl<Message> Widget<Message, Theme, Renderer> for Split<'_, Message> {
    fn tag(&self) -> widget::tree::Tag {
        widget::tree::Tag::of::<State>()
    }

    fn state(&self) -> widget::tree::State {
        widget::tree::State::new(State::default())
    }

    fn children(&self) -> Vec<widget::Tree> {
        self.parts.iter().map(widget::Tree::new).collect()
    }

    fn diff(&self, tree: &mut widget::Tree) {
        tree.diff_children(&self.parts);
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
        let size = limits.max();
        let right = self.right(self.width, size.width);
        let is_split = self.parts.len() > 1;
        let mut parts = self.parts.iter_mut().zip(&mut tree.children);
        let mut lay = |width: f32| {
            let (part, tree) = parts.next()?;
            let size = Size::new(width.max(0.0), size.height);
            let limits = layout::Limits::new(size, size);
            Some(part.as_widget_mut().layout(tree, renderer, &limits))
        };
        let nodes = if is_split {
            let left = lay(size.width - right - HANDLE);
            let right = lay(right).map(|node| node.move_to(Point::new(size.width - right, 0.0)));
            [left, right]
        } else {
            [lay(size.width), None]
        };
        layout::Node::with_children(size, nodes.into_iter().flatten().collect())
    }

    fn operate(
        &mut self,
        tree: &mut widget::Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        let parts = self.parts.iter_mut().zip(&mut tree.children);
        for ((part, tree), layout) in parts.zip(layout.children()) {
            let part = part.as_widget_mut();
            part.operate(tree, layout, renderer, operation);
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
        let handle = Self::handle(layout);
        let over = handle.filter(|handle| cursor.is_over(*handle));
        let state = tree.state.downcast_mut::<State>();
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                let at = over.zip(cursor.position());
                if let Some((handle, at)) = at.filter(|_| !shell.is_event_captured()) {
                    state.taken = Some(at.x - handle.x);
                    shell.capture_event();
                    return;
                }
            }
            Event::Mouse(mouse::Event::CursorMoved { position }) => {
                if let Some(taken) = state.taken {
                    let bounds = layout.bounds();
                    let handle = position.x - taken;
                    let width = bounds.x + bounds.width - HANDLE - handle;
                    let width = self.right(width, bounds.width);
                    if width != self.right(self.width, bounds.width) {
                        shell.publish((self.on_move)(width));
                    }
                    shell.capture_event();
                    return;
                }
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => state.taken = None,
            _ => {}
        }
        if let Event::Mouse(mouse::Event::CursorMoved { .. } | mouse::Event::CursorLeft)
        | Event::Window(window::Event::RedrawRequested(_)) = event
            && state.over != over.is_some()
        {
            state.over = over.is_some();
            shell.request_redraw();
        }

        let parts = self.parts.iter_mut().zip(&mut tree.children);
        for ((part, tree), layout) in parts.zip(layout.children()) {
            let part = part.as_widget_mut();
            part.update(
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
        let is_taken = tree.state.downcast_ref::<State>().taken.is_some();
        if is_taken || Self::handle(layout).is_some_and(|handle| cursor.is_over(handle)) {
            return mouse::Interaction::ResizingColumn;
        }
        let parts = self.parts.iter().zip(&tree.children).zip(layout.children());
        let parts = parts.map(|((part, tree), layout)| {
            let part = part.as_widget();
            part.mouse_interaction(tree, layout, cursor, viewport, renderer)
        });
        parts.max().unwrap_or_default()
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
        let state = tree.state.downcast_ref::<State>();
        if let Some(handle) = Self::handle(layout) {
            let palette = theme.extended_palette();
            let color = if state.over || state.taken.is_some() {
                palette.primary.base.color
            } else {
                palette.background.strong.color
            };
            // Six dots in the middle of it.
            for dot in 0..6_u8 {
                let y = handle.center_y() - 15.0 + f32::from(dot) * 6.0;
                fill(renderer, area(handle.center_x() - 1.0, y, 2.0, 2.0), color);
            }
        }
        let parts = self.parts.iter().zip(&tree.children).zip(layout.children());
        for ((part, tree), layout) in parts {
            let part = part.as_widget();
            part.draw(tree, renderer, theme, style, layout, cursor, viewport);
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
            &mut self.parts,
            tree,
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a, Message: 'a> From<Split<'a, Message>> for Element<'a, Message> {
    fn from(split: Split<'a, Message>) -> Element<'a, Message> {
        Element::new(split)
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::container;

    use super::*;
    use crate::caption::Caption;
    use crate::screen::Screen;

    struct Program {
        width: f32,
        has_right: bool,
    }

    fn view(program: &Program) -> Element<'_, f32> {
        let part = |text| container(Caption::new(text)).into();
        let right = program.has_right.then(|| part("right"));
        let left: Element<'_, f32> = part("left");
        let split = Split::new(left, right, program.width, |width| width);
        split.least(100.0, 80.0).into()
    }

    fn screen() -> Screen<Program, f32> {
        let program = Program {
            width: 120.0,
            has_right: true,
        };
        let update = |program: &mut Program, width| program.width = width;
        Screen::new(Size::new(400.0, 100.0), program, view, update)
    }

    #[test]
    fn the_line_moves_and_the_window_s_size_is_for_the_left_part() {
        let mut screen = screen();
        assert_eq!(screen.find("right").unwrap().x, 280.0);
        let handle = Point::new(276.0, 50.0);
        screen.point(handle);
        assert_eq!(screen.pointer, mouse::Interaction::ResizingColumn);
        screen.drag(&[handle, Point::new(240.0, 50.0), Point::new(226.0, 50.0)]);
        assert_eq!(screen.state.width, 170.0);
        assert_eq!(screen.find("right").unwrap().x, 230.0);
        // The mouse moves on without the button.
        screen.point(Point::new(200.0, 50.0));
        assert_eq!(screen.state.width, 170.0);
        screen.resize(Size::new(500.0, 100.0));
        assert_eq!(screen.find("right").unwrap().x, 330.0);
    }

    #[test]
    fn neither_part_gets_too_narrow() {
        let mut screen = screen();
        let at = |x| Point::new(x, 50.0);
        screen.drag(&[at(276.0), at(10.0)]);
        assert_eq!(screen.state.width, 293.0);
        screen.drag(&[at(103.0), at(399.0)]);
        assert_eq!(screen.state.width, 80.0);
        // With too little room the right part has its own.
        screen.state.width = 200.0;
        screen.resize(Size::new(150.0, 100.0));
        assert_eq!(screen.find("right").unwrap().x, 70.0);
        screen.resize(Size::new(50.0, 100.0));
        assert_eq!(screen.find("right").unwrap().x, 0.0);
    }

    #[test]
    fn without_a_right_part_there_is_no_line() {
        let mut screen = screen();
        screen.state.has_right = false;
        assert!(screen.find("right").is_none() && screen.find("left").is_some());
        screen.drag(&[Point::new(276.0, 50.0), Point::new(200.0, 50.0)]);
        assert_eq!(screen.state.width, 120.0);
        assert_eq!(screen.pointer, mouse::Interaction::None);
    }
}
