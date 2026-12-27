//! A window that is painted anew as a whole as soon as something in it has changed.
//!
//! The toolkit's painter paints only what differs from the last frame, and it does not see all of that. Of a text it
//! repaints the box that the letters stand in, while the lowest and the outermost pixels of some letters lie beside
//! it; of a text that is drawn around a place, such as a check mark, only the part to the right of that place and below
//! it. So something of the old text stays. And it takes two texts of one width for the same one: where a table is
//! sorted anew, "25" may stand instead of "31". (`iced_graphics-0.14.0/src/text.rs:75`, `src/text/paragraph.rs:415`.)
//!
//! Here every frame gets a checksum of all that is drawn. It goes into the bounds of a last layer that has nothing in
//! it: a layer with other bounds is one that the painter paints anew as a whole. When nothing changes, nothing is
//! painted, and tiny areas are left to the painter: the cursor of a text blinks all the time.

use std::hash::{DefaultHasher, Hash, Hasher};

use iced::advanced::graphics::text::Text;
use iced::advanced::{
    Clipboard, Layout, Overlay, Renderer as _, Shell, Widget, layout, mouse, overlay, renderer,
    widget,
};
use iced::{
    Background, Color, Element, Event, Gradient, Length, Point, Rectangle, Renderer, Size, Theme,
    Vector,
};

/// An area up to this size, in square pixels, is tiny: the cursor of a text, and a dot of the turning ones.
const TINY: f32 = 200.0;

/// All that a window shows.
#[expect(missing_debug_implementations, reason = "it has other widgets in it")]
pub struct Whole<'a, Message>(Element<'a, Message>);

impl<'a, Message> Whole<'a, Message> {
    /// The window with this content.
    #[must_use]
    pub fn new(content: impl Into<Element<'a, Message>>) -> Whole<'a, Message> {
        Whole(content.into())
    }
}

/// The checksum of what was drawn until now.
fn checksum(renderer: &mut Renderer) -> u64 {
    let sum = &mut DefaultHasher::new();
    for layer in renderer.layers() {
        rectangle(layer.bounds, sum);
        for (quad, background) in &layer.quads {
            if quad.bounds.area() <= TINY {
                continue;
            }
            rectangle(quad.bounds, sum);
            match background {
                Background::Color(ground) => color(*ground, sum),
                Background::Gradient(Gradient::Linear(grounds)) => {
                    grounds.angle.0.to_bits().hash(sum);
                    for ground in grounds.stops.iter().flatten() {
                        ground.offset.to_bits().hash(sum);
                        color(ground.color, sum);
                    }
                }
            }
            color(quad.border.color, sum);
            color(quad.shadow.color, sum);
            quad.border.width.to_bits().hash(sum);
        }
        for text in layer.text.iter().flat_map(|item| item.as_slice()) {
            match text {
                Text::Paragraph {
                    paragraph,
                    position,
                    color: ink,
                    clip_bounds,
                    ..
                } => {
                    let paragraph = paragraph.upgrade();
                    let lines = paragraph.iter().flat_map(|text| &text.buffer().lines);
                    lines.for_each(|line| line.text().hash(sum));
                    point(*position, sum);
                    color(*ink, sum);
                    rectangle(*clip_bounds, sum);
                }
                Text::Cached {
                    content,
                    bounds,
                    color: ink,
                    size,
                    ..
                } => {
                    content.hash(sum);
                    rectangle(*bounds, sum);
                    color(*ink, sum);
                    size.0.to_bits().hash(sum);
                }
                // The toolkit's own fields, which we do not use.
                Text::Editor { .. } | Text::Raw { .. } => {}
            }
        }
        let shapes = layer.primitives.iter().flat_map(|item| item.as_slice());
        shapes.for_each(|shape| rectangle(shape.visible_bounds(), sum));
    }
    sum.finish()
}

fn point(point: Point, sum: &mut DefaultHasher) {
    [point.x, point.y].map(f32::to_bits).hash(sum);
}

fn rectangle(area: Rectangle, sum: &mut DefaultHasher) {
    point(area.position(), sum);
    [area.width, area.height].map(f32::to_bits).hash(sum);
}

fn color(color: Color, sum: &mut DefaultHasher) {
    color.into_linear().map(f32::to_bits).hash(sum);
}

/// The bounds of a layer that covers the window and says this checksum.
fn bounds(window: Rectangle, sum: u64) -> Rectangle {
    let [_, _, a, b, c, d, e, f] = sum.to_be_bytes().map(f32::from);
    // Each is from one to two pixels beside the window's edge.
    let beside = |high: f32, low: f32| 1.0 + (high * 16.0 + low / 16.0) / 4096.0;
    let (left, above, right) = (beside(a, b), beside(c, d), beside(e, f));
    Rectangle {
        x: window.x - left,
        y: window.y - above,
        width: window.width + left + right,
        height: window.height + above + 1.0,
    }
}

/// To be called when all is drawn.
fn seal(renderer: &mut Renderer, window: Rectangle) {
    let bounds = bounds(window, checksum(renderer));
    renderer.with_layer(bounds, |_| {});
}

impl<Message> Widget<Message, Theme, Renderer> for Whole<'_, Message> {
    fn tag(&self) -> widget::tree::Tag {
        self.0.as_widget().tag()
    }

    fn state(&self) -> widget::tree::State {
        self.0.as_widget().state()
    }

    fn children(&self) -> Vec<widget::Tree> {
        self.0.as_widget().children()
    }

    fn diff(&self, tree: &mut widget::Tree) {
        self.0.as_widget().diff(tree);
    }

    fn size(&self) -> Size<Length> {
        self.0.as_widget().size()
    }

    fn layout(
        &mut self,
        tree: &mut widget::Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.0.as_widget_mut().layout(tree, renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut widget::Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        let content = self.0.as_widget_mut();
        content.operate(tree, layout, renderer, operation);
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
        self.0.as_widget_mut().update(
            tree, event, layout, cursor, renderer, clipboard, shell, viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &widget::Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        let content = self.0.as_widget();
        content.mouse_interaction(tree, layout, cursor, viewport, renderer)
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
        let content = self.0.as_widget();
        content.draw(tree, renderer, theme, style, layout, cursor, viewport);
        seal(renderer, *viewport);
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut widget::Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let content = self.0.as_widget_mut();
        let above = content.overlay(tree, layout, renderer, viewport, translation)?;
        Some(Above::over(*viewport, above))
    }
}

impl<'a, Message: 'a> From<Whole<'a, Message>> for Element<'a, Message> {
    fn from(whole: Whole<'a, Message>) -> Element<'a, Message> {
        Element::new(whole)
    }
}

/// What is shown above the content: a menu, or a hint.
struct Above<'a, Message> {
    window: Rectangle,
    shown: overlay::Element<'a, Message, Theme, Renderer>,
}

impl<'a, Message: 'a> Above<'a, Message> {
    fn over(
        window: Rectangle,
        shown: overlay::Element<'a, Message, Theme, Renderer>,
    ) -> overlay::Element<'a, Message, Theme, Renderer> {
        overlay::Element::new(Box::new(Above { window, shown }))
    }
}

impl<Message> Overlay<Message, Theme, Renderer> for Above<'_, Message> {
    fn layout(&mut self, renderer: &Renderer, window: Size) -> layout::Node {
        self.shown.as_overlay_mut().layout(renderer, window)
    }

    fn draw(
        &self,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
    ) {
        let shown = self.shown.as_overlay();
        shown.draw(renderer, theme, style, layout, cursor);
        seal(renderer, self.window);
    }

    fn operate(
        &mut self,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        let shown = self.shown.as_overlay_mut();
        shown.operate(layout, renderer, operation);
    }

    fn update(
        &mut self,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        let shown = self.shown.as_overlay_mut();
        shown.update(event, layout, cursor, renderer, clipboard, shell);
    }

    fn mouse_interaction(
        &self,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        let shown = self.shown.as_overlay();
        shown.mouse_interaction(layout, cursor, renderer)
    }

    fn overlay<'b>(
        &'b mut self,
        layout: Layout<'b>,
        renderer: &Renderer,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let above = self.shown.as_overlay_mut().overlay(layout, renderer)?;
        Some(Above::over(self.window, above))
    }

    fn index(&self) -> f32 {
        self.shown.as_overlay().index()
    }
}
