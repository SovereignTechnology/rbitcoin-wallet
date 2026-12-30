//! The graph of the Network Traffic tab (`core:src/qt/trafficgraphwidget.cpp:47-146`).

use iced::advanced::text;
use iced::widget::canvas::{Frame, Geometry, LineCap, Path, Program, Stroke, Text};
use iced::{Color, Point, Rectangle, Renderer, Size, Theme, alignment, mouse};
use rbw_gui_core::traffic::Graph;

/// `XMARGIN` and `YMARGIN`.
const MARGIN: f32 = 10.0;
/// `Qt::gray`, and what `QColor::darker` makes of it.
const LINE: Color = Color::from_rgb8(0xA0, 0xA0, 0xA4);
const FINE: Color = Color::from_rgb8(0x50, 0x50, 0x52);
/// The color of what came in.
pub const RECEIVED: Color = Color::from_rgb8(0, 0xFF, 0);
/// The color of what went out.
pub const SENT: Color = Color::from_rgb8(0xFF, 0, 0);

/// A graph on a canvas.
#[derive(Clone, Debug, Default)]
pub struct Chart {
    graph: Graph,
}

impl Chart {
    /// Draws this.
    #[must_use]
    pub fn new(graph: Graph) -> Chart {
        Chart { graph }
    }
}

/// Where a place of the graph is in an area of this size.
fn place((x, y): (f32, f32), size: Size) -> Point {
    let inner = |length: f32| (length - 2.0 * MARGIN).max(0.0);
    Point::new(
        MARGIN + x * inner(size.width),
        MARGIN + (1.0 - y) * inner(size.height),
    )
}

/// The curve, and the area below it.
fn curve(points: &[(f32, f32)], size: Size) -> Option<(Path, Path)> {
    let ((first, _), (last, _)) = (points.first()?, points.last()?);
    let line = Path::new(|path| {
        path.move_to(place((*first, 0.0), size));
        for point in points {
            path.line_to(place(*point, size));
        }
        path.line_to(place((*last, 0.0), size));
    });
    let below = Path::new(|path| {
        path.move_to(place((*first, 0.0), size));
        for point in points {
            path.line_to(place(*point, size));
        }
        path.line_to(place((*last, 0.0), size));
        path.close();
    });
    Some((line, below))
}

impl<Message> Program<Message> for Chart {
    type State = ();

    fn draw(
        &self,
        _state: &(),
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let size = bounds.size();
        let mut frame = Frame::new(renderer, size);
        frame.fill_rectangle(Point::ORIGIN, size, Color::BLACK);
        if self.graph.received.is_empty() {
            return vec![frame.into_geometry()];
        }
        let wide = (size.width - 2.0 * MARGIN).max(0.0);
        let across = |frame: &mut Frame, height: f32, color: Color| {
            let y = place((0.0, height), size).y.round();
            frame.fill_rectangle(Point::new(MARGIN, y), Size::new(wide, 1.0), color);
        };
        across(&mut frame, 0.0, LINE);
        // The fine lines first, so that no other line lies below one.
        for is_fine in [true, false] {
            let lines = self.graph.lines.iter();
            for line in lines.filter(|line| line.fine == is_fine) {
                across(&mut frame, line.height, if is_fine { FINE } else { LINE });
            }
        }
        for (points, color) in [(&self.graph.received, RECEIVED), (&self.graph.sent, SENT)] {
            let Some((line, below)) = curve(points, size) else {
                continue;
            };
            frame.fill(&below, color.scale_alpha(0.5));
            let stroke = Stroke {
                line_cap: LineCap::Butt,
                ..Stroke::default()
            };
            frame.stroke(&line, stroke.with_color(color).with_width(1.0));
        }
        for (index, (height, label)) in self.graph.labels.iter().enumerate() {
            let at = place((0.0, *height), size);
            frame.fill_text(Text {
                content: label.clone(),
                position: Point::new(at.x, at.y - 2.0),
                color: if index == 0 { LINE } else { FINE },
                size: 12.0.into(),
                align_y: alignment::Vertical::Bottom,
                shaping: text::Shaping::Basic,
                ..Text::default()
            });
        }
        vec![frame.into_geometry()]
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::canvas::Canvas;
    use iced::{Element, Length};
    use rbw_gui_core::rpc::Totals;
    use rbw_gui_core::text::Tr;
    use rbw_gui_core::traffic::Traffic;

    use super::*;
    use crate::screen::Screen;

    fn view(traffic: &Traffic) -> Element<'_, ()> {
        let chart = Chart::new(traffic.graph(&Tr::english()));
        let canvas = Canvas::new(chart).width(Length::Fill);
        canvas.height(Length::Fill).into()
    }

    #[test]
    fn what_came_in_is_green_and_what_went_out_red() {
        let size = Size::new(200.0, 120.0);
        let mut screen = Screen::new(size, Traffic::default(), view, |_, ()| {});
        let color = |painted: &[[u8; 4]], x: usize, y: usize| {
            let [red, green, blue, _] = painted[200 * y + x];
            (red, green, blue)
        };
        let empty = screen.paint();
        assert!(empty.iter().all(|pixel| pixel[..3] == [0, 0, 0]));
        // A thousand bytes a second came in and half as many went out, for a third of the graph's time.
        let interval = screen.state.interval().as_millis() as u64;
        for sample in 0..=300 {
            let millis = sample * interval;
            screen.state.add(Totals {
                received: millis,
                sent: millis / 2,
                at: millis as i64,
            });
        }
        let painted = screen.paint();
        // At the right both are below half the height, and only the green one is above.
        let (red, green, blue) = color(&painted, 180, 90);
        assert!(red > 100 && green > 40 && blue < 90, "{red} {green} {blue}");
        let (red, green, blue) = color(&painted, 180, 35);
        assert!(red < 90 && green > 100 && blue < 90, "{red} {green} {blue}");
        // At the left there was nothing yet, except for the line at the bottom.
        assert_eq!(color(&painted, 30, 33), (0, 0, 0));
        assert_eq!(color(&painted, 30, 110), (0xA0, 0xA0, 0xA4));
        assert_eq!(color(&painted, 3, 110), (0, 0, 0));
    }

    #[test]
    fn a_place_is_within_the_margins() {
        let size = Size::new(200.0, 120.0);
        assert_eq!(place((0.0, 0.0), size), Point::new(10.0, 110.0));
        assert_eq!(place((1.0, 1.0), size), Point::new(190.0, 10.0));
        assert_eq!(
            place((1.0, 1.0), Size::new(5.0, 5.0)),
            Point::new(10.0, 10.0)
        );
        assert!(curve(&[], size).is_none());
    }
}
