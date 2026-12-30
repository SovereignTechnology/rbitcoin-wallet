//! The small pictures of the status bar and the console, of our own (`spec/08-gui.md` GU-108).

use iced::advanced::text::Renderer as Text;
use iced::advanced::{Layout, Widget, layout, mouse, renderer, widget};
use iced::{Color, Element, Length, Rectangle, Renderer, Size, Theme};
use rbw_gui_core::status::Signal;

use crate::look::{area, fill, icon, outline};

/// What a picture shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Picture {
    /// The connections, as four bars.
    Signal(Signal),
    /// There is a proxy.
    Proxy,
    /// The node is up to date.
    UpToDate,
    /// It is not: eight dots, of which this one is the darkest.
    Turning(u8),
    /// The line of the console.
    Prompt,
    /// Something goes away.
    Cross,
}

/// A small picture, in the color of the text beside it.
#[derive(Clone, Copy, Debug)]
pub struct Icon {
    picture: Picture,
    size: f32,
}

impl Icon {
    /// A picture.
    #[must_use]
    pub fn new(picture: Picture) -> Icon {
        Icon {
            picture,
            size: 16.0,
        }
    }
}

impl<Message> Widget<Message, Theme, Renderer> for Icon {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fixed(self.size), Length::Fixed(self.size))
    }

    fn layout(
        &mut self,
        _tree: &mut widget::Tree,
        _renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        layout::atomic(limits, self.size, self.size)
    }

    fn draw(
        &self,
        _tree: &widget::Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
        _viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let color = style.text_color;
        match self.picture {
            Picture::Signal(signal) => {
                let bars = match signal {
                    Signal::Off => 0,
                    Signal::Bars(bars) => bars,
                };
                let part = self.size / 16.0;
                for bar in 0..4_u8 {
                    let (x, height) = (f32::from(bar) * 4.0, 4.0 + 3.0 * f32::from(bar));
                    let color = if bar < bars {
                        color
                    } else {
                        color.scale_alpha(0.25)
                    };
                    let bar = area(
                        bounds.x + x * part,
                        bounds.y + (15.0 - height) * part,
                        3.0 * part,
                        height * part,
                    );
                    fill(renderer, bar, color);
                }
                if signal == Signal::Off {
                    let red = theme.extended_palette().danger.base.color;
                    cross(renderer, bounds, red);
                }
            }
            Picture::Proxy => {
                outline(renderer, bounds, color);
                // The letter P.
                let part = self.size / 16.0;
                for (x, y, width, height) in [
                    (5.0, 3.0, 2.0, 10.0),
                    (7.0, 3.0, 4.0, 2.0),
                    (7.0, 7.0, 4.0, 2.0),
                    (10.0, 4.0, 2.0, 4.0),
                ] {
                    let place = area(
                        bounds.x + x * part,
                        bounds.y + y * part,
                        width * part,
                        height * part,
                    );
                    fill(renderer, place, color);
                }
            }
            Picture::UpToDate => {
                let sign = <Renderer as Text>::CHECKMARK_ICON;
                icon(renderer, sign, self.size * 0.8, bounds, color);
            }
            Picture::Turning(dot) => {
                let (middle, radius) = (bounds.center(), self.size * 0.36);
                for at in 0..8_u8 {
                    let angle = f32::from(at) * std::f32::consts::FRAC_PI_4;
                    let (sin, cos) = angle.sin_cos();
                    let age = f32::from(dot.wrapping_sub(at) % 8);
                    let color = color.scale_alpha(1.0 - age * 0.11);
                    let place = area(
                        middle.x + radius * sin - 1.0,
                        middle.y - radius * cos - 1.0,
                        2.0,
                        2.0,
                    );
                    fill(renderer, place, color);
                }
            }
            Picture::Prompt => {
                let sign = <Renderer as Text>::SCROLL_RIGHT_ICON;
                icon(renderer, sign, self.size * 0.7, bounds, color);
            }
            Picture::Cross => cross(renderer, bounds.shrink(self.size * 0.2), color),
        }
    }
}

/// Crosses something out, in steps of a pixel.
fn cross(renderer: &mut Renderer, bounds: Rectangle, color: Color) {
    let steps = bounds.width.max(0.0) as u16;
    for step in 0..steps {
        let step = f32::from(step);
        for x in [bounds.x + step, bounds.x + bounds.width - 1.0 - step] {
            fill(renderer, area(x, bounds.y + step, 1.5, 1.5), color);
        }
    }
}

impl<'a, Message: 'a> From<Icon> for Element<'a, Message> {
    fn from(icon: Icon) -> Element<'a, Message> {
        Element::new(icon)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::Screen;

    #[test]
    fn each_picture_is_another_one() {
        let size = Size::new(20.0, 20.0);
        let view = |picture: &Picture| Icon::new(*picture).into();
        let mut screen = Screen::new(size, Picture::Proxy, view, |_, ()| {});
        let mut seen = Vec::new();
        for picture in [
            Picture::Signal(Signal::Off),
            Picture::Signal(Signal::Bars(0)),
            Picture::Signal(Signal::Bars(1)),
            Picture::Signal(Signal::Bars(4)),
            Picture::Proxy,
            Picture::UpToDate,
            Picture::Turning(0),
            Picture::Turning(3),
            Picture::Prompt,
            Picture::Cross,
        ] {
            screen.state = picture;
            let painted = screen.paint();
            assert!(!seen.contains(&painted), "{picture:?}");
            seen.push(painted);
        }
        // The dot that was the darkest comes round again.
        screen.state = Picture::Turning(8);
        assert_eq!(screen.paint(), seen[6]);
    }
}
