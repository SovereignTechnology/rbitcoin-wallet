//! The Network Traffic tab (`core:src/qt/trafficgraphwidget.cpp`).
//!
//! Qt counts the bytes 800 times in the graph's range, which is every 375 ms for five minutes. Over RPC it is every
//! two seconds at the most (`spec/08-gui.md` GU-501), so a short range has fewer samples and its curve fewer corners.

use std::collections::VecDeque;
use std::ops::RangeInclusive;
use std::time::Duration;

use crate::format;
use crate::rpc::Totals;
use crate::text::Tr;
use crate::texts::traffic;

/// The places of the slider (`core:src/qt/forms/debugwindow.ui:666-682`); each stands for five minutes more.
pub const SLIDER: RangeInclusive<u16> = 1..=288;
/// `DESIRED_SAMPLES` (`core:src/qt/trafficgraphwidget.cpp:17`).
const SAMPLES: u64 = 800;
/// GU-501.
const SHORTEST: u64 = 2_000;

/// Kilobytes a second, in and out.
type Rates = (f32, f32);

/// The graph.
#[derive(Clone, Debug)]
pub struct Traffic {
    slider: u16,
    /// The newest first.
    samples: VecDeque<Rates>,
    last: Option<Totals>,
}

impl Default for Traffic {
    fn default() -> Traffic {
        Traffic {
            slider: 6,
            samples: VecDeque::new(),
            last: None,
        }
    }
}

/// One line across the graph.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Line {
    /// Where, from 0 at the bottom to 1 at the top.
    pub height: f32,
    /// One of the lines between the lines, which are darker.
    pub fine: bool,
}

/// What to draw.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Graph {
    /// The lines across.
    pub lines: Vec<Line>,
    /// What stands above a line, and at which height.
    pub labels: Vec<(f32, String)>,
    /// The corners of the curve of what came in: from 1 at the right, now, to 0 at the left; heights as above.
    pub received: Vec<(f32, f32)>,
    /// The curve of what went out.
    pub sent: Vec<(f32, f32)>,
}

impl Traffic {
    /// Where the slider stands.
    #[must_use]
    pub fn slider(&self) -> u16 {
        self.slider
    }

    /// The slider was moved. The graph starts anew, as in Qt.
    pub fn set_slider(&mut self, slider: u16) {
        self.slider = slider.clamp(*SLIDER.start(), *SLIDER.end());
        self.reset();
    }

    /// The range as text.
    #[must_use]
    pub fn range(&self, tr: &Tr) -> String {
        format::duration(tr, i64::from(self.slider) * 5 * 60)
    }

    /// `&Reset`.
    pub fn reset(&mut self) {
        self.samples.clear();
        self.last = None;
    }

    fn range_millis(&self) -> u64 {
        u64::from(self.slider) * 5 * 60 * 1000
    }

    /// How long to wait between two calls of `getnettotals`.
    #[must_use]
    pub fn interval(&self) -> Duration {
        Duration::from_millis((self.range_millis() / SAMPLES).max(SHORTEST))
    }

    fn capacity(&self) -> usize {
        let samples = self.range_millis() / self.interval().as_millis() as u64;
        samples as usize
    }

    /// Takes a reply to `getnettotals`.
    pub fn add(&mut self, totals: Totals) {
        let Some(last) = self.last.replace(totals) else {
            return;
        };
        let millis = totals.at.saturating_sub(last.at);
        if millis <= 0 {
            // The clock was turned back.
            return;
        }
        // A node that was started again counts from nothing.
        let rate =
            |now: u64, last: u64| now.checked_sub(last).unwrap_or(now) as f32 / millis as f32;
        let rates = (
            rate(totals.received, last.received),
            rate(totals.sent, last.sent),
        );
        // After a gap, in which the endpoint did not answer, the mean rate stands for all of it.
        let interval = self.interval().as_millis() as i64;
        let count = (millis.saturating_add(interval / 2) / interval).max(1);
        let capacity = self.capacity();
        for _ in 0..usize::try_from(count).unwrap_or(capacity).min(capacity) {
            self.samples.push_front(rates);
        }
        self.samples.truncate(capacity);
    }

    /// What to draw (`core:src/qt/trafficgraphwidget.cpp:57-146`): nothing before there was any traffic.
    #[must_use]
    pub fn graph(&self, tr: &Tr) -> Graph {
        let highest = self
            .samples
            .iter()
            .fold(0.0_f32, |highest, (received, sent)| {
                highest.max(*received).max(*sent)
            });
        if highest <= 0.0 {
            return Graph::default();
        }
        // The power of ten below the highest rate, and the one below that where three lines or fewer fit.
        let power = highest.log10().floor() as i32;
        let coarse = 10.0_f32.powi(power);
        let few = highest / coarse <= 3.0;
        let mut graph = Graph::default();
        let mut lines = |power: i32, fine: bool| {
            let step = 10.0_f32.powi(power);
            graph.labels.push((step / highest, label(tr, power)));
            for count in 1_u8..=30 {
                let height = f32::from(count) * step / highest;
                if height >= 1.0 {
                    break;
                }
                // Every tenth fine line lies on a coarse one.
                if !fine || count % 10 != 0 {
                    graph.lines.push(Line { height, fine });
                }
            }
        };
        lines(power, false);
        if few {
            lines(power - 1, true);
        }
        let capacity = self.capacity().max(1) as f32;
        let place = |at: usize| 1.0 - at as f32 / capacity;
        for (at, (received, sent)) in self.samples.iter().enumerate() {
            graph.received.push((place(at), received / highest));
            graph.sent.push((place(at), sent / highest));
        }
        graph
    }
}

/// `10^power kB/s`, with the number as C writes it with `%g`.
fn label(tr: &Tr, power: i32) -> String {
    let number = match power {
        6.. => format!("1e+{power:02}"),
        0..=5 => 10_u32.pow(power.unsigned_abs()).to_string(),
        -4..=-1 => format!("{:.*}", power.unsigned_abs() as usize, 10.0_f64.powi(power)),
        _ => format!("1e-{:02}", power.unsigned_abs()),
    };
    format!("{number} {}", tr.text(&traffic::KILOBYTES_PER_SECOND))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: Tr = Tr::english();

    fn totals(received: u64, sent: u64, at: i64) -> Totals {
        Totals { received, sent, at }
    }

    fn labels(graph: &Graph) -> Vec<&str> {
        graph.labels.iter().map(|(_, text)| text.as_str()).collect()
    }

    #[test]
    fn the_range_is_five_minutes_a_place() {
        let mut traffic = Traffic::default();
        for (slider, range, millis, samples) in [
            // Half an hour, which Qt starts with, has all of Qt's samples.
            (6, "30 m", 2_250, 800),
            // Below that a sample every two seconds is what there is.
            (1, "5 m", 2_000, 150),
            (5, "25 m", 2_000, 750),
            (288, "1 d", 108_000, 800),
        ] {
            traffic.set_slider(slider);
            assert_eq!(traffic.range(&EN), range);
            assert_eq!(traffic.interval(), Duration::from_millis(millis), "{range}");
            assert_eq!(traffic.capacity(), samples, "{range}");
        }
        traffic.set_slider(0);
        assert_eq!(traffic.slider(), 1);
        traffic.set_slider(u16::MAX);
        assert_eq!(traffic.slider(), 288);
        assert_eq!(Traffic::default().slider(), 6);
    }

    #[test]
    fn bytes_become_rates() {
        let mut traffic = Traffic::default();
        assert_eq!(traffic.graph(&EN), Graph::default());
        traffic.add(totals(1_000_000, 500, 10_000));
        // Nothing to compare it with yet.
        assert_eq!(traffic.graph(&EN), Graph::default());
        traffic.add(totals(1_009_000, 4_550, 12_250));
        assert_eq!(traffic.samples, [(4.0, 1.8)]);
        // The newest comes first, and the highest one is the top.
        traffic.add(totals(1_013_500, 4_550, 14_500));
        let graph = traffic.graph(&EN);
        assert_eq!(graph.received, [(1.0, 0.5), (0.998_75, 1.0)]);
        assert_eq!(graph.sent, [(1.0, 0.0), (0.998_75, 0.45)]);
        assert_eq!(labels(&graph), ["1 kB/s"]);
        assert_eq!(
            graph.lines,
            [0.25, 0.5, 0.75].map(|height| Line {
                height,
                fine: false
            })
        );
        traffic.reset();
        assert_eq!(traffic.graph(&EN), Graph::default());
    }

    #[test]
    fn a_gap_and_a_new_start_do_not_bend_the_graph() {
        let mut traffic = Traffic::default();
        traffic.set_slider(1);
        traffic.add(totals(0, 0, 0));
        traffic.add(totals(20_000, 0, 10_000));
        assert_eq!(traffic.samples, [(2.0, 0.0); 5]);
        // The node was started again.
        traffic.add(totals(4_000, 2_000, 12_000));
        assert_eq!(traffic.samples.front(), Some(&(2.0, 1.0)));
        assert_eq!(traffic.samples.len(), 6);
        // The clock was turned back: nothing can be said about that time.
        traffic.add(totals(9_000, 2_000, 11_000));
        assert_eq!(traffic.samples.len(), 6);
        traffic.add(totals(9_000, 4_000, 13_000));
        assert_eq!(traffic.samples.front(), Some(&(0.0, 1.0)));
        // A day without an answer fills the graph and no more.
        traffic.add(totals(9_000, 9_000, 86_400_000));
        assert_eq!(traffic.samples.len(), 150);
        traffic.add(totals(u64::MAX, u64::MAX, i64::MAX));
        assert_eq!(traffic.samples.len(), 150);
    }

    #[test]
    fn few_lines_get_finer_ones_between_them() {
        let mut traffic = Traffic::default();
        traffic.add(totals(0, 0, 0));
        traffic.add(totals(25 * 2_250, 0, 2_250));
        let graph = traffic.graph(&EN);
        assert_eq!(labels(&graph), ["10 kB/s", "1 kB/s"]);
        let coarse = graph.lines.iter().filter(|line| !line.fine).count();
        assert_eq!((coarse, graph.lines.len()), (2, 2 + 22));
    }

    #[test]
    fn labels_are_written_as_c_writes_them() {
        for (power, text) in [
            (7, "1e+07 kB/s"),
            (6, "1e+06 kB/s"),
            (5, "100000 kB/s"),
            (0, "1 kB/s"),
            (-1, "0.1 kB/s"),
            (-4, "0.0001 kB/s"),
            (-5, "1e-05 kB/s"),
        ] {
            assert_eq!(label(&EN, power), text);
        }
    }
}
