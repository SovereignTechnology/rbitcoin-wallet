//! Which rows of a table are chosen (`QAbstractItemView::ExtendedSelection`).
//!
//! A row is known by what stays the same when the table is sorted or read again, not by its place.

use std::collections::BTreeSet;

/// How a click chooses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    /// A click: this row alone.
    Only,
    /// With Ctrl: this row too, or no longer.
    Toggle,
    /// With Shift: every row from the last click to this one.
    Range,
}

/// The chosen rows.
#[derive(Clone, Debug)]
pub struct Selection<K> {
    chosen: BTreeSet<K>,
    /// Where a range starts.
    anchor: Option<K>,
    /// Where the arrow keys go on from.
    current: Option<K>,
}

impl<K> Default for Selection<K> {
    fn default() -> Selection<K> {
        Selection {
            chosen: BTreeSet::new(),
            anchor: None,
            current: None,
        }
    }
}

impl<K: Ord + Clone> Selection<K> {
    /// A row was clicked. `rows` are all of them in the table's order; one that is not there cannot be chosen.
    pub fn pick(&mut self, rows: &[K], row: &K, pick: Pick) {
        let place = |row: &K| rows.iter().position(|other| other == row);
        let Some(to) = place(row) else { return };
        let from = self.anchor.as_ref().and_then(place);
        self.current = Some(row.clone());
        match (pick, from) {
            (Pick::Range, Some(from)) => {
                let range = rows.get(from.min(to)..=from.max(to));
                self.chosen = range.unwrap_or_default().iter().cloned().collect();
                return;
            }
            (Pick::Toggle, _) => {
                if !self.chosen.remove(row) {
                    self.chosen.insert(row.clone());
                }
            }
            (Pick::Only | Pick::Range, _) => self.chosen = BTreeSet::from([row.clone()]),
        }
        self.anchor = Some(row.clone());
    }

    /// An arrow key was pressed, or one that goes further: `by` rows down, or up when it is negative. With Shift the
    /// rows in between are chosen too. Says which row is to be brought into view.
    pub fn step(&mut self, rows: &[K], by: isize, extend: bool) -> Option<usize> {
        let last = rows.len().checked_sub(1)?;
        let current = self.current.as_ref();
        let to = match current.and_then(|row| rows.iter().position(|other| other == row)) {
            Some(at) => at.saturating_add_signed(by).min(last),
            None if by < 0 => last,
            None => 0,
        };
        let pick = if extend { Pick::Range } else { Pick::Only };
        self.pick(rows, rows.get(to)?, pick);
        Some(to)
    }

    /// Ctrl+A.
    pub fn all(&mut self, rows: &[K]) {
        self.chosen = rows.iter().cloned().collect();
    }

    /// The table was read again: a row that is gone is not chosen any more.
    pub fn keep(&mut self, rows: &[K]) {
        let rows: BTreeSet<&K> = rows.iter().collect();
        self.chosen.retain(|row| rows.contains(row));
        self.anchor = self.anchor.take().filter(|row| rows.contains(row));
        self.current = self.current.take().filter(|row| rows.contains(row));
    }

    /// Nothing is chosen any more.
    pub fn clear(&mut self) {
        *self = Selection::default();
    }

    /// Whether a row is chosen.
    #[must_use]
    pub fn contains(&self, row: &K) -> bool {
        self.chosen.contains(row)
    }

    /// The row where the arrow keys go on from.
    #[must_use]
    pub fn current(&self) -> Option<&K> {
        self.current.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROWS: [i32; 5] = [40, 30, 20, 10, 5];

    fn chosen(selection: &Selection<i32>) -> Vec<i32> {
        ROWS.into_iter()
            .filter(|row| selection.contains(row))
            .collect()
    }

    #[test]
    fn clicks_choose_as_in_a_list_of_files() {
        let mut selection = Selection::default();
        for (row, pick, now) in [
            (30, Pick::Only, vec![30]),
            (20, Pick::Only, vec![20]),
            // From the last click to here, in the table's order.
            (40, Pick::Range, vec![40, 30, 20]),
            // From the same row again, to the other side.
            (5, Pick::Range, vec![20, 10, 5]),
            (10, Pick::Toggle, vec![20, 5]),
            (40, Pick::Toggle, vec![40, 20, 5]),
            (30, Pick::Range, vec![40, 30]),
            // One that is not there.
            (31, Pick::Only, vec![40, 30]),
        ] {
            selection.pick(&ROWS, &row, pick);
            assert_eq!(chosen(&selection), now, "{row} {pick:?}");
        }
        selection.clear();
        assert_eq!(chosen(&selection), []);
        // Nothing was clicked before.
        selection.pick(&ROWS, &10, Pick::Range);
        assert_eq!(chosen(&selection), [10]);
    }

    #[test]
    fn the_keys_go_on_from_the_last_row() {
        let mut selection = Selection::default();
        assert_eq!(selection.step(&[], 1, false), None);
        for (by, extend, at, now) in [
            (1, false, 0, vec![40]),
            (1, false, 1, vec![30]),
            (2, true, 3, vec![30, 20, 10]),
            (-1, true, 2, vec![30, 20]),
            // Up from where it is, not from where the range began.
            (-1, false, 1, vec![30]),
            (isize::MAX, false, 4, vec![5]),
            (isize::MIN, true, 0, vec![40, 30, 20, 10, 5]),
        ] {
            assert_eq!(selection.step(&ROWS, by, extend), Some(at), "{by}");
            assert_eq!(chosen(&selection), now, "{by}");
            assert_eq!(selection.current(), ROWS.get(at), "{by}");
        }
        selection.clear();
        assert_eq!(selection.current(), None);
        assert_eq!(selection.step(&ROWS, -1, false), Some(4));
        selection.all(&ROWS);
        assert_eq!(chosen(&selection), ROWS);
    }

    #[test]
    fn a_row_that_is_gone_is_forgotten() {
        let mut selection = Selection::default();
        selection.pick(&ROWS, &30, Pick::Only);
        selection.pick(&ROWS, &10, Pick::Range);
        // The same rows in another order.
        selection.keep(&[5, 10, 20, 30, 40]);
        assert_eq!(chosen(&selection), [30, 20, 10]);
        assert_eq!(selection.current(), Some(&10));
        selection.keep(&[40, 20, 10]);
        assert_eq!(chosen(&selection), [20, 10]);
        assert_eq!(selection.current(), Some(&10));
        selection.keep(&[40, 20]);
        assert_eq!(selection.current(), None);
        // The row a range started from is gone.
        selection.pick(&[40, 20, 10], &40, Pick::Range);
        assert_eq!(chosen(&selection), [40]);
    }
}
