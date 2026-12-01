//! The state of `OP_IF`, `OP_NOTIF`, `OP_ELSE` and `OP_ENDIF`: `ConditionStack` (`core:src/script/interpreter.cpp:283-328`).

/// A stack of booleans. Nothing but its size and the position of its first false is kept, because nothing else can be
/// seen from outside.
#[derive(Debug, Default)]
pub(crate) struct ConditionStack {
    size: usize,
    first_false: Option<usize>,
}

impl ConditionStack {
    /// Whether there are no conditions.
    pub(crate) fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Whether every condition is true: whether opcodes are executed.
    pub(crate) fn all_true(&self) -> bool {
        self.first_false.is_none()
    }

    /// `OP_IF`, `OP_NOTIF`.
    pub(crate) fn push(&mut self, value: bool) {
        if self.first_false.is_none() && !value {
            self.first_false = Some(self.size);
        }
        self.size = self.size.saturating_add(1);
    }

    /// `OP_ENDIF`. False, where Core asserts, for an empty stack.
    #[must_use]
    pub(crate) fn pop(&mut self) -> bool {
        let Some(size) = self.size.checked_sub(1) else {
            return false;
        };
        self.size = size;
        if self.first_false == Some(size) {
            self.first_false = None;
        }
        true
    }

    /// `OP_ELSE`. False, where Core asserts, for an empty stack.
    #[must_use]
    pub(crate) fn toggle(&mut self) -> bool {
        let Some(top) = self.size.checked_sub(1) else {
            return false;
        };
        match self.first_false {
            None => self.first_false = Some(top),
            Some(position) if position == top => self.first_false = None,
            // A false below the top: what is on the top cannot be seen.
            Some(_) => {}
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against the stack it stands for: every sequence of 8 operations.
    #[test]
    fn is_a_stack_of_booleans() {
        for sequence in 0..4u32.pow(8) {
            let mut conditions = ConditionStack::default();
            let mut model: Vec<bool> = Vec::new();
            let mut rest = sequence;
            for _ in 0..8 {
                match rest % 4 {
                    0 => {
                        conditions.push(false);
                        model.push(false);
                    }
                    1 => {
                        conditions.push(true);
                        model.push(true);
                    }
                    2 => assert_eq!(conditions.pop(), model.pop().is_some()),
                    _ => {
                        let toggled = model.last_mut().map(|top| *top = !*top);
                        assert_eq!(conditions.toggle(), toggled.is_some());
                    }
                }
                rest /= 4;
                assert_eq!(conditions.is_empty(), model.is_empty());
                assert_eq!(conditions.all_true(), model.iter().all(|value| *value));
            }
        }
    }
}
