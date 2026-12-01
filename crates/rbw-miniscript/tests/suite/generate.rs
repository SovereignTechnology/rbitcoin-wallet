//! Miniscripts of the language's grammar, made from a seed. They have the right basic types (B, V, K and W) more often than
//! not; whether one is valid is for the parser to say.

use rbw_coreutil::hex_str;
use rbw_miniscript::MiniscriptContext;

use crate::rng::Rng;
use crate::support::{Challenge, DATA};

/// The generator. Each key and hash is one of Core's test data.
pub struct Generator<'a> {
    pub rng: &'a mut Rng,
    pub kind: MiniscriptContext,
    /// The number of different keys.
    pub keys: usize,
}

impl Generator<'_> {
    /// An expression of type B.
    pub fn base(&mut self, depth: usize) -> String {
        if depth == 0 {
            return self.leaf();
        }
        let depth = depth - 1;
        match self.rng.below(19) {
            0 => self.leaf(),
            1 => format!(
                "andor({},{},{})",
                self.base(depth),
                self.base(depth),
                self.base(depth)
            ),
            2 => format!("and_v({},{})", self.verify(depth), self.base(depth)),
            3 => format!("and_b({},{})", self.base(depth), self.wrapped(depth)),
            4 => format!("or_b({},{})", self.base(depth), self.wrapped(depth)),
            5 => format!("or_d({},{})", self.base(depth), self.base(depth)),
            6 => format!("or_i({},{})", self.base(depth), self.base(depth)),
            7 => format!("and_n({},{})", self.base(depth), self.base(depth)),
            8..=10 => {
                let count = 1 + self.rng.below(4);
                let mut text = format!("thresh({},{}", 1 + self.rng.below(count), self.base(depth));
                for _ in 1..count {
                    text += &format!(",{}", self.wrapped(depth));
                }
                text + ")"
            }
            11 => wrap('d', self.verify(depth)),
            12 => wrap('j', self.base(depth)),
            13 => wrap('n', self.base(depth)),
            14 => wrap('l', self.base(depth)),
            15 => wrap('u', self.base(depth)),
            16 => wrap('t', self.verify(depth)),
            _ => wrap('c', self.key_expression(depth)),
        }
    }

    /// An expression of type V.
    fn verify(&mut self, depth: usize) -> String {
        if depth == 0 || self.rng.one_in(2) {
            return wrap('v', self.base(depth.saturating_sub(1)));
        }
        let depth = depth - 1;
        match self.rng.below(4) {
            0 => format!("and_v({},{})", self.verify(depth), self.verify(depth)),
            1 => format!("or_c({},{})", self.base(depth), self.verify(depth)),
            2 => format!("or_i({},{})", self.verify(depth), self.verify(depth)),
            _ => format!(
                "andor({},{},{})",
                self.base(depth),
                self.verify(depth),
                self.verify(depth)
            ),
        }
    }

    /// An expression of type K.
    fn key_expression(&mut self, depth: usize) -> String {
        if depth == 0 || self.rng.one_in(2) {
            let name = *self.rng.pick(&["pk_k", "pk_h"]);
            return format!("{name}({})", self.key());
        }
        let depth = depth - 1;
        match self.rng.below(3) {
            0 => format!(
                "and_v({},{})",
                self.verify(depth),
                self.key_expression(depth)
            ),
            1 => format!(
                "or_i({},{})",
                self.key_expression(depth),
                self.key_expression(depth)
            ),
            _ => format!(
                "andor({},{},{})",
                self.base(depth),
                self.key_expression(depth),
                self.key_expression(depth)
            ),
        }
    }

    /// An expression of type W.
    fn wrapped(&mut self, depth: usize) -> String {
        let letter = *self.rng.pick(&['a', 's']);
        wrap(letter, self.base(depth))
    }

    fn leaf(&mut self) -> String {
        match self.rng.below(15) {
            0 => "0".to_owned(),
            1 => "1".to_owned(),
            2 => format!("older({})", self.older()),
            3 => format!("after({})", self.after()),
            4 => self.hash("sha256", Challenge::Sha256),
            5 => self.hash("hash256", Challenge::Hash256),
            6 => self.hash("ripemd160", Challenge::Ripemd160),
            7 => self.hash("hash160", Challenge::Hash160),
            8 => format!("pkh({})", self.key()),
            9..=11 => {
                let count = 1 + self.rng.below(4);
                let threshold = 1 + self.rng.below(count);
                let keys: Vec<String> = (0..count).map(|_| self.key()).collect();
                let name = match self.kind {
                    MiniscriptContext::P2wsh => "multi",
                    MiniscriptContext::Tapscript => "multi_a",
                };
                format!("{name}({threshold},{})", keys.join(","))
            }
            _ => format!("pk({})", self.key()),
        }
    }

    fn older(&mut self) -> u32 {
        *self.rng.pick(&[
            1,
            2,
            16,
            17,
            127,
            128,
            144,
            65_535,
            1 << 22,
            (1 << 22) + 7,
            0x7fff_ffff,
        ])
    }

    fn after(&mut self) -> u32 {
        *self.rng.pick(&[
            1,
            16,
            17,
            800_000,
            499_999_999,
            500_000_000,
            1_700_000_000,
            0x7fff_ffff,
        ])
    }

    fn hash(&mut self, name: &str, challenge: Challenge) -> String {
        format!(
            "{name}({})",
            hex_str(self.rng.pick(&DATA.hashes[&challenge]))
        )
    }

    fn key(&mut self) -> String {
        let key = &DATA.pub_keys[self.rng.below(self.keys)];
        match self.kind {
            MiniscriptContext::P2wsh => hex_str(key.as_bytes()),
            // As it is read back.
            MiniscriptContext::Tapscript => format!("02{}", hex_str(&key.as_bytes()[1..])),
        }
    }
}

/// An expression in one more wrapper. One colon is after all of them.
fn wrap(letter: char, text: String) -> String {
    let wrapped = text
        .split_once(':')
        .is_some_and(|(letters, _)| letters.bytes().all(|byte| byte.is_ascii_lowercase()));
    if wrapped {
        format!("{letter}{text}")
    } else {
        format!("{letter}:{text}")
    }
}
