//! The text form of BIP32 paths: `core:src/util/bip32.cpp`.

use rbw_coreutil::to_integral;

use crate::bip32::HARDENED_FLAG;

/// One element of a path: `KeyPathElement` (`core:src/util/bip32.h:19-26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyPathElement {
    /// The number, without the hardened bit.
    pub index: u32,
    /// Whether it ended in `'` or `h`.
    pub is_hardened: bool,
}

impl KeyPathElement {
    /// `ChildNumber` (`core:src/util/bip32.h:25`).
    pub fn child_number(self) -> u32 {
        if self.is_hardened {
            self.index | HARDENED_FLAG
        } else {
            self.index
        }
    }
}

/// `ParseKeyPathElement` (`core:src/util/bip32.cpp:17-39`): a number below 2^31 and perhaps one `'` or `h`. The error is
/// Core's text, which quotes the element.
pub fn parse_key_path_element(element: &str) -> Result<KeyPathElement, String> {
    if element.is_empty() {
        return Err(format!("Key path value '{element}' is not valid"));
    }
    let (digits, is_hardened) = match element.strip_suffix(['\'', 'h']) {
        Some(digits) => (digits, true),
        None => (element, false),
    };
    let Some(index) = to_integral::<u32>(digits) else {
        return Err(format!("Key path value '{element}' is not a valid uint32"));
    };
    if index >= HARDENED_FLAG {
        return Err(format!("Key path value {index} is out of range"));
    }
    Ok(KeyPathElement { index, is_hardened })
}

/// `ParseHDKeypath` (`core:src/util/bip32.cpp:41-60`): elements between slashes, with a leading `m` or without. An empty
/// text is an empty path, and one slash at the end is ignored. The loop's second `getline`, with `h` as the delimiter,
/// can only be reached when the first has failed, and then fails too.
pub fn parse_hd_keypath(text: &str) -> Option<Vec<u32>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    let text = text.strip_suffix('/').unwrap_or(text);
    let mut out = Vec::new();
    for (position, item) in text.split('/').enumerate() {
        if item == "m" {
            if position == 0 {
                continue;
            }
            return None;
        }
        out.push(parse_key_path_element(item).ok()?.child_number());
    }
    Some(out)
}

/// `FormatHDKeypath` (`core:src/util/bip32.cpp:62-70`): `/` and the number for each element, with `h` or `'` after a
/// hardened one.
pub fn format_hd_keypath(path: &[u32], apostrophe: bool) -> String {
    let mut out = String::new();
    for &child in path {
        out.push('/');
        out.push_str(&(child & !HARDENED_FLAG).to_string());
        if child & HARDENED_FLAG != 0 {
            out.push(if apostrophe { '\'' } else { 'h' });
        }
    }
    out
}

/// `WriteHDKeypath` (`core:src/util/bip32.cpp:72-75`): [`format_hd_keypath`] after an `m`.
pub fn write_hd_keypath(path: &[u32], apostrophe: bool) -> String {
    format!("m{}", format_hd_keypath(path, apostrophe))
}

/// `HasHardenedDerivation` (`core:src/util/bip32.cpp:77-82`).
pub fn has_hardened_derivation(path: &[u32]) -> bool {
    path.iter().any(|child| child & HARDENED_FLAG != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn element_texts() {
        for (element, text) in [
            ("", "Key path value '' is not valid"),
            ("'", "Key path value ''' is not a valid uint32"),
            ("h", "Key path value 'h' is not a valid uint32"),
            ("1hh", "Key path value '1hh' is not a valid uint32"),
            ("-1", "Key path value '-1' is not a valid uint32"),
            ("+1", "Key path value '+1' is not a valid uint32"),
            ("1 ", "Key path value '1 ' is not a valid uint32"),
            (
                "4294967296",
                "Key path value '4294967296' is not a valid uint32",
            ),
            ("2147483648", "Key path value 2147483648 is out of range"),
            ("4294967295h", "Key path value 4294967295 is out of range"),
        ] {
            assert_eq!(parse_key_path_element(element), Err(text.to_owned()));
        }
        assert_eq!(
            parse_key_path_element("2147483647h").map(KeyPathElement::child_number),
            Ok(0xffff_ffff)
        );
        assert_eq!(
            parse_key_path_element("007").map(KeyPathElement::child_number),
            Ok(7)
        );
    }

    #[test]
    fn formats() {
        let path = [
            0,
            1,
            HARDENED_FLAG,
            HARDENED_FLAG | 84,
            0x7fff_ffff,
            0xffff_ffff,
        ];
        assert_eq!(
            write_hd_keypath(&path, false),
            "m/0/1/0h/84h/2147483647/2147483647h"
        );
        assert_eq!(
            write_hd_keypath(&path, true),
            "m/0/1/0'/84'/2147483647/2147483647'"
        );
        assert_eq!(
            parse_hd_keypath(&write_hd_keypath(&path, true)).as_deref(),
            Some(&path[..])
        );
        assert_eq!(write_hd_keypath(&[], true), "m");
        assert_eq!(format_hd_keypath(&[], true), "");
    }
}
