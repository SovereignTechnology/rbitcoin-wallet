//! What the arguments of a console line are: JSON, or text as typed (`core:src/rpc/client.cpp`).

use rbw_json::Value;

#[path = "convert_gen.rs"]
mod table;

/// `ParamFormat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    /// JSON, or the line is wrong.
    Json,
    /// Text.
    Str,
    /// JSON, or text when it is none.
    JsonOrStr,
}

/// `RPCConvertValues` (`core:src/rpc/client.cpp:448-457`).
///
/// # Errors
/// Core's text about an argument that should be JSON and is not.
pub(crate) fn params(method: &[u8], args: &[Vec<u8>]) -> Result<Value, String> {
    let args = args.iter().enumerate();
    let values = args.map(|(at, raw)| match format(method, at) {
        Format::Str => Ok(Value::str(raw.clone())),
        format => Value::read(raw).or_else(|_| match format {
            Format::JsonOrStr => Ok(Value::str(raw.clone())),
            _ => Err(format!(
                "Error parsing JSON: {}",
                String::from_utf8_lossy(raw)
            )),
        }),
    });
    let mut params = Value::array();
    for value in values {
        // An array takes every value.
        let _ = params.push(value?);
    }
    Ok(params)
}

/// The format of the argument at `at`; text where Core's table has no row.
fn format(method: &[u8], at: usize) -> Format {
    table::PARAMS
        .iter()
        .find(|(name, position, _)| name.as_bytes() == method && *position == at)
        .map_or(Format::Str, |(_, _, format)| *format)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn converted(line: &str) -> Result<String, String> {
        let mut words = line.split(' ').map(|word| word.as_bytes().to_vec());
        let method = words.next().expect("a method");
        let args: Vec<Vec<u8>> = words.collect();
        params(&method, &args).map(|value| String::from_utf8(value.write()).expect("UTF-8"))
    }

    #[test]
    fn arguments_are_read_as_cores_table_says() {
        for (line, params) in [
            ("getblockhash 1000", "[1000]"),
            ("getblock 00ab 2", r#"["00ab",2]"#),
            // A number for an argument that is text stays text, and so does an argument Core does not know.
            ("setlabel 12 34", r#"["12","34"]"#),
            ("echo 1 {}", r#"["1","{}"]"#),
            ("echojson 1 {}", "[1,{}]"),
            ("nosuchmethod 1 true", r#"["1","true"]"#),
            ("getblockhash 1 2", r#"[1,"2"]"#),
            // JSON or text: `getblockstats` takes a height or a hash.
            ("getblockstats 1000", "[1000]"),
            ("getblockstats 00ab", r#"["00ab"]"#),
            ("getbalance", "[]"),
        ] {
            assert_eq!(converted(line).as_deref(), Ok(params), "{line}");
        }
    }

    #[test]
    fn an_argument_that_should_be_json_and_is_not_gives_cores_text() {
        for (line, raw) in [
            ("getblockhash x", "x"),
            ("getblockhash True", "True"),
            ("createrawtransaction [ {}", "["),
        ] {
            assert_eq!(converted(line), Err(format!("Error parsing JSON: {raw}")));
        }
        let not_text = params(b"getblockhash", &[vec![0xff]]);
        assert_eq!(
            not_text.err().as_deref(),
            Some("Error parsing JSON: \u{fffd}")
        );
    }
}
