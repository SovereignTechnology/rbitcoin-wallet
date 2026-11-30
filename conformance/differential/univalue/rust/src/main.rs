// UniValue differential, Rust side: the same records as driver.cpp. Not part of the repository.
use std::io::{BufRead, BufWriter, Write};

use rbw_json::{JsonInt, Value};

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn int<T: JsonInt + ToString>(v: &Value) -> String {
    v.get_int::<T>()
        .map_or_else(|_| "E".to_owned(), |x| x.to_string())
}

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let file = std::io::BufReader::new(std::fs::File::open(path).unwrap());
    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for line in file.lines() {
        let line = line.unwrap();
        let kind = line.as_bytes()[0];
        let arg = line.get(2..).unwrap_or("");
        let mut o = line.clone();
        match kind {
            b'D' => match Value::read(unhex(arg)) {
                Err(_) => o.push_str(" F"),
                Ok(v) => {
                    let mut p41 = Vec::new();
                    v.write_pretty_into(4, 1, &mut p41);
                    let mut p14 = Vec::new();
                    v.write_pretty_into(1, 4, &mut p14);
                    o.push_str(&format!(
                        " P {} {} {} {}",
                        hex(&v.write()),
                        hex(&v.write_pretty(2)),
                        hex(&p41),
                        hex(&p14)
                    ));
                }
            },
            b'N' => {
                let s = String::from_utf8(unhex(arg)).unwrap();
                match Value::num_str(&s) {
                    None => o.push_str(" X"),
                    Some(v) => {
                        let real = v
                            .get_real()
                            .map_or_else(|_| "E".to_owned(), |d| format!("{:016x}", d.to_bits()));
                        o.push_str(&format!(
                            " V {} I {} {} {} {} {} {} {} {} R {}",
                            hex(v.val_bytes()),
                            int::<i8>(&v),
                            int::<i16>(&v),
                            int::<i32>(&v),
                            int::<i64>(&v),
                            int::<u8>(&v),
                            int::<u16>(&v),
                            int::<u32>(&v),
                            int::<u64>(&v),
                            real
                        ));
                    }
                }
            }
            b'F' => {
                let bits = u64::from_str_radix(arg, 16).unwrap();
                match Value::float(f64::from_bits(bits)) {
                    Some(v) => o.push_str(&format!(" {}", v.val_str().unwrap())),
                    None => o.push_str(" X"),
                }
            }
            b'S' => o.push_str(&format!(" {}", hex(&Value::str(unhex(arg)).write()))),
            _ => {}
        }
        writeln!(out, "{o}").unwrap();
    }
}
