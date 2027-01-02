use serde_json::Value;
use sha2::{Digest, Sha256};
fn string(s: &str, out: &mut String) {
    let mut bytes = Vec::new();
    crate::runtime_cli::plugin_release_evidence::string(s, &mut bytes);
    out.push_str(&String::from_utf8(bytes).expect("ASCII JSON"));
}
fn float_repr(number: f64) -> String {
    if number == 0.0 {
        return if number.is_sign_negative() {
            "-0.0".into()
        } else {
            "0.0".into()
        };
    }
    let sci = format!("{:e}", number.abs());
    let (mantissa, exponent) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let sign = if number < 0.0 { "-" } else { "" };
    if (-4..16).contains(&exponent) {
        if exponent >= 0 {
            let point = exponent as usize + 1;
            if digits.len() <= point {
                format!("{sign}{digits}{}.0", "0".repeat(point - digits.len()))
            } else {
                format!("{sign}{}.{}", &digits[..point], &digits[point..])
            }
        } else {
            format!("{sign}0.{}{digits}", "0".repeat((-exponent - 1) as usize))
        }
    } else {
        let tail = if digits.len() > 1 {
            format!("{}.{}", &digits[..1], &digits[1..])
        } else {
            digits
        };
        format!(
            "{sign}{tail}e{}{:02}",
            if exponent < 0 { "-" } else { "+" },
            exponent.abs()
        )
    }
}
fn write(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
        Value::Number(v) => {
            if let Some(n) = v.as_i64() {
                out.push_str(&n.to_string())
            } else if let Some(n) = v.as_u64() {
                out.push_str(&n.to_string())
            } else if let Some(n) = v.as_f64() {
                out.push_str(&float_repr(n));
            }
        }
        Value::String(s) => string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',')
                }
                write(v, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            let mut items: Vec<_> = m.iter().collect();
            items.sort_by(|(k, _), (other, _)| {
                crate::pyjson::escaped_code_points(k).cmp(crate::pyjson::escaped_code_points(other))
            });
            for (i, (k, v)) in items.into_iter().enumerate() {
                if i > 0 {
                    out.push(',')
                }
                string(k, out);
                out.push(':');
                write(v, out);
            }
            out.push('}');
        }
    }
}
pub fn canonical(v: &Value) -> String {
    let mut s = String::new();
    write(v, &mut s);
    s
}
pub fn hash(v: &Value) -> String {
    format!("{:x}", Sha256::digest(canonical(v).as_bytes()))
}
