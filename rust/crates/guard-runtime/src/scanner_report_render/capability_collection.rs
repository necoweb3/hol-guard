//! Bound and digest already normalized public capability names.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub(super) fn project(request: &Value) -> Option<Value> {
    let mut unique = BTreeSet::new();
    for row in request["values"].as_array()? {
        let points = row
            .as_array()?
            .iter()
            .map(|value| {
                let point = u32::try_from(value.as_u64()?).ok()?;
                (point <= 0x10ffff).then_some(point)
            })
            .collect::<Option<Vec<_>>>()?;
        if points.is_empty() {
            continue;
        }
        unique.insert(points);
    }
    match request["kind"].as_str()? {
        "limit" => {
            let prefix = "file_paths:".chars().map(u32::from).collect::<Vec<_>>();
            let mut points = unique.into_iter().collect::<Vec<_>>();
            if points.len() > 512 {
                points
                    .sort_by(|a, b| (a.starts_with(&prefix), a).cmp(&(b.starts_with(&prefix), b)));
                points.truncate(512);
                points.sort_unstable();
            }
            Some(json!(points))
        }
        "digest" => {
            if unique.is_empty() {
                return Some(Value::Null);
            }
            let mut points = Vec::new();
            for row in unique {
                if !points.is_empty() {
                    points.push(u32::from('\n'));
                }
                points.extend(row);
            }
            if let Some(start) = points
                .iter()
                .position(|point| char::from_u32(*point).is_none())
            {
                let end = start
                    + points[start..]
                        .iter()
                        .take_while(|point| char::from_u32(**point).is_none())
                        .count();
                return Some(
                    json!({"error":"invalid_utf8","points":points,"start":start,"end":end}),
                );
            }
            let mut digest = Sha256::new();
            for point in points {
                let c = char::from_u32(point)?;
                let mut buf = [0; 4];
                digest.update(c.encode_utf8(&mut buf).as_bytes());
            }
            Some(json!(format!("{:x}", digest.finalize())))
        }
        _ => None,
    }
}
