//! Manifest value access and compact transport encoding for repeated list values.
use crate::pyjson::PyVal;

// Only the injective host codec can produce this unescaped key.
pub(super) const REPEAT: &str = "\u{f0800}\0repeat";
pub(super) fn repeated(value: &PyVal) -> Option<(usize, &PyVal)> {
    let values = value.as_dict()?;
    if values.len() != 1 || values[0].0 != REPEAT {
        return None;
    }
    let pair = values[0].1.as_list()?;
    let [PyVal::Int(count), item] = pair else {
        return None;
    };
    let count = count.parse::<usize>().ok()?;
    (count > 1).then_some((count, item))
}
pub(super) fn list_values(value: &PyVal) -> Option<Box<dyn Iterator<Item = &PyVal> + '_>> {
    if let Some((count, item)) = repeated(value) {
        Some(Box::new(std::iter::repeat_n(item, count)))
    } else {
        value
            .as_list()
            .map(|items| Box::new(items.iter()) as Box<dyn Iterator<Item = &PyVal>>)
    }
}

// A compact representation is a list, not a semantic dictionary.
pub(super) fn mapping(value: &PyVal) -> Option<&[(String, PyVal)]> {
    value.as_dict().filter(|_| repeated(value).is_none())
}

pub(super) fn container(v: &PyVal) -> bool {
    matches!(v, PyVal::Dict(_) | PyVal::List(_))
}
pub(super) fn get<'a>(v: &'a PyVal, key: &str) -> &'a PyVal {
    v.get(key).unwrap_or(&PyVal::Null)
}
pub(super) fn string(v: &str) -> PyVal {
    PyVal::Str(v.to_owned())
}
