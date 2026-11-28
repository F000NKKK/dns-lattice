//! Shared DNSSEC type-bitmap validation and lookup.

pub(super) fn valid(data: &[u8], allow_empty: bool) -> bool {
    if data.is_empty() {
        return allow_empty;
    }
    let mut offset = 0;
    let mut previous = None;
    while offset < data.len() {
        let Some((&window, rest)) = data.get(offset..).and_then(|s| s.split_first()) else {
            return false;
        };
        let Some(&length) = rest.first() else {
            return false;
        };
        let length = usize::from(length);
        if !(1..=32).contains(&length) || previous.is_some_and(|last| window <= last) {
            return false;
        }
        let Some(bytes) = data.get(offset + 2..offset + 2 + length) else {
            return false;
        };
        if bytes.last() == Some(&0) {
            return false;
        }
        previous = Some(window);
        offset += 2 + length;
    }
    true
}

pub(super) fn contains(data: &[u8], rtype: u16) -> bool {
    let target = (rtype >> 8) as u8;
    let low = usize::from(rtype & 255);
    let mut offset = 0;
    while offset < data.len() {
        let window = data[offset];
        let length = usize::from(data[offset + 1]);
        if window == target {
            return data[offset + 2..offset + 2 + length]
                .get(low / 8)
                .is_some_and(|byte| byte & (0x80 >> (low % 8)) != 0);
        }
        if window > target {
            return false;
        }
        offset += 2 + length;
    }
    false
}
