//! Per-recipient deltas for ordered rows on a reliable socket.
//! Filter private fields and audience BEFORE encoding. Drop on failed writes.
use serde::Serialize;
use serde_json::{Value, json};

use std::borrow::Cow;
use std::io::Write;
use std::sync::Arc;

/// Count MessagePack bytes without allocating the serialized string.
struct ByteCount(usize);
impl Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn wire_len(value: &impl Serialize) -> usize {
    let mut n = ByteCount(0);
    match rmp_serde::encode::write_named(&mut n, value) {
        Ok(()) => n.0,
        Err(_) => usize::MAX,
    }
}
/// Immutable shared fields avoid copying unchanged strings and structured
/// metadata into every observer baseline. Authorization remains per recipient.
/// Typed signal and pair-window variants store wire shapes without building a
/// `serde_json::Value` until a changed field must enter a `RowPacket` body.
#[derive(Clone, Debug)]
pub enum Field {
    Owned(Value),
    Shared(Arc<Value>),
    Signal(Option<Box<crate::presence::Signal>>),
    PairWindow(Option<Box<(u64, u64, [f32; 6])>>),
}
/// Share exact serialized vectors across recipients sampling the same source
/// at different times. Eviction only changes allocation, never the value.
#[derive(Clone, Default)]
pub struct RecentVectors<const N: usize> {
    entries: std::collections::VecDeque<([u32; N], Field)>,
}
impl<const N: usize> RecentVectors<N> {
    pub fn record(&mut self, vector: [f32; N], limit: usize) {
        if limit == 0 {
            self.entries.clear();
            return;
        }
        let bits = vector.map(f32::to_bits);
        if self.entries.front().is_some_and(|e| e.0 == bits) {
            // Duplicate current sample: keep identity, still honor a smaller limit.
            self.entries.truncate(limit);
            return;
        }
        // Evict before push so the ring never transiently exceeds `limit`.
        if self.entries.len() >= limit {
            self.entries.truncate(limit - 1);
        }
        self.entries
            .push_front((bits, Field::shared(json!(vector.as_slice()))));
    }
    /// Match a retained observation without allocating or incrementing a
    /// reference count. Evicted samples conservatively require reconstruction.
    pub fn matches(&self, vector: [f32; N], previous: &Field) -> bool {
        let bits = vector.map(f32::to_bits);
        self.entries
            .iter()
            .find(|e| e.0 == bits)
            .is_some_and(|e| &e.1 == previous)
    }
    pub fn field(&self, vector: [f32; N]) -> Field {
        let bits = vector.map(f32::to_bits);
        self.entries
            .iter()
            .find(|e| e.0 == bits)
            .map(|e| e.1.clone())
            .unwrap_or_else(|| Field::Owned(json!(vector.as_slice())))
    }
}
#[test]
fn recent_vectors_share_exact_samples_and_rebuild_evictions() {
    let mut cache = RecentVectors::default();
    cache.record([1., 2.], 2);
    let old = cache.field([1., 2.]);
    cache.record([3., 4.], 2);
    assert!(
        matches!((&old,cache.field([1.,2.])),(Field::Shared(a),Field::Shared(b)) if Arc::ptr_eq(a,&b))
    );
    cache.record([5., 6.], 2);
    assert_eq!(old, cache.field([1., 2.]));
}
#[test]
fn recent_vectors_evicts_before_push_zero_and_shrink() {
    let mut cache = RecentVectors::default();
    // Zero limit must not retain or allocate a shared sample.
    cache.record([1., 2.], 0);
    assert!(!cache.matches([1., 2.], &Field::Owned(json!([1., 2.]))));
    assert!(matches!(cache.field([1., 2.]), Field::Owned(_)));

    cache.record([1., 2.], 2);
    let first = cache.field([1., 2.]);
    // Duplicate current sample keeps the same Shared identity.
    cache.record([1., 2.], 2);
    assert!(
        matches!((&first, cache.field([1., 2.])), (Field::Shared(a), Field::Shared(b)) if Arc::ptr_eq(a, &b))
    );
    assert!(cache.matches([1., 2.], &first));

    cache.record([3., 4.], 2);
    cache.record([5., 6.], 2);
    // After eviction, value equality holds but shared match does not.
    assert_eq!(first, cache.field([1., 2.]));
    assert!(!cache.matches([1., 2.], &first));

    // Shrinking limit keeps only the newest entry.
    let mid = cache.field([5., 6.]);
    cache.record([7., 8.], 1);
    assert!(cache.matches([7., 8.], &cache.field([7., 8.])));
    assert!(!cache.matches([5., 6.], &mid));

    cache.record([9., 10.], 0);
    assert!(!cache.matches([9., 10.], &Field::Owned(json!([9., 10.]))));
}
impl Field {
    pub fn shared(value: Value) -> Self {
        Self::Shared(Arc::new(value))
    }
    /// Wire shape `[seq, code, target]` or `null`. Does not allocate a `Value`.
    pub fn signal(value: Option<crate::presence::Signal>) -> Self {
        Self::Signal(value.map(Box::new))
    }
    /// Wire shape `[start_ms, end_ms, [f32; 6]]` or `null`. Does not allocate a `Value`.
    pub fn pair_window(value: Option<(u64, u64, [f32; 6])>) -> Self {
        Self::PairWindow(value.map(Box::new))
    }
    fn null_value() -> &'static Value {
        static NULL: Value = Value::Null;
        &NULL
    }
    pub fn is_null(&self) -> bool {
        match self {
            Self::Signal(v) => v.is_none(),
            Self::PairWindow(v) => v.is_none(),
            Self::Owned(v) => v.is_null(),
            Self::Shared(v) => v.is_null(),
        }
    }
    /// Borrowed for `Owned`/`Shared` and typed nulls. Owned only when materializing
    /// a typed payload for a changed field in a `RowPacket` body.
    pub fn value(&self) -> Cow<'_, Value> {
        match self {
            Self::Owned(v) => Cow::Borrowed(v),
            Self::Shared(v) => Cow::Borrowed(v),
            Self::Signal(None) | Self::PairWindow(None) => Cow::Borrowed(Self::null_value()),
            Self::Signal(Some(sig)) => Cow::Owned(json!([sig.0, sig.1.as_str(), sig.2])),
            Self::PairWindow(Some(w)) => Cow::Owned(json!([w.0, w.1, w.2.as_slice()])),
        }
    }
}
impl PartialEq for Field {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Shared(a), Self::Shared(b)) if Arc::ptr_eq(a, b) => true,
            (Self::Signal(a), Self::Signal(b)) => a == b,
            (Self::PairWindow(a), Self::PairWindow(b)) => a == b,
            (Self::Owned(a), Self::Owned(b)) => a == b,
            (Self::Shared(a), Self::Shared(b)) => a.as_ref() == b.as_ref(),
            _ => self.value() == other.value(),
        }
    }
}
impl serde::Serialize for Field {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Owned(v) => v.serialize(s),
            Self::Shared(v) => v.serialize(s),
            Self::Signal(None) | Self::PairWindow(None) => s.serialize_none(),
            Self::Signal(Some(sig)) => sig.serialize(s),
            // f64 matches `json!([start, end, floats])` / Value float encoding.
            Self::PairWindow(Some(w)) => (w.0, w.1, w.2.map(f64::from)).serialize(s),
        }
    }
}
pub(crate) trait Column: serde::Serialize + PartialEq {
    fn json(&self) -> Cow<'_, Value>;
}
impl Column for Value {
    fn json(&self) -> Cow<'_, Value> {
        Cow::Borrowed(self)
    }
}
impl Column for Field {
    fn json(&self) -> Cow<'_, Value> {
        self.value()
    }
}

// Only use the compact path for edits that round-trip through
// f32 exactly. Other columns travel in the same revision.
fn vector_delta(a: &Value, b: &Value, slot: u32, out: &mut Vec<u8>) -> bool {
    let (Some(x), Some(y)) = (a.as_array(), b.as_array()) else {
        return false;
    };
    if x.len() != y.len() || x.is_empty() || x.len() > 8 {
        return false;
    }
    let mut mask = 0u8;
    if slot > u32::MAX / 2 {
        return false;
    }
    let mut values = [0f32; 8];
    let mut deltas = [0u32; 8];
    let mut cost = 0usize;
    let mut relative = true;
    for (i, (old, new)) in x.iter().zip(y).enumerate() {
        if old == new {
            continue;
        }
        let Some(n) = new.as_f64() else { return false };
        let f = n as f32;
        if f as f64 != n
            || new.as_u64().is_some_and(|v| v > 9007199254740991)
            || new.as_i64().is_some_and(|v| v < -9007199254740991)
        {
            return false;
        }
        mask |= 1 << i;
        values[i] = f;
        if let Some(prev) = old.as_f64().filter(|v| (*v as f32) as f64 == *v) {
            // JSON may normalize negative zero when forwarding a baseline.
            let bits = if prev == 0.0 {
                0
            } else {
                (prev as f32).to_bits()
            };
            let delta = bits ^ f.to_bits();
            deltas[i] = delta;
            cost += ((32 - delta.leading_zeros()).max(1) + 6) as usize / 7;
        } else {
            relative = false;
        }
    }
    if mask == 0 {
        return false;
    }
    relative &= cost < 4 * mask.count_ones() as usize;
    crate::varint::put(slot * 2 + u32::from(relative), out);
    out.push(mask);
    for (i, f) in values.iter().enumerate() {
        if mask & (1 << i) != 0 {
            if relative {
                crate::varint::put(deltas[i], out);
            } else {
                out.extend(f.to_le_bytes())
            }
        }
    }
    true
}

/// Encoded snapshot or delta frame, keeping compact binary vector deltas
/// out of JSON until final wire serialization.
#[derive(Clone, Debug, PartialEq)]
pub struct RowPacket {
    pub body: Value,
    pub vectors: Option<(usize, Vec<u8>)>,
}

impl<I: serde_json::value::Index> std::ops::Index<I> for RowPacket {
    type Output = Value;

    fn index(&self, index: I) -> &Self::Output {
        &self.body[index]
    }
}

struct RawBytes<'a>(&'a [u8]);

impl Serialize for RawBytes<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

impl Serialize for RowPacket {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let Some(map) = self.body.as_object() else {
            return Err(serde::ser::Error::custom(
                "RowPacket body must be an object",
            ));
        };
        let has_vectors = self.vectors.is_some();
        let skip_body_vectors = has_vectors && map.contains_key("vectors");
        let mut out = serializer.serialize_map(Some(
            map.len() - usize::from(skip_body_vectors) + usize::from(has_vectors),
        ))?;
        for (key, value) in map {
            if skip_body_vectors && key == "vectors" {
                continue;
            }
            out.serialize_entry(key, value)?;
        }
        if let Some((column, bytes)) = &self.vectors {
            out.serialize_entry("vectors", &(*column, RawBytes(bytes), "xor1"))?;
        }
        out.end()
    }
}

pub struct RowStream<F = Value> {
    pub(crate) revision: u32,
    pub(crate) rows: Vec<Vec<F>>,
}
impl<F> Default for RowStream<F> {
    fn default() -> Self {
        Self {
            revision: 0,
            rows: Vec::new(),
        }
    }
}
impl RowStream {
    /// Column zero is a unique unsigned 32-bit ID. Membership edits precede field patches.
    /// Reordering retained rows or changing their width resets the baseline. Null is an ordinary value.
    pub fn encode(&mut self, rows: Vec<Vec<Value>>) -> Result<RowPacket, &'static str> {
        self.encode_inner(rows, None).map(|v| v.0)
    }
    /// Negotiate with the decoder first. A negative column replaces one
    /// component of an existing array using [index, absolute value].
    pub fn encode_components(
        &mut self,
        rows: Vec<Vec<Value>>,
        column: usize,
    ) -> Result<RowPacket, &'static str> {
        self.encode_inner(rows, Some(column)).map(|v| v.0)
    }
}
impl<F> RowStream<F> {
    pub(crate) fn encode_inner(
        &mut self,
        rows: Vec<Vec<F>>,
        components: Option<usize>,
    ) -> Result<(RowPacket, Self), &'static str>
    where
        F: Column + Clone,
    {
        self.encode_snapshot(rows, components, false)
    }

    /// Empty slots are internal markers approved against this exact baseline.
    /// A membership, width or revision reset must materialize them first.
    pub(crate) fn encode_snapshot(
        &mut self,
        mut rows: Vec<Vec<F>>,
        components: Option<usize>,
        reuse: bool,
    ) -> Result<(RowPacket, Self), &'static str>
    where
        F: Column + Clone,
    {
        let sparse = reuse
            && self.revision != 0
            && self.revision != u32::MAX
            && rows.len() == self.rows.len()
            && rows
                .iter()
                .zip(&self.rows)
                .all(|(a, b)| a.is_empty() || (a.len() == b.len() && a.first() == b.first()));
        if reuse && !sparse {
            for (i, row) in rows.iter_mut().enumerate() {
                if row.is_empty() {
                    row.clone_from(self.rows.get(i).ok_or("Missing retained row")?);
                }
            }
        }
        // Sparse never coincides with revision reset; all-empty means no edits.
        if sparse && rows.iter().all(Vec::is_empty) {
            let revision = self.revision.wrapping_add(1);
            for (new, old) in rows.iter_mut().zip(&mut self.rows) {
                std::mem::swap(new, old);
            }
            let previous = std::mem::replace(self, Self { rows, revision });
            return Ok((
                RowPacket {
                    body: json!({"rev": revision, "patch": []}),
                    vectors: None,
                },
                previous,
            ));
        }
        // Equal ID columns inherit the validated baseline's uniqueness.
        let changed = !sparse
            && (rows.len() != self.rows.len()
                || rows
                    .iter()
                    .zip(&self.rows)
                    .any(|(a, b)| a.first() != b.first()));
        let mut ids = std::collections::HashSet::new();
        if changed {
            ids.reserve(rows.len());
            for row in &rows {
                let id = row
                    .first()
                    .and_then(|v| v.json().as_u64())
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or("Expected unsigned row ID")?;
                if !ids.insert(id) {
                    return Err("Duplicate row ID");
                }
            }
        }
        let revision = self.revision.wrapping_add(1);
        let mut reset = self.revision == 0 || revision == 0;
        let mut removed = Vec::new();
        let mut added = Vec::new();
        // Retained IDs must form the same subsequence in both snapshots.
        // Deletions address old slots. Insertions and patches address final slots.
        let old_ids = (changed && !reset).then(|| {
            self.rows
                .iter()
                .map(|r| r[0].json().as_u64().unwrap() as u32)
                .collect::<std::collections::HashSet<_>>()
        });
        let mut retained = self.rows.iter().enumerate().filter_map(|(index, row)| {
            if changed && !ids.contains(&(row[0].json().as_u64().unwrap() as u32)) {
                removed.push(index);
                None
            } else {
                Some(row)
            }
        });
        let mut patches = Vec::new();
        let mut vectors = Vec::new();
        let mut next_slot = 0u32;
        if !reset {
            for (index, new) in rows.iter().enumerate() {
                if old_ids
                    .as_ref()
                    .is_some_and(|set| !set.contains(&(new[0].json().as_u64().unwrap() as u32)))
                {
                    added.push((index, new));
                    continue;
                }
                let Some(old) = retained.next() else {
                    reset = true;
                    break;
                };
                if sparse && new.is_empty() {
                    continue;
                }
                if old[0] != new[0] || old.len() != new.len() {
                    reset = true;
                    break;
                }
                let mut patch = Vec::new();
                for (column, (a, b)) in old.iter().zip(new).enumerate().skip(1) {
                    if a == b {
                        continue;
                    }
                    let a_json = (components == Some(column)).then(|| a.json());
                    let b_json = b.json();
                    if components == Some(column)
                        && rows.len() >= 8
                        && vector_delta(
                            a_json.as_deref().unwrap(),
                            b_json.as_ref(),
                            index as u32 - next_slot,
                            &mut vectors,
                        )
                    {
                        next_slot = index as u32 + 1;
                        continue;
                    }
                    if patch.is_empty() {
                        patch.push(Value::from(index))
                    }
                    if components == Some(column) {
                        if let (Some(x), Some(y)) =
                            (a_json.as_deref().unwrap().as_array(), b_json.as_array())
                        {
                            if x.len() == y.len() && x.len() > 2 {
                                let mut changes =
                                    x.iter().zip(y).enumerate().filter(|(_, (a, b))| a != b);
                                if let Some((i, (_, value))) = changes.next() {
                                    if changes.next().is_none() {
                                        patch.push(Value::from(-(column as i64)));
                                        patch.push(json!([i, value]));
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    patch.push(Value::from(column));
                    // Materialize only this changed field into the Value body.
                    patch.push(b_json.into_owned());
                }
                if !patch.is_empty() {
                    patches.push(Value::Array(patch))
                }
            }
            // Consume trailing removals even when the last visible row left.
            retained.for_each(drop);
        }
        let message = if reset || (changed && added.len() == rows.len()) {
            RowPacket {
                body: json!({"rev": revision, "rows": rows}),
                vectors: None,
            }
        } else {
            let mut body = json!({"rev": revision});
            body["patch"] = Value::Array(patches);
            if changed {
                body["remove"] = json!(removed);
                body["insert"] = json!(added);
            }
            let mut packet = RowPacket {
                body,
                vectors: (!vectors.is_empty()).then(|| (components.unwrap(), vectors)),
            };
            // Compare encodings by counting bytes; materialize full only if smaller.
            if changed && removed.len() > rows.len() {
                #[derive(Serialize)]
                struct Full<'a, C: Serialize> {
                    rev: u32,
                    rows: &'a [Vec<C>],
                }
                let full = Full {
                    rev: revision,
                    rows: &rows,
                };
                if wire_len(&full) < wire_len(&packet) {
                    packet = RowPacket {
                        body: json!({"rev": revision, "rows": rows}),
                        vectors: None,
                    };
                }
            }
            packet
        };
        if sparse {
            // Move retained allocations into the new baseline. Empty slots
            // in the rollback snapshot identify precisely what to move back.
            for (new, old) in rows.iter_mut().zip(&mut self.rows) {
                if new.is_empty() {
                    std::mem::swap(new, old);
                }
            }
        }
        let previous = std::mem::replace(self, Self { rows, revision });
        Ok((message, previous))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compact_vectors_preserve_exact_values_and_pack_mixed_edits() {
        let mut s = RowStream::default();
        let mut rows = (0..8)
            .map(|i| vec![json!(i), json!([0, 0, 0]), json!(true)])
            .collect::<Vec<_>>();
        s.encode_components(rows.clone(), 1).unwrap();
        rows[0][1] = json!([1.5, 0, -2]);
        rows[2][1] = json!([0, 4, 0]);
        rows[3][1] = json!([0, 0.1, 0]);
        rows[4][1] = json!([0, 2, 0]);
        rows[4][2] = Value::Null;
        let packet = s.encode_components(rows, 1).unwrap();
        let expected_vectors = vec![
            0x00, 0x05, 0x00, 0x00, 0xc0, 0x3f, 0x00, 0x00, 0x00, 0xc0, 0x02, 0x02, 0x00, 0x00,
            0x80, 0x40, 0x02, 0x02, 0x00, 0x00, 0x00, 0x40,
        ];
        assert_eq!(packet.vectors, Some((1, expected_vectors.clone())));
        assert_eq!(packet["patch"], json!([[3, -1, [1, 0.1]], [4, 2, null]]));

        let wire = rmp_serde::to_vec_named(&packet).unwrap();
        let mut needle = vec![0xa7];
        needle.extend_from_slice(b"vectors");
        needle.extend_from_slice(&[0x93, 0x01, 0xc4, expected_vectors.len() as u8]);
        needle.extend_from_slice(&expected_vectors);
        needle.extend_from_slice(&[0xa4, b'x', b'o', b'r', b'1']);
        assert!(wire.windows(needle.len()).any(|w| w == needle));

        struct BinCheck(Vec<u8>);
        impl<'de> serde::Deserialize<'de> for BinCheck {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct BinVisitor;
                impl serde::de::Visitor<'_> for BinVisitor {
                    type Value = BinCheck;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("msgpack bin")
                    }
                    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                        Ok(BinCheck(v.to_vec()))
                    }
                    fn visit_byte_buf<E: serde::de::Error>(
                        self,
                        v: Vec<u8>,
                    ) -> Result<Self::Value, E> {
                        Ok(BinCheck(v))
                    }
                }
                d.deserialize_bytes(BinVisitor)
            }
        }
        #[derive(serde::Deserialize)]
        struct WirePacket {
            rev: u32,
            patch: Value,
            vectors: (usize, BinCheck, String),
        }
        let decoded: WirePacket = rmp_serde::from_slice(&wire).unwrap();
        assert_eq!(decoded.rev, 2);
        assert_eq!(decoded.patch, json!([[3, -1, [1, 0.1]], [4, 2, null]]));
        assert_eq!(decoded.vectors.0, 1);
        assert_eq!(decoded.vectors.1.0, expected_vectors);
        assert_eq!(decoded.vectors.2, "xor1");

        let restored = s
            .encode_components(
                (0..8)
                    .map(|i| vec![json!(i), json!([0, 0, 0]), json!(true)])
                    .collect(),
                1,
            )
            .unwrap();
        assert!(restored.vectors.is_some());
        let plain = s.encode_components(s.rows.clone(), 1).unwrap();
        assert_eq!(plain.vectors, None);
        let plain_map: std::collections::BTreeMap<String, Value> =
            rmp_serde::from_slice(&rmp_serde::to_vec_named(&plain).unwrap()).unwrap();
        assert!(!plain_map.contains_key("vectors"));
        assert_eq!(plain_map["rev"], json!(4));

        assert!(
            rmp_serde::to_vec_named(&RowPacket {
                body: json!([1, 2]),
                vectors: None,
            })
            .is_err()
        );
    }
    #[test]
    fn exact_motion_trace() {
        let mut wire = Vec::new();
        let mut previous = json!([120.0, -3.0]);
        for i in 1..=4096 {
            let current = json!([120.0f32 + i as f32 / 4096.0, -3.0f32 + i as f32 / 8192.0]);
            let start = wire.len();
            assert!(vector_delta(&previous, &current, 0, &mut wire));
            let mut bytes = &wire[start..];
            assert_eq!(crate::varint::take(&mut bytes), Some(1));
            assert_eq!(crate::varint::take(&mut bytes), Some(3));
            for j in 0..2 {
                let bits = (previous[j].as_f64().unwrap() as f32).to_bits();
                let decoded = f32::from_bits(bits ^ crate::varint::take(&mut bytes).unwrap());
                assert_eq!(decoded as f64, current[j].as_f64().unwrap());
            }
            assert!(bytes.is_empty());
            previous = current;
        }
        eprintln!("motion trace {} vs 40960 bytes", wire.len());
        assert!(wire.len() < 24576);
    }
    #[test]
    fn shared_fields_match_owned_values_and_revoke_immediately() {
        let mut s = RowStream::<Field>::default();
        let token = Field::shared(json!("private"));
        let row = |v| vec![vec![Field::Owned(json!(1)), v]];
        let first = s.encode_inner(row(token.clone()), None).unwrap().0;
        assert_eq!(first["rows"], json!([[1, "private"]]));
        let same = s
            .encode_inner(row(Field::Owned(json!("private"))), None)
            .unwrap()
            .0;
        assert_eq!(same["patch"], json!([]));
        let revoke = s
            .encode_inner(row(Field::Owned(Value::Null)), None)
            .unwrap()
            .0;
        assert_eq!(revoke["patch"], json!([[0, 1, null]]));
    }
    #[test]
    fn single_component_and_full_fallback() {
        let mut s = RowStream::default();
        let rows = |x, y| vec![vec![json!(1), json!([x, y, 0, 0])]];
        s.encode_components(rows(0, 0), 1).unwrap();
        assert_eq!(
            s.encode_components(rows(0, 4), 1).unwrap()["patch"],
            json!([[0, -1, [1, 4]]])
        );
        assert_eq!(
            s.encode_components(rows(1, 5), 1).unwrap()["patch"],
            json!([[0, 1, [1, 5, 0, 0]]])
        );
        assert_eq!(
            s.encode(rows(1, 6)).unwrap()["patch"],
            json!([[0, 1, [1, 6, 0, 0]]])
        );
    }
    #[test]
    fn membership_and_pose_share_one_atomic_revision() {
        let mut s = RowStream::default();
        let row = |id, x| vec![json!(id), json!([x, 0, 0, 0])];
        s.encode_components(vec![row(1, 0), row(2, 0), row(4, 0), row(5, 0)], 1)
            .unwrap();
        let delta = s
            .encode_components(vec![row(2, 0), row(3, 0), row(4, 9)], 1)
            .unwrap();
        assert_eq!(
            delta,
            RowPacket {
                body: json!({"rev":2,"remove":[0,3],"insert":[[1,row(3,0)]],"patch":[[2,-1,[0,9]]]}),
                vectors: None,
            }
        );
        assert_eq!(
            s.encode_components(vec![row(2, 0), row(3, 0), row(4, 9)], 1)
                .unwrap(),
            RowPacket {
                body: json!({"rev":3,"patch":[]}),
                vectors: None,
            }
        );
    }
    #[test]
    fn replacements_and_revocation() {
        let mut stream = RowStream::default();
        let mut rows = vec![
            vec![json!(7), json!([1, 2]), json!("private-to-recipient")],
            vec![json!(8)],
        ];
        assert_eq!(
            stream.encode(rows.clone()).unwrap(),
            RowPacket {
                body: json!({"rev":1,"rows":rows}),
                vectors: None,
            }
        );
        assert_eq!(
            stream.encode(rows.clone()).unwrap(),
            RowPacket {
                body: json!({"rev":2,"patch":[]}),
                vectors: None,
            }
        );
        rows[0][1] = json!([2, 3]);
        rows[0][2] = Value::Null;
        assert_eq!(
            stream.encode(rows.clone()).unwrap(),
            RowPacket {
                body: json!({"rev":3,"patch":[[0,1,[2,3],2,null]]}),
                vectors: None,
            }
        );
        assert!(stream.encode(vec![rows[0].clone(); 2]).is_err());
        rows.reverse();
        assert_eq!(
            stream.encode(rows.clone()).unwrap(),
            RowPacket {
                body: json!({"rev":4,"rows":rows}),
                vectors: None,
            }
        );
        rows.pop();
        assert_eq!(
            stream.encode(rows.clone()).unwrap(),
            RowPacket {
                body: json!({"rev":5,"remove":[1],"insert":[],"patch":[]}),
                vectors: None,
            }
        );
        assert_eq!(
            RowStream::default().encode(rows.clone()).unwrap(),
            RowPacket {
                body: json!({"rev":1,"rows":rows}),
                vectors: None,
            }
        );
        stream.revision = u32::MAX;
        assert_eq!(
            stream.encode(rows.clone()).unwrap(),
            RowPacket {
                body: json!({"rev":0,"rows":rows}),
                vectors: None,
            }
        );
    }
    #[test]
    fn sparse_churn_skips_unchanged_slots_and_marks_rollback() {
        let mut s = RowStream::default();
        let initial: Vec<_> = (0..48).map(|i| vec![json!(i), json!(i * 3)]).collect();
        s.encode(initial).unwrap();
        let mut sparse: Vec<_> = (0..48).map(|_| Vec::new()).collect();
        sparse[2] = vec![json!(2), json!(99)];
        sparse[40] = vec![json!(40), json!(7)];
        let (packet, previous) = s.encode_snapshot(sparse, None, true).unwrap();
        assert_eq!(
            packet,
            RowPacket {
                body: json!({"rev":2,"patch":[[2,1,99],[40,1,7]]}),
                vectors: None,
            }
        );
        assert_eq!(previous.rows.iter().filter(|r| r.is_empty()).count(), 46);
        assert_eq!(previous.rows[2], vec![json!(2), json!(6)]);
        assert_eq!(s.rows[2][1], json!(99));
        assert_eq!(s.rows[0][1], json!(0));
        let idle: Vec<_> = (0..48).map(|_| Vec::new()).collect();
        let (quiet, roll) = s.encode_snapshot(idle, None, true).unwrap();
        assert_eq!(
            quiet,
            RowPacket {
                body: json!({"rev":3,"patch":[]}),
                vectors: None,
            }
        );
        assert!(roll.rows.iter().all(Vec::is_empty));
        assert_eq!(s.rows[40][1], json!(7));
    }
    #[test]
    fn large_membership_churn_picks_smaller_full_or_patch() {
        let mut s = RowStream::default();
        let many: Vec<_> = (0..30)
            .map(|i| vec![json!(i), json!("payload".repeat(4))])
            .collect();
        s.encode(many).unwrap();
        let few = vec![vec![json!(0), json!("payload".repeat(4))]];
        let packet = s.encode(few.clone()).unwrap();
        assert_eq!(
            packet,
            RowPacket {
                body: json!({"rev":2,"rows":few}),
                vectors: None,
            }
        );

        let mut s = RowStream::default();
        let rows: Vec<_> = (0..6).map(|i| vec![json!(i), json!(0)]).collect();
        s.encode(rows).unwrap();
        let kept: Vec<_> = (0..5).map(|i| vec![json!(i), json!(0)]).collect();
        let packet = s.encode(kept).unwrap();
        assert_eq!(
            packet,
            RowPacket {
                body: json!({"rev":2,"remove":[5],"insert":[],"patch":[]}),
                vectors: None,
            }
        );
    }

    #[test]
    fn typed_signal_and_pair_window_delta_shapes() {
        use crate::presence::Signal;
        let sig = || Signal(7, "wave".into(), 3);
        let window = || (10u64, 20u64, [1., 2., 3., 4., 5., 6.]);
        let row = |signal, pair| {
            vec![vec![
                Field::Owned(json!(1)),
                Field::signal(signal),
                Field::pair_window(pair),
            ]]
        };

        let mut s = RowStream::<Field>::default();
        let first = s
            .encode_inner(row(Some(sig()), Some(window())), None)
            .unwrap()
            .0;
        assert_eq!(
            first["rows"],
            json!([[1, [7, "wave", 3], [10, 20, [1., 2., 3., 4., 5., 6.]]]])
        );

        // Unchanged typed fields produce an empty patch.
        let same = s
            .encode_inner(row(Some(sig()), Some(window())), None)
            .unwrap()
            .0;
        assert_eq!(same["patch"], json!([]));

        // Changed signal and pair window patch only those columns.
        let changed = s
            .encode_inner(
                row(
                    Some(Signal(8, "wave".into(), 3)),
                    Some((11, 20, [1., 2., 3., 4., 5., 6.])),
                ),
                None,
            )
            .unwrap()
            .0;
        assert_eq!(
            changed["patch"],
            json!([[0, 1, [8, "wave", 3], 2, [11, 20, [1., 2., 3., 4., 5., 6.]]]])
        );

        // Removed signal / pair window clear to null.
        let removed = s.encode_inner(row(None, None), None).unwrap().0;
        assert_eq!(removed["patch"], json!([[0, 1, null, 2, null]]));
        assert!(s.rows[0][1].value().is_null());
        assert!(s.rows[0][2].value().is_null());
        assert!(matches!(s.rows[0][1], Field::Signal(None)));
        assert!(matches!(s.rows[0][2], Field::PairWindow(None)));
    }

    #[test]
    fn typed_fields_clear_hidden_data_and_match_json_null() {
        use crate::presence::Signal;
        let secret = Field::signal(Some(Signal(1, "secret-token".into(), 9)));
        let cleared = Field::signal(None);
        assert_ne!(secret, cleared);
        assert_eq!(cleared, Field::Owned(Value::Null));
        assert_eq!(cleared, Field::pair_window(None));
        assert!(cleared.value().is_null());
        // Null encoding must not retain the previous code bytes.
        let wire = rmp_serde::to_vec_named(&cleared).unwrap();
        assert_eq!(wire, rmp_serde::to_vec_named(&Value::Null).unwrap());
        assert!(
            !wire
                .windows(b"secret-token".len())
                .any(|w| w == b"secret-token")
        );

        let hidden = Field::pair_window(None);
        assert_eq!(
            rmp_serde::to_vec_named(&hidden).unwrap(),
            rmp_serde::to_vec_named(&Value::Null).unwrap()
        );
    }

    #[test]
    fn typed_fields_named_msgpack_matches_value_and_cross_equality() {
        use crate::presence::Signal;
        let signal = Field::signal(Some(Signal(4, "pair:link".into(), 2)));
        let as_value = Field::Owned(json!([4, "pair:link", 2]));
        assert_eq!(signal, as_value);
        assert_eq!(
            rmp_serde::to_vec_named(&signal).unwrap(),
            rmp_serde::to_vec_named(&as_value).unwrap()
        );
        assert_eq!(
            rmp_serde::to_vec_named(&signal).unwrap(),
            rmp_serde::to_vec_named(&json!([4, "pair:link", 2])).unwrap()
        );

        let window = Field::pair_window(Some((100, 200, [0.5, 0., 1., -0.5, 0., 1.])));
        let window_value = Field::Owned(json!([100, 200, [0.5, 0., 1., -0.5, 0., 1.]]));
        assert_eq!(window, window_value);
        assert_eq!(
            rmp_serde::to_vec_named(&window).unwrap(),
            rmp_serde::to_vec_named(&window_value).unwrap()
        );

        // Shared pointer fast path still short-circuits before value compare.
        let shared = Field::shared(json!([4, "pair:link", 2]));
        let twin = match &shared {
            Field::Shared(a) => Field::Shared(Arc::clone(a)),
            _ => unreachable!(),
        };
        assert_eq!(shared, twin);
        assert_eq!(shared, signal);
    }

    #[test]
    fn typed_fields_sparse_skips_unchanged_and_keeps_ids() {
        use crate::presence::Signal;
        let mut s = RowStream::<Field>::default();
        let initial = vec![
            vec![
                Field::Owned(json!(0)),
                Field::signal(Some(Signal(1, "a".into(), 0))),
                Field::pair_window(Some((1, 2, [0.; 6]))),
            ],
            vec![
                Field::Owned(json!(1)),
                Field::signal(None),
                Field::pair_window(None),
            ],
        ];
        s.encode_inner(initial, None).unwrap();
        let mut sparse = vec![Vec::new(), Vec::new()];
        sparse[1] = vec![
            Field::Owned(json!(1)),
            Field::signal(Some(Signal(9, "b".into(), 1))),
            Field::pair_window(None),
        ];
        let (packet, previous) = s.encode_snapshot(sparse, None, true).unwrap();
        assert_eq!(
            packet,
            RowPacket {
                body: json!({"rev":2,"patch":[[1,1,[9,"b",1]]]}),
                vectors: None,
            }
        );
        assert!(previous.rows[0].is_empty());
        assert_eq!(s.rows[0][0].value().as_u64(), Some(0));
        assert!(!s.rows[0][1].value().is_null());
        assert_eq!(s.rows[1][1], Field::signal(Some(Signal(9, "b".into(), 1))));
    }

    #[test]
    fn typed_field_variants_fit_in_existing_field_size() {
        // Boxed payloads must not grow past the prior Owned/Shared layout.
        #[allow(dead_code)]
        enum Baseline {
            Owned(Value),
            Shared(Arc<Value>),
        }
        assert!(std::mem::size_of::<Field>() <= std::mem::size_of::<Baseline>());
    }
}
