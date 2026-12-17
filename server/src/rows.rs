//! Per-recipient deltas for ordered JSON rows on a reliable socket.
//! Filter private fields and audience BEFORE encoding. Drop on failed writes.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use serde_json::{json, Value};

use std::io::Write;
use std::sync::Arc;

/// Count compact JSON bytes without allocating the serialized string.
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
fn json_len(value: &impl Serialize) -> usize {
    let mut n = ByteCount(0);
    match serde_json::to_writer(&mut n, value) {
        Ok(()) => n.0,
        Err(_) => usize::MAX,
    }
}
/// Immutable shared fields avoid copying unchanged strings and structured
/// metadata into every observer baseline. Authorization remains per recipient.
#[derive(Clone, Debug)]
pub enum Field {
    Owned(Value),
    Shared(Arc<Value>),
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
    pub fn value(&self) -> &Value {
        match self {
            Self::Owned(v) => v,
            Self::Shared(v) => v,
        }
    }
}
impl PartialEq for Field {
    fn eq(&self, other: &Self) -> bool {
        matches!((self,other),(Self::Shared(a),Self::Shared(b)) if Arc::ptr_eq(a,b))
            || self.value() == other.value()
    }
}
impl serde::Serialize for Field {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.value().serialize(s)
    }
}
pub(crate) trait Column: serde::Serialize + PartialEq {
    fn json(&self) -> &Value;
}
impl Column for Value {
    fn json(&self) -> &Value {
        self
    }
}
impl Column for Field {
    fn json(&self) -> &Value {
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
    pub fn encode(&mut self, rows: Vec<Vec<Value>>) -> Result<Value, &'static str> {
        self.encode_inner(rows, None).map(|v| v.0)
    }
    /// Negotiate with the decoder first. A negative column replaces one
    /// component of an existing array using [index, absolute value].
    pub fn encode_components(
        &mut self,
        rows: Vec<Vec<Value>>,
        column: usize,
    ) -> Result<Value, &'static str> {
        self.encode_inner(rows, Some(column)).map(|v| v.0)
    }
}
impl<F> RowStream<F> {
    pub(crate) fn encode_inner(
        &mut self,
        rows: Vec<Vec<F>>,
        components: Option<usize>,
    ) -> Result<(Value, Self), &'static str>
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
    ) -> Result<(Value, Self), &'static str>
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
            return Ok((json!({"rev":revision,"patch":[]}), previous));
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
                    if components == Some(column)
                        && rows.len() >= 8
                        && vector_delta(a.json(), b.json(), index as u32 - next_slot, &mut vectors)
                    {
                        next_slot = index as u32 + 1;
                        continue;
                    }
                    if patch.is_empty() {
                        patch.push(Value::from(index))
                    }
                    if components == Some(column) {
                        if let (Some(x), Some(y)) = (a.json().as_array(), b.json().as_array()) {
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
                    patch.push(b.json().clone());
                }
                if !patch.is_empty() {
                    patches.push(Value::Array(patch))
                }
            }
            // Consume trailing removals even when the last visible row left.
            retained.for_each(drop);
        }
        let message = if reset || (changed && added.len() == rows.len()) {
            json!({"rev":revision,"rows":rows})
        } else {
            let mut packet = json!({"rev":revision});
            packet["patch"] = Value::Array(patches);
            if !vectors.is_empty() {
                packet["vectors"] = json!([components.unwrap(), STANDARD.encode(vectors), "xor1"]);
            }
            if changed {
                packet["remove"] = json!(removed);
                packet["insert"] = json!(added);
                // Compare encodings by counting bytes; materialize full only if smaller.
                if removed.len() > rows.len() {
                    #[derive(Serialize)]
                    struct Full<'a, C: Serialize> {
                        rev: u32,
                        rows: &'a [Vec<C>],
                    }
                    let full = Full {
                        rev: revision,
                        rows: &rows,
                    };
                    if json_len(&full) < json_len(&packet) {
                        packet = json!({"rev":revision,"rows":rows});
                    }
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
        assert_eq!(
            packet["vectors"],
            json!([1, "AAUAAMA/AAAAwAICAACAQAICAAAAQA==", "xor1"])
        );
        assert_eq!(packet["patch"], json!([[3, -1, [1, 0.1]], [4, 2, null]]));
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
            json!({"rev":2,"remove":[0,3],"insert":[[1,row(3,0)]],"patch":[[2,-1,[0,9]]]})
        );
        assert_eq!(
            s.encode_components(vec![row(2, 0), row(3, 0), row(4, 9)], 1)
                .unwrap(),
            json!({"rev":3,"patch":[]})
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
            json!({"rev":1,"rows":rows})
        );
        assert_eq!(
            stream.encode(rows.clone()).unwrap(),
            json!({"rev":2,"patch":[]})
        );
        rows[0][1] = json!([2, 3]);
        rows[0][2] = Value::Null;
        assert_eq!(
            stream.encode(rows.clone()).unwrap(),
            json!({"rev":3,"patch":[[0,1,[2,3],2,null]]})
        );
        assert!(stream.encode(vec![rows[0].clone(); 2]).is_err());
        rows.reverse();
        assert_eq!(
            stream.encode(rows.clone()).unwrap(),
            json!({"rev":4,"rows":rows})
        );
        rows.pop();
        assert_eq!(
            stream.encode(rows.clone()).unwrap(),
            json!({"rev":5,"remove":[1],"insert":[],"patch":[]})
        );
        assert_eq!(
            RowStream::default().encode(rows.clone()).unwrap(),
            json!({"rev":1,"rows":rows})
        );
        stream.revision = u32::MAX;
        assert_eq!(
            stream.encode(rows.clone()).unwrap(),
            json!({"rev":0,"rows":rows})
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
            json!({"rev":2,"patch":[[2,1,99],[40,1,7]]})
        );
        assert_eq!(previous.rows.iter().filter(|r| r.is_empty()).count(), 46);
        assert_eq!(previous.rows[2], vec![json!(2), json!(6)]);
        assert_eq!(s.rows[2][1], json!(99));
        assert_eq!(s.rows[0][1], json!(0));
        let idle: Vec<_> = (0..48).map(|_| Vec::new()).collect();
        let (quiet, roll) = s.encode_snapshot(idle, None, true).unwrap();
        assert_eq!(quiet, json!({"rev":3,"patch":[]}));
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
        assert_eq!(packet, json!({"rev":2,"rows":few}));

        let mut s = RowStream::default();
        let rows: Vec<_> = (0..6).map(|i| vec![json!(i), json!(0)]).collect();
        s.encode(rows).unwrap();
        let kept: Vec<_> = (0..5).map(|i| vec![json!(i), json!(0)]).collect();
        let packet = s.encode(kept).unwrap();
        assert_eq!(
            packet,
            json!({"rev":2,"remove":[5],"insert":[],"patch":[]})
        );
    }
}
