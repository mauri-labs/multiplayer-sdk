//! Packed pose delta codec and reusable change mask.

use alloc::vec::Vec;

pub const MAX_ROSTER_SLOTS: usize = 255;
const HEADER_LEN: usize = 14;
const FLAG_ADDR_MASK: u8 = 0x03;
const FLAG_FULL: u8 = 0x04;
const FLAG_RESERVED: u8 = 0xF8;

const ADDR_LIST: u8 = 0;
const ADDR_BITMAP: u8 = 1;
const ADDR_ALL: u8 = 2;

const TAG_DXYZ: u8 = 0x00;
const TAG_YAW: u8 = 0x01;
const TAG_DXYZ_YAW: u8 = 0x02;
const TAG_ABS: u8 = 0x03;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pose {
    pub x: i32,
    pub z: i32,
    pub yaw: u8,
}

impl Pose {
    pub const fn new(x: i32, z: i32, yaw: u8) -> Self {
        Self { x, z, yaw }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    TooShort,
    Roster,
    Base,
    Reserved,
    Count,
    Length,
    Slot,
    Overflow,
    Tag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    Roster,
    Slot,
    Count,
    Range,
}

/// Reusable LSB0 bitmap and slot list scratch (fixed stack arrays; no encode heap beyond `out`).
pub struct Mask {
    roster_len: usize,
    bitmap: [u8; 32],
    slots: [u8; MAX_ROSTER_SLOTS],
    len: usize,
}

impl Mask {
    pub fn new(roster_len: usize) -> Self {
        assert!(roster_len <= MAX_ROSTER_SLOTS);
        Self {
            roster_len,
            bitmap: [0; 32],
            slots: [0; MAX_ROSTER_SLOTS],
            len: 0,
        }
    }

    pub fn clear(&mut self) {
        let n = self.bitmap_len();
        self.bitmap[..n].fill(0);
        self.len = 0;
    }

    pub fn set(&mut self, slot: u8) -> Result<(), EncodeError> {
        let s = slot as usize;
        if s >= self.roster_len {
            return Err(EncodeError::Slot);
        }
        let byte = s / 8;
        let bit = 1u8 << (s % 8);
        if self.bitmap[byte] & bit != 0 {
            return Ok(());
        }
        self.bitmap[byte] |= bit;
        // Sorted sequential inserts append; only out-of-order needs a shift.
        if self.len == 0 || slot > self.slots[self.len - 1] {
            self.slots[self.len] = slot;
            self.len += 1;
            return Ok(());
        }
        let i = self.slots[..self.len]
            .binary_search(&slot)
            .expect_err("bitmap bit unset implies slot absent");
        self.slots.copy_within(i..self.len, i + 1);
        self.slots[i] = slot;
        self.len += 1;
        Ok(())
    }

    pub fn slots(&self) -> &[u8] {
        &self.slots[..self.len]
    }

    fn bitmap_len(&self) -> usize {
        self.roster_len.div_ceil(8)
    }
}

fn i24_valid(v: i32) -> bool {
    v >= -(1 << 23) && v < (1 << 23)
}

fn pose_i24(p: Pose) -> Result<(), EncodeError> {
    if i24_valid(p.x) && i24_valid(p.z) {
        Ok(())
    } else {
        Err(EncodeError::Range)
    }
}

fn write_i24(out: &mut Vec<u8>, v: i32) {
    let u = v as u32 & 0x00FF_FFFF;
    out.push(u as u8);
    out.push((u >> 8) as u8);
    out.push((u >> 16) as u8);
}

fn read_i24(data: &[u8], off: &mut usize) -> Result<i32, DecodeError> {
    if *off + 3 > data.len() {
        return Err(DecodeError::TooShort);
    }
    let u = data[*off] as u32 | ((data[*off + 1] as u32) << 8) | ((data[*off + 2] as u32) << 16);
    *off += 3;
    Ok(sign_extend_i24(u))
}

fn sign_extend_i24(u: u32) -> i32 {
    if u & 0x0080_0000 != 0 {
        (u | 0xFF00_0000) as i32
    } else {
        u as i32
    }
}

fn pack_i7(v: i32) -> Option<u8> {
    if !(-64..=63).contains(&v) {
        return None;
    }
    Some((v as i8 as u8) & 0x7f)
}

fn unpack_i7(b: u8) -> i32 {
    let v = (b & 0x7f) as i32;
    if v & 0x40 != 0 {
        v - 0x80
    } else {
        v
    }
}

fn tagged_record_cost(base: Pose, next: Pose) -> usize {
    let dx = next.x - base.x;
    let dz = next.z - base.z;
    let dyaw = next.yaw != base.yaw;
    if dx == 0 && dz == 0 {
        2
    } else if let (Some(_), Some(_)) = (pack_i7(dx), pack_i7(dz)) {
        if dyaw {
            3
        } else {
            2
        }
    } else {
        8
    }
}

fn write_tagged(out: &mut Vec<u8>, base: Pose, next: Pose) -> Result<(), EncodeError> {
    let dx = next.x - base.x;
    let dz = next.z - base.z;
    let dyaw = next.yaw != base.yaw;
    if dx == 0 && dz == 0 && !dyaw {
        return Err(EncodeError::Count);
    }
    if dx == 0 && dz == 0 && dyaw {
        out.push(TAG_YAW);
        out.push(next.yaw);
        return Ok(());
    }
    if let (Some(pdx), Some(pdz)) = (pack_i7(dx), pack_i7(dz)) {
        if dyaw {
            let word = (TAG_DXYZ_YAW as u16) | ((pdx as u16) << 2) | ((pdz as u16) << 9);
            out.extend_from_slice(&word.to_le_bytes());
            out.push(next.yaw);
        } else {
            let word = (TAG_DXYZ as u16) | ((pdx as u16) << 2) | ((pdz as u16) << 9);
            out.extend_from_slice(&word.to_le_bytes());
        }
        return Ok(());
    }
    if !i24_valid(next.x) || !i24_valid(next.z) {
        return Err(EncodeError::Range);
    }
    out.push(TAG_ABS);
    write_i24(out, next.x);
    write_i24(out, next.z);
    out.push(next.yaw);
    Ok(())
}

fn add_delta(base: Pose, dx: i32, dz: i32, yaw: u8) -> Result<Pose, DecodeError> {
    let x = base.x.checked_add(dx).ok_or(DecodeError::Overflow)?;
    let z = base.z.checked_add(dz).ok_or(DecodeError::Overflow)?;
    if !i24_valid(x) || !i24_valid(z) {
        return Err(DecodeError::Overflow);
    }
    Ok(Pose { x, z, yaw })
}

fn read_tagged(data: &[u8], off: &mut usize, base: Pose) -> Result<Pose, DecodeError> {
    if *off >= data.len() {
        return Err(DecodeError::TooShort);
    }
    let b0 = data[*off];
    let tag = b0 & 0x03;
    match tag {
        TAG_DXYZ | TAG_DXYZ_YAW => {
            if *off + 2 > data.len() {
                return Err(DecodeError::TooShort);
            }
            let word = u16::from_le_bytes([data[*off], data[*off + 1]]);
            *off += 2;
            let pdx = ((word >> 2) & 0x7f) as u8;
            let pdz = ((word >> 9) & 0x7f) as u8;
            let yaw = if tag == TAG_DXYZ_YAW {
                if *off >= data.len() {
                    return Err(DecodeError::TooShort);
                }
                let y = data[*off];
                *off += 1;
                y
            } else {
                base.yaw
            };
            add_delta(base, unpack_i7(pdx), unpack_i7(pdz), yaw)
        }
        TAG_YAW => {
            if b0 != TAG_YAW {
                return Err(DecodeError::Tag);
            }
            *off += 1;
            if *off >= data.len() {
                return Err(DecodeError::TooShort);
            }
            let yaw = data[*off];
            *off += 1;
            Ok(Pose {
                x: base.x,
                z: base.z,
                yaw,
            })
        }
        TAG_ABS => {
            if b0 != TAG_ABS {
                return Err(DecodeError::Tag);
            }
            *off += 1;
            let x = read_i24(data, off)?;
            let z = read_i24(data, off)?;
            if *off >= data.len() {
                return Err(DecodeError::TooShort);
            }
            let yaw = data[*off];
            *off += 1;
            Ok(Pose { x, z, yaw })
        }
        _ => Err(DecodeError::Tag),
    }
}

fn read_full(data: &[u8], off: &mut usize) -> Result<Pose, DecodeError> {
    if *off + 7 > data.len() {
        return Err(DecodeError::TooShort);
    }
    let x = read_i24(data, off)?;
    let z = read_i24(data, off)?;
    let yaw = data[*off];
    *off += 1;
    Ok(Pose { x, z, yaw })
}

fn write_full(out: &mut Vec<u8>, pose: Pose) -> Result<(), EncodeError> {
    pose_i24(pose)?;
    write_i24(out, pose.x);
    write_i24(out, pose.z);
    out.push(pose.yaw);
    Ok(())
}

/// Encodes sorted `changes` (slot index, new pose) into `out`, reusing `mask` bitmap storage.
pub fn encode(
    out: &mut Vec<u8>,
    mask: &mut Mask,
    roster: u32,
    base: u32,
    tick: u32,
    roster_len: usize,
    baseline: &[Pose],
    changes: &[(u8, Pose)],
) -> Result<(), EncodeError> {
    if roster_len == 0 || roster_len > MAX_ROSTER_SLOTS || roster_len > baseline.len() {
        return Err(EncodeError::Roster);
    }
    if mask.roster_len != roster_len {
        return Err(EncodeError::Roster);
    }
    if changes.len() > MAX_ROSTER_SLOTS {
        return Err(EncodeError::Count);
    }
    for w in changes.windows(2) {
        if w[0].0 >= w[1].0 {
            return Err(EncodeError::Slot);
        }
    }
    for &(slot, pose) in changes {
        if slot as usize >= roster_len {
            return Err(EncodeError::Slot);
        }
        let b = baseline[slot as usize];
        pose_i24(b)?;
        pose_i24(pose)?;
        if pose == b {
            return Err(EncodeError::Count);
        }
    }

    mask.clear();
    for &(slot, _) in changes {
        mask.set(slot)?;
    }

    let count = changes.len() as u8;
    let tagged_cost: usize = changes
        .iter()
        .map(|(s, p)| tagged_record_cost(baseline[*s as usize], *p))
        .sum();
    let full_cost = changes.len() * 7;
    let use_full = !changes.is_empty() && full_cost <= tagged_cost;

    let list_cost = changes.len();
    let bitmap_cost = mask.bitmap_len();
    let addr_mode = if changes.is_empty() {
        ADDR_LIST
    } else if changes.len() == roster_len {
        ADDR_ALL
    } else if bitmap_cost < list_cost {
        ADDR_BITMAP
    } else {
        ADDR_LIST
    };

    let mut flags = addr_mode;
    if use_full {
        flags |= FLAG_FULL;
    }

    let addr_size = match addr_mode {
        ADDR_LIST => changes.len(),
        ADDR_BITMAP => mask.bitmap_len(),
        ADDR_ALL => 0,
        _ => return Err(EncodeError::Count),
    };

    let record_size: usize = if changes.is_empty() {
        0
    } else if use_full {
        full_cost
    } else {
        tagged_cost
    };

    out.clear();
    out.reserve(HEADER_LEN + addr_size + record_size);
    out.extend_from_slice(&roster.to_le_bytes());
    out.extend_from_slice(&base.to_le_bytes());
    out.extend_from_slice(&tick.to_le_bytes());
    out.push(flags);
    out.push(count);

    match addr_mode {
        ADDR_LIST => {
            for &(slot, _) in changes {
                out.push(slot);
            }
        }
        ADDR_BITMAP => {
            out.extend_from_slice(&mask.bitmap[..mask.bitmap_len()]);
        }
        ADDR_ALL => {}
        _ => {}
    }

    if use_full {
        for &(_, pose) in changes {
            write_full(out, pose)?;
        }
    } else {
        for &(slot, pose) in changes {
            write_tagged(out, baseline[slot as usize], pose)?;
        }
    }

    Ok(())
}

fn collect_slots(
    data: &[u8],
    off: &mut usize,
    addr_mode: u8,
    roster_len: usize,
    count: usize,
    scratch_slots: &mut Vec<u8>,
) -> Result<(), DecodeError> {
    scratch_slots.clear();
    match addr_mode {
        ADDR_LIST => {
            if *off + count > data.len() {
                return Err(DecodeError::Length);
            }
            for _ in 0..count {
                let slot = data[*off];
                *off += 1;
                if slot as usize >= roster_len {
                    return Err(DecodeError::Slot);
                }
                if scratch_slots.last().copied().map_or(false, |s| slot <= s) {
                    return Err(DecodeError::Slot);
                }
                scratch_slots.push(slot);
            }
        }
        ADDR_BITMAP => {
            let blen = roster_len.div_ceil(8);
            if *off + blen > data.len() {
                return Err(DecodeError::Length);
            }
            let pad = roster_len % 8;
            if pad != 0 {
                let last = data[*off + blen - 1];
                if last >> pad != 0 {
                    return Err(DecodeError::Reserved);
                }
            }
            for s in 0..roster_len {
                let bit = (data[*off + s / 8] >> (s % 8)) & 1;
                if bit != 0 {
                    scratch_slots.push(s as u8);
                }
            }
            *off += blen;
            if scratch_slots.len() != count {
                return Err(DecodeError::Count);
            }
        }
        ADDR_ALL => {
            if count != roster_len {
                return Err(DecodeError::Count);
            }
            for s in 0..roster_len {
                scratch_slots.push(s as u8);
            }
        }
        _ => return Err(DecodeError::Reserved),
    }
    Ok(())
}

/// Decodes into `poses` as a copy of `baseline` updated in place on success only.
pub fn decode(
    data: &[u8],
    expect_roster: u32,
    expect_base: u32,
    roster_len: usize,
    baseline: &[Pose],
    poses: &mut Vec<Pose>,
    scratch_slots: &mut Vec<u8>,
) -> Result<u32, DecodeError> {
    if roster_len == 0 || roster_len > MAX_ROSTER_SLOTS || roster_len > baseline.len() {
        return Err(DecodeError::Roster);
    }
    if data.len() < HEADER_LEN {
        return Err(DecodeError::TooShort);
    }
    let mut off = 0usize;
    let roster = read_u32(data, &mut off)?;
    let base = read_u32(data, &mut off)?;
    let tick = read_u32(data, &mut off)?;
    let flags = data[off];
    off += 1;
    let count = data[off] as usize;
    off += 1;

    if roster != expect_roster {
        return Err(DecodeError::Roster);
    }
    if base != expect_base {
        return Err(DecodeError::Base);
    }
    if flags & FLAG_RESERVED != 0 {
        return Err(DecodeError::Reserved);
    }
    if count > MAX_ROSTER_SLOTS || count > roster_len {
        return Err(DecodeError::Count);
    }

    let addr_mode = flags & FLAG_ADDR_MASK;
    if addr_mode > ADDR_ALL {
        return Err(DecodeError::Reserved);
    }

    collect_slots(data, &mut off, addr_mode, roster_len, count, scratch_slots)?;

    let use_full = flags & FLAG_FULL != 0;
    let mut tmp = [Pose::new(0, 0, 0); MAX_ROSTER_SLOTS];
    tmp[..roster_len].copy_from_slice(&baseline[..roster_len]);
    for p in &tmp[..roster_len] {
        if !i24_valid(p.x) || !i24_valid(p.z) {
            return Err(DecodeError::Overflow);
        }
    }

    for &slot in scratch_slots.iter() {
        let idx = slot as usize;
        let pose = if use_full {
            read_full(data, &mut off)?
        } else {
            read_tagged(data, &mut off, tmp[idx])?
        };
        tmp[idx] = pose;
    }

    if off != data.len() {
        return Err(DecodeError::Length);
    }

    poses.clear();
    poses.extend_from_slice(&tmp[..roster_len]);
    Ok(tick)
}

fn read_u32(data: &[u8], off: &mut usize) -> Result<u32, DecodeError> {
    if *off + 4 > data.len() {
        return Err(DecodeError::TooShort);
    }
    let v = u32::from_le_bytes([data[*off], data[*off + 1], data[*off + 2], data[*off + 3]]);
    *off += 4;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn baseline() -> Vec<Pose> {
        vec![
            Pose::new(1_000, 2_000, 10),
            Pose::new(-5_000, 0, 64),
            Pose::new(100, -100, 200),
        ]
    }

    #[test]
    fn roundtrip_delta_yaw_full() {
        let base = baseline();
        let mut out = Vec::new();
        let mut mask = Mask::new(3);
        let changes = vec![
            (0u8, Pose::new(1_005, 2_010, 10)),
            (1u8, Pose::new(-5_000, 0, 80)),
            (2u8, Pose::new(1 << 22, -100, 201)),
        ];
        encode(&mut out, &mut mask, 7, 42, 99, 3, &base, &changes).unwrap();

        let mut poses = Vec::new();
        let mut slots = Vec::new();
        let tick = decode(&out, 7, 42, 3, &base, &mut poses, &mut slots).unwrap();
        assert_eq!(tick, 99);
        assert_eq!(poses[0].x, 1_005);
        assert_eq!(poses[0].z, 2_010);
        assert_eq!(poses[1].yaw, 80);
        assert_eq!(poses[2].x, 1 << 22);
    }

    #[test]
    fn roundtrip_all_slots_full() {
        let base = baseline();
        let mut out = Vec::new();
        let mut mask = Mask::new(3);
        let changes = vec![
            (0u8, Pose::new(10, 20, 1)),
            (1u8, Pose::new(30, 40, 2)),
            (2u8, Pose::new(50, 60, 3)),
        ];
        encode(&mut out, &mut mask, 1, 0, 1, 3, &base, &changes).unwrap();
        let mut poses = Vec::new();
        let mut scratch = Vec::new();
        decode(&out, 1, 0, 3, &base, &mut poses, &mut scratch).unwrap();
        assert_eq!(poses[0].x, 10);
        assert_eq!(poses[2].yaw, 3);
        assert_eq!(out.len(), HEADER_LEN + 3 * 7);
        assert_eq!(out[12] & FLAG_ADDR_MASK, ADDR_ALL);
        assert_ne!(out[12] & FLAG_FULL, 0);
    }

    #[test]
    fn boundary_delta_extremes() {
        let base = vec![Pose::new(0, 0, 0); 1];
        let mut out = Vec::new();
        let mut mask = Mask::new(1);
        let changes = vec![(0u8, Pose::new(63, -64, 0))];
        encode(&mut out, &mut mask, 1, 0, 0, 1, &base, &changes).unwrap();
        let mut poses = Vec::new();
        let mut scratch = Vec::new();
        decode(&out, 1, 0, 1, &base, &mut poses, &mut scratch).unwrap();
        assert_eq!(poses[0].x, 63);
        assert_eq!(poses[0].z, -64);
    }

    #[test]
    fn bits_py_delta_payload_and_lengths() {
        let n = 100usize;
        let base: Vec<Pose> = (0..n).map(|_| Pose::new(0, 0, 0)).collect();
        let mut out = Vec::new();
        let mut mask = Mask::new(n);
        let mut poses = Vec::new();
        let mut scratch = Vec::new();

        let changes8: Vec<_> = (0..8u8).map(|i| (i, Pose::new(12, -5, 0))).collect();
        encode(&mut out, &mut mask, 1, 0, 0, n, &base, &changes8).unwrap();
        assert_eq!(out.len(), 38);
        assert_eq!(&out[14 + 8..14 + 10], &[0x30, 0xf6]);
        decode(&out, 1, 0, n, &base, &mut poses, &mut scratch).unwrap();
        assert_eq!(poses[0], Pose::new(12, -5, 0));

        let changes32: Vec<_> = (0..32u8).map(|i| (i, Pose::new(12, -5, 0))).collect();
        encode(&mut out, &mut mask, 1, 0, 0, n, &base, &changes32).unwrap();
        assert_eq!(out.len(), 91);
        assert_eq!(&out[14 + 13..14 + 15], &[0x30, 0xf6]);

        let changes100: Vec<_> = (0..100u8).map(|i| (i, Pose::new(12, -5, 0))).collect();
        encode(&mut out, &mut mask, 1, 0, 0, n, &base, &changes100).unwrap();
        assert_eq!(out.len(), 214);
        assert_eq!(&out[14..16], &[0x30, 0xf6]);
        assert_eq!(out[12] & FLAG_ADDR_MASK, ADDR_ALL);

        let yaw100: Vec<_> = (0..100u8).map(|i| (i, Pose::new(12, -5, 1))).collect();
        encode(&mut out, &mut mask, 1, 0, 0, n, &base, &yaw100).unwrap();
        assert_eq!(out.len(), 314);
        assert_eq!(&out[14..17], &[0x32, 0xf6, 1]);
    }

    #[test]
    fn reject_same_pose_and_mask_mismatch() {
        let base = baseline();
        let mut out = Vec::new();
        let mut mask = Mask::new(3);
        assert_eq!(
            encode(
                &mut out,
                &mut mask,
                1,
                0,
                0,
                3,
                &base,
                &[(0, Pose::new(1_000, 2_000, 10))],
            ),
            Err(EncodeError::Count)
        );
        let mut wrong = Mask::new(2);
        assert_eq!(
            encode(
                &mut out,
                &mut wrong,
                1,
                0,
                0,
                3,
                &base,
                &[(0, Pose::new(1, 2, 3))],
            ),
            Err(EncodeError::Roster)
        );
    }

    #[test]
    fn reject_invalid_baseline_coords() {
        let base = vec![Pose::new(1 << 23, 0, 0)];
        let mut out = Vec::new();
        let mut mask = Mask::new(1);
        assert_eq!(
            encode(
                &mut out,
                &mut mask,
                1,
                0,
                0,
                1,
                &base,
                &[(0, Pose::new(0, 0, 0))],
            ),
            Err(EncodeError::Range)
        );
    }

    #[test]
    fn malformed_and_mismatch_leave_baseline_on_error() {
        let base = baseline();
        let mut poses = vec![Pose::new(9_999, 9_999, 9); 3];
        let mut scratch = Vec::new();
        assert!(matches!(
            decode(&[0u8; 4], 1, 0, 3, &base, &mut poses, &mut scratch),
            Err(DecodeError::TooShort)
        ));
        assert_eq!(poses[0].x, 9_999);

        let mut good = Vec::new();
        let mut mask = Mask::new(3);
        encode(
            &mut good,
            &mut mask,
            5,
            1,
            2,
            3,
            &base,
            &[(1, Pose::new(-5_000, 1, 64))],
        )
        .unwrap();
        assert!(matches!(
            decode(&good, 99, 1, 3, &base, &mut poses, &mut scratch),
            Err(DecodeError::Roster)
        ));
        assert!(matches!(
            decode(&good, 5, 88, 3, &base, &mut poses, &mut scratch),
            Err(DecodeError::Base)
        ));

        let mut truncated = good.clone();
        truncated.truncate(truncated.len() - 1);
        assert!(matches!(
            decode(&truncated, 5, 1, 3, &base, &mut poses, &mut scratch),
            Err(DecodeError::TooShort | DecodeError::Length)
        ));
        assert_eq!(poses[0].x, 9_999);
    }

    #[test]
    fn decode_rejects_tag_padding_and_dup_slots() {
        let base = baseline();
        let mut poses = Vec::new();
        let mut scratch = Vec::new();
        // list addr, count=1, slot 0, TAG_YAW with high padding bits set
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&1u32.to_le_bytes());
        pkt.extend_from_slice(&0u32.to_le_bytes());
        pkt.extend_from_slice(&0u32.to_le_bytes());
        pkt.push(ADDR_LIST);
        pkt.push(1);
        pkt.push(0);
        pkt.push(TAG_YAW | 0x80);
        pkt.push(9);
        assert!(matches!(
            decode(&pkt, 1, 0, 3, &base, &mut poses, &mut scratch),
            Err(DecodeError::Tag)
        ));

        let mut dup = Vec::new();
        dup.extend_from_slice(&1u32.to_le_bytes());
        dup.extend_from_slice(&0u32.to_le_bytes());
        dup.extend_from_slice(&0u32.to_le_bytes());
        dup.push(ADDR_LIST);
        dup.push(2);
        dup.push(1);
        dup.push(1);
        dup.extend_from_slice(&[TAG_YAW, 1, TAG_YAW, 2]);
        assert!(matches!(
            decode(&dup, 1, 0, 3, &base, &mut poses, &mut scratch),
            Err(DecodeError::Slot)
        ));
    }

    #[test]
    fn byte_example_list_yaw() {
        // Two slots, one change → ADDR_LIST (bitmap_cost == list_cost, not ALL).
        let base = vec![Pose::new(100, 200, 50), Pose::new(300, 400, 60)];
        let mut out = Vec::new();
        let mut mask = Mask::new(2);
        encode(
            &mut out,
            &mut mask,
            0x0102_0304,
            0x0506_0708,
            0x090a_0b0c,
            2,
            &base,
            &[(0, Pose::new(100, 200, 77))],
        )
        .unwrap();
        assert_eq!(out.len(), HEADER_LEN + 1 + 2);
        assert_eq!(&out[0..4], &0x0102_0304u32.to_le_bytes());
        assert_eq!(&out[4..8], &0x0506_0708u32.to_le_bytes());
        assert_eq!(&out[8..12], &0x090a_0b0cu32.to_le_bytes());
        assert_eq!(out[12], ADDR_LIST);
        assert_eq!(out[13], 1);
        assert_eq!(out[14], 0);
        assert_eq!(out[15], TAG_YAW);
        assert_eq!(out[16], 77);
        let mut poses = Vec::new();
        let mut scratch = Vec::new();
        decode(
            &out,
            0x0102_0304,
            0x0506_0708,
            2,
            &base,
            &mut poses,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(poses[0].yaw, 77);
        assert_eq!(poses[1], base[1]);
    }

    #[test]
    fn byte_example_one_of_one_uses_all() {
        // One changed slot of one → ADDR_ALL (2), not ADDR_LIST.
        let base = vec![Pose::new(100, 200, 50)];
        let mut out = Vec::new();
        let mut mask = Mask::new(1);
        encode(
            &mut out,
            &mut mask,
            0x0102_0304,
            0x0506_0708,
            0x090a_0b0c,
            1,
            &base,
            &[(0, Pose::new(100, 200, 77))],
        )
        .unwrap();
        assert_eq!(out.len(), HEADER_LEN + 2);
        assert_eq!(&out[0..4], &0x0102_0304u32.to_le_bytes());
        assert_eq!(&out[4..8], &0x0506_0708u32.to_le_bytes());
        assert_eq!(&out[8..12], &0x090a_0b0cu32.to_le_bytes());
        assert_eq!(out[12], ADDR_ALL);
        assert_eq!(out[13], 1);
        assert_eq!(out[14], TAG_YAW);
        assert_eq!(out[15], 77);
        let mut poses = Vec::new();
        let mut scratch = Vec::new();
        decode(
            &out,
            0x0102_0304,
            0x0506_0708,
            1,
            &base,
            &mut poses,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(poses[0].yaw, 77);
    }

    #[test]
    fn decode_reserved_flags() {
        let base = baseline();
        let mut out = Vec::new();
        let mut mask = Mask::new(3);
        encode(
            &mut out,
            &mut mask,
            1,
            0,
            0,
            3,
            &base,
            &[(0, Pose::new(1, 2, 3))],
        )
        .unwrap();
        out[12] |= 0x08;
        let mut poses = Vec::new();
        let mut scratch = Vec::new();
        assert!(matches!(
            decode(&out, 1, 0, 3, &base, &mut poses, &mut scratch),
            Err(DecodeError::Reserved)
        ));
    }

    #[test]
    fn mask_duplicate_noop() {
        let mut mask = Mask::new(8);
        mask.set(3).unwrap();
        mask.set(3).unwrap();
        assert_eq!(mask.slots(), &[3]);
        assert_eq!(mask.slots().len(), 1);
    }

    #[test]
    fn mask_out_of_order_stays_sorted() {
        let mut mask = Mask::new(16);
        mask.set(5).unwrap();
        mask.set(1).unwrap();
        mask.set(9).unwrap();
        mask.set(1).unwrap();
        mask.set(3).unwrap();
        assert_eq!(mask.slots(), &[1, 3, 5, 9]);
        mask.clear();
        assert_eq!(mask.slots(), &[] as &[u8]);
        mask.set(2).unwrap();
        assert_eq!(mask.slots(), &[2]);
    }

    #[test]
    fn mask_full_255_sequential() {
        let mut mask = Mask::new(MAX_ROSTER_SLOTS);
        for s in 0..MAX_ROSTER_SLOTS as u8 {
            mask.set(s).unwrap();
        }
        assert_eq!(mask.slots().len(), MAX_ROSTER_SLOTS);
        assert_eq!(mask.slots()[0], 0);
        assert_eq!(mask.slots()[254], 254);
        assert_eq!(mask.set(255), Err(EncodeError::Slot));
        mask.clear();
        assert_eq!(mask.slots().len(), 0);
        for s in 0..MAX_ROSTER_SLOTS as u8 {
            mask.set(s).unwrap();
        }
        let base: Vec<Pose> = (0..MAX_ROSTER_SLOTS)
            .map(|i| Pose::new(i as i32, 0, 0))
            .collect();
        let changes: Vec<_> = (0..MAX_ROSTER_SLOTS as u8)
            .map(|i| (i, Pose::new(i as i32 + 1, 0, 0)))
            .collect();
        let mut out = Vec::new();
        encode(&mut out, &mut mask, 1, 0, 7, MAX_ROSTER_SLOTS, &base, &changes).unwrap();
        assert_eq!(out[12] & FLAG_ADDR_MASK, ADDR_ALL);
        assert_eq!(out[13], 255);
        let mut poses = Vec::new();
        let mut scratch = Vec::new();
        let tick = decode(&out, 1, 0, MAX_ROSTER_SLOTS, &base, &mut poses, &mut scratch).unwrap();
        assert_eq!(tick, 7);
        assert_eq!(poses.len(), MAX_ROSTER_SLOTS);
        assert_eq!(poses[0].x, 1);
        assert_eq!(poses[254].x, 255);
    }
}
