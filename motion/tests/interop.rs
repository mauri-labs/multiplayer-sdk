//! Verification-only pose codec interop vectors (exact bytes + roundtrip).
//! Node reads `HEX_*` string constants below — do not duplicate those bytes elsewhere.

use multiplayer_motion::{decode, encode, Mask, Pose};

// list + TAG_YAW; distinctive LE header fields
const HEX_LIST_YAW: &str = "04030201080706050c0b0a09000100014d";
// bitmap with slot 8 (>7); TAG_DXYZ + TAG_YAW
const HEX_BITMAP_HI: &str = "01000000020000000300000001030301040000fe0105";
// ADDR_ALL + TAG_YAW
const HEX_ALL_YAW: &str = "04030201080706050c0b0a090201014d";
// TAG_ABS fallback + TAG_YAW (bitmap addr)
const HEX_ABS_MIXED: &str = "0700000008000000090000000102030364000038ffff070128";
// LIST + signed TAG_DXYZ / TAG_DXYZ_YAW extremes
const HEX_SIGNED_LIST: &str = "0100000002000000030000000002000130f6fe8009";

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn roundtrip(
    hex: &str,
    roster: u32,
    base: u32,
    tick: u32,
    roster_len: usize,
    baseline: &[Pose],
    changes: &[(u8, Pose)],
    expect: &[Pose],
) {
    let want = unhex(hex);
    let mut out = Vec::new();
    let mut mask = Mask::new(roster_len);
    encode(
        &mut out,
        &mut mask,
        roster,
        base,
        tick,
        roster_len,
        baseline,
        changes,
    )
    .unwrap();
    assert_eq!(out, want, "encode bytes");

    let mut poses = Vec::new();
    let mut scratch = Vec::new();
    let got_tick = decode(
        &out,
        roster,
        base,
        roster_len,
        baseline,
        &mut poses,
        &mut scratch,
    )
    .unwrap();
    assert_eq!(got_tick, tick);
    assert_eq!(poses, expect);
}

#[test]
fn interop_list_yaw() {
    let baseline = [Pose::new(100, 200, 50), Pose::new(300, 400, 60)];
    let changes = [(0u8, Pose::new(100, 200, 77))];
    let expect = [Pose::new(100, 200, 77), Pose::new(300, 400, 60)];
    roundtrip(
        HEX_LIST_YAW,
        0x0102_0304,
        0x0506_0708,
        0x090a_0b0c,
        2,
        &baseline,
        &changes,
        &expect,
    );
}

#[test]
fn interop_bitmap_slot_gt_7() {
    let baseline = [Pose::new(0, 0, 0); 10];
    let changes = [
        (0u8, Pose::new(1, 0, 0)),
        (1u8, Pose::new(0, -1, 0)),
        (8u8, Pose::new(0, 0, 5)),
    ];
    let mut expect = baseline;
    expect[0] = Pose::new(1, 0, 0);
    expect[1] = Pose::new(0, -1, 0);
    expect[8] = Pose::new(0, 0, 5);
    roundtrip(
        HEX_BITMAP_HI,
        1,
        2,
        3,
        10,
        &baseline,
        &changes,
        &expect,
    );
}

#[test]
fn interop_all_yaw() {
    let baseline = [Pose::new(100, 200, 50)];
    let changes = [(0u8, Pose::new(100, 200, 77))];
    let expect = [Pose::new(100, 200, 77)];
    roundtrip(
        HEX_ALL_YAW,
        0x0102_0304,
        0x0506_0708,
        0x090a_0b0c,
        1,
        &baseline,
        &changes,
        &expect,
    );
}

#[test]
fn interop_abs_fallback() {
    let baseline = [Pose::new(0, 0, 0), Pose::new(10, 20, 30), Pose::new(0, 0, 0)];
    let changes = [
        (0u8, Pose::new(100, -200, 7)),
        (1u8, Pose::new(10, 20, 40)),
    ];
    let expect = [
        Pose::new(100, -200, 7),
        Pose::new(10, 20, 40),
        Pose::new(0, 0, 0),
    ];
    roundtrip(
        HEX_ABS_MIXED,
        7,
        8,
        9,
        3,
        &baseline,
        &changes,
        &expect,
    );
}

#[test]
fn interop_signed_deltas_list() {
    let baseline = [Pose::new(0, 0, 0); 9];
    let changes = [
        (0u8, Pose::new(12, -5, 0)),
        (1u8, Pose::new(63, -64, 9)),
    ];
    let mut expect = baseline;
    expect[0] = Pose::new(12, -5, 0);
    expect[1] = Pose::new(63, -64, 9);
    roundtrip(
        HEX_SIGNED_LIST,
        1,
        2,
        3,
        9,
        &baseline,
        &changes,
        &expect,
    );
}
