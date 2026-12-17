/** Verification-only pose decoder; bytes come from HEX_* in interop.rs. */
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const ADDR_LIST = 0
const ADDR_BITMAP = 1
const ADDR_ALL = 2
const FLAG_FULL = 0x04
const TAG_DXYZ = 0
const TAG_YAW = 1
const TAG_DXYZ_YAW = 2
const TAG_ABS = 3

const rust = readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'interop.rs'), 'utf8')
const HEX = Object.fromEntries(
  [...rust.matchAll(/const HEX_(\w+): &str = "([0-9a-f]+)";/g)].map((m) => [m[1], Buffer.from(m[2], 'hex')]),
)

function u32(buf, o) {
  return buf.readUInt32LE(o)
}

function i24(buf, o) {
  const u = buf[o] | (buf[o + 1] << 8) | (buf[o + 2] << 16)
  return u & 0x800000 ? u | 0xff000000 : u
}

function i7(b) {
  const v = b & 0x7f
  return v & 0x40 ? v - 0x80 : v
}

function decode(buf, expectRoster, expectBase, rosterLen, baseline) {
  assert.ok(buf.length >= 14)
  let o = 0
  const roster = u32(buf, o); o += 4
  const base = u32(buf, o); o += 4
  const tick = u32(buf, o); o += 4
  assert.equal(roster, expectRoster)
  assert.equal(base, expectBase)
  const flags = buf[o++]; const count = buf[o++]
  assert.equal(flags & 0xf8, 0)
  const addr = flags & 3
  const full = (flags & FLAG_FULL) !== 0
  const slots = []
  if (addr === ADDR_LIST) {
    for (let i = 0; i < count; i++) slots.push(buf[o++])
  } else if (addr === ADDR_BITMAP) {
    const blen = Math.ceil(rosterLen / 8)
    for (let s = 0; s < rosterLen; s++) {
      if ((buf[o + (s >> 3)] >> (s & 7)) & 1) slots.push(s)
    }
    o += blen
    assert.equal(slots.length, count)
  } else if (addr === ADDR_ALL) {
    assert.equal(count, rosterLen)
    for (let s = 0; s < rosterLen; s++) slots.push(s)
  } else assert.fail('bad addr')
  const poses = baseline.map((p) => ({ ...p }))
  for (const s of slots) {
    if (full) {
      const x = i24(buf, o); o += 3
      const z = i24(buf, o); o += 3
      poses[s] = { x, z, yaw: buf[o++] }
    } else {
      const tag = buf[o] & 3
      if (tag === TAG_DXYZ || tag === TAG_DXYZ_YAW) {
        const word = buf[o] | (buf[o + 1] << 8); o += 2
        const dx = i7((word >> 2) & 0x7f)
        const dz = i7((word >> 9) & 0x7f)
        const yaw = tag === TAG_DXYZ_YAW ? buf[o++] : poses[s].yaw
        poses[s] = { x: poses[s].x + dx, z: poses[s].z + dz, yaw }
      } else if (tag === TAG_YAW) {
        assert.equal(buf[o++], TAG_YAW)
        poses[s] = { ...poses[s], yaw: buf[o++] }
      } else if (tag === TAG_ABS) {
        assert.equal(buf[o++], TAG_ABS)
        const x = i24(buf, o); o += 3
        const z = i24(buf, o); o += 3
        poses[s] = { x, z, yaw: buf[o++] }
      } else assert.fail('bad tag')
    }
  }
  assert.equal(o, buf.length)
  return { tick, flags, addr, slots, poses }
}

test('HEX_* vectors present', () => {
  for (const k of ['LIST_YAW', 'BITMAP_HI', 'ALL_YAW', 'ABS_MIXED', 'SIGNED_LIST']) {
    assert.ok(HEX[k]?.length, k)
  }
})

test('list_yaw endian tags slots poses', () => {
  const r = decode(HEX.LIST_YAW, 0x01020304, 0x05060708, 2, [
    { x: 100, z: 200, yaw: 50 },
    { x: 300, z: 400, yaw: 60 },
  ])
  assert.equal(r.tick, 0x090a0b0c)
  assert.equal(r.addr, ADDR_LIST)
  assert.deepEqual(r.slots, [0])
  assert.deepEqual(r.poses, [
    { x: 100, z: 200, yaw: 77 },
    { x: 300, z: 400, yaw: 60 },
  ])
})

test('bitmap_hi slot>7 signed dxyz', () => {
  const base = Array.from({ length: 10 }, () => ({ x: 0, z: 0, yaw: 0 }))
  const r = decode(HEX.BITMAP_HI, 1, 2, 10, base)
  assert.equal(r.tick, 3)
  assert.equal(r.addr, ADDR_BITMAP)
  assert.deepEqual(r.slots, [0, 1, 8])
  assert.deepEqual(r.poses[0], { x: 1, z: 0, yaw: 0 })
  assert.deepEqual(r.poses[1], { x: 0, z: -1, yaw: 0 })
  assert.deepEqual(r.poses[8], { x: 0, z: 0, yaw: 5 })
})

test('all_yaw', () => {
  const r = decode(HEX.ALL_YAW, 0x01020304, 0x05060708, 1, [{ x: 100, z: 200, yaw: 50 }])
  assert.equal(r.tick, 0x090a0b0c)
  assert.equal(r.addr, ADDR_ALL)
  assert.deepEqual(r.slots, [0])
  assert.deepEqual(r.poses, [{ x: 100, z: 200, yaw: 77 }])
})

test('abs_fallback i24 + yaw', () => {
  const r = decode(HEX.ABS_MIXED, 7, 8, 3, [
    { x: 0, z: 0, yaw: 0 },
    { x: 10, z: 20, yaw: 30 },
    { x: 0, z: 0, yaw: 0 },
  ])
  assert.equal(r.tick, 9)
  assert.equal(r.addr, ADDR_BITMAP)
  assert.equal(r.flags & FLAG_FULL, 0)
  assert.deepEqual(r.slots, [0, 1])
  assert.deepEqual(r.poses[0], { x: 100, z: -200, yaw: 7 })
  assert.deepEqual(r.poses[1], { x: 10, z: 20, yaw: 40 })
  assert.deepEqual(r.poses[2], { x: 0, z: 0, yaw: 0 })
})

test('signed_list dxyz + dxyz_yaw extremes', () => {
  const base = Array.from({ length: 9 }, () => ({ x: 0, z: 0, yaw: 0 }))
  const r = decode(HEX.SIGNED_LIST, 1, 2, 9, base)
  assert.equal(r.tick, 3)
  assert.equal(r.addr, ADDR_LIST)
  assert.deepEqual(r.slots, [0, 1])
  assert.deepEqual(r.poses[0], { x: 12, z: -5, yaw: 0 })
  assert.deepEqual(r.poses[1], { x: 63, z: -64, yaw: 9 })
})
