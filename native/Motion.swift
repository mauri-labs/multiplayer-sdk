import Foundation

public final class MultiplayerMotion {
  private static let headerLen = 14
  private static let flagAddrMask: UInt8 = 0x03
  private static let flagFull: UInt8 = 0x04
  private static let flagReserved: UInt8 = 0xF8
  private static let addrList: UInt8 = 0
  private static let addrBitmap: UInt8 = 1
  private static let addrAll: UInt8 = 2
  private static let tagDxyz: UInt8 = 0
  private static let tagYaw: UInt8 = 1
  private static let tagDxyzYaw: UInt8 = 2
  private static let tagAbs: UInt8 = 3

  /// Matches `motion/src/pose.rs` `Pose` (x/z cm i24, yaw u8).
  private struct Pose: Equatable {
    var x: Int32
    var z: Int32
    var yaw: UInt8
  }

  private var roster: UInt32?
  private var tick: UInt32?
  private var poses: [Pose] = []

  public init() {}

  public func reset(roster: UInt32, tick: UInt32, poses: [[Int]]) -> Bool {
    guard !poses.isEmpty, poses.count <= 255 else { return false }
    var next: [Pose] = []
    next.reserveCapacity(poses.count)
    for row in poses {
      guard row.count == 3 else { return false }
      let x = row[0], z = row[1], yaw = row[2]
      guard Self.i24Valid(x), Self.i24Valid(z), yaw >= 0, yaw <= 255 else { return false }
      next.append(Pose(x: Int32(x), z: Int32(z), yaw: UInt8(yaw)))
    }
    self.roster = roster
    self.tick = tick
    self.poses = next
    return true
  }

  public func decode(
    _ data: Data,
    capacity: Int,
    visit: (Int, SIMD2<Float>, Float) -> Void
  ) -> Bool {
    guard let roster, let tick, !poses.isEmpty, poses.count <= capacity else { return false }
    // Decode fully inside the unsafe buffer lifetime; commit only after validation.
    guard let decoded = data.withUnsafeBytes({ raw -> DecodeResult? in
      guard raw.count >= Self.headerLen else { return nil }
      return Self.decodeBlock(
        bytes: raw,
        expectRoster: roster,
        expectBase: tick,
        rosterLen: poses.count,
        baseline: poses
      )
    }) else { return false }

    var applied: [(Int, Pose)] = []
    applied.reserveCapacity(decoded.updates.count)
    for (slot, cur) in decoded.updates {
      if poses[slot] != cur { applied.append((slot, cur)) }
    }

    // Visits before commit: a throwing visitor leaves poses/tick untouched.
    for (slot, cur) in applied {
      let x = Float(cur.x) / 100
      let z = Float(cur.z) / 100
      let yaw = Float(cur.yaw) * .pi / 128
      visit(slot, SIMD2(x, z), yaw)
    }

    if !applied.isEmpty {
      var next = poses  // one COW unique-ing copy for the batch
      for (slot, cur) in applied { next[slot] = cur }
      poses = next
      self.tick = decoded.packetTick
    }
    return true
  }

  private static func i24Valid(_ v: Int) -> Bool {
    v >= -(1 << 23) && v < (1 << 23)
  }

  private static func i24Valid(_ v: Int32) -> Bool {
    v >= -(1 << 23) && v < (1 << 23)
  }

  private static func readU32(_ bytes: UnsafeRawBufferPointer, _ off: inout Int) -> UInt32? {
    guard off + 4 <= bytes.count else { return nil }
    let v = UInt32(bytes[off])
      | (UInt32(bytes[off + 1]) << 8)
      | (UInt32(bytes[off + 2]) << 16)
      | (UInt32(bytes[off + 3]) << 24)
    off += 4
    return v
  }

  private static func readI24(_ bytes: UnsafeRawBufferPointer, _ off: inout Int) -> Int32? {
    guard off + 3 <= bytes.count else { return nil }
    let u = UInt32(bytes[off]) | (UInt32(bytes[off + 1]) << 8) | (UInt32(bytes[off + 2]) << 16)
    off += 3
    if u & 0x0080_0000 != 0 { return Int32(bitPattern: u | 0xFF00_0000) }
    return Int32(u)
  }

  private static func unpackI7(_ b: UInt8) -> Int32 {
    let v = Int32(b & 0x7F)
    return (v & 0x40) != 0 ? v - 0x80 : v
  }

  private static func addDelta(_ base: Pose, dx: Int32, dz: Int32, yaw: UInt8) -> Pose? {
    let (x, ox) = base.x.addingReportingOverflow(dx)
    let (z, oz) = base.z.addingReportingOverflow(dz)
    guard !ox, !oz, i24Valid(x), i24Valid(z) else { return nil }
    return Pose(x: x, z: z, yaw: yaw)
  }

  private struct DecodeResult {
    var packetTick: UInt32
    var updates: [(Int, Pose)]
  }

  private static func decodeBlock(
    bytes: UnsafeRawBufferPointer,
    expectRoster: UInt32,
    expectBase: UInt32,
    rosterLen: Int,
    baseline: [Pose]
  ) -> DecodeResult? {
    guard bytes.count >= headerLen else { return nil }
    var off = 0
    guard let roster = readU32(bytes, &off),
      let base = readU32(bytes, &off),
      let packetTick = readU32(bytes, &off) else { return nil }
    guard roster == expectRoster, base == expectBase else { return nil }
    let flags = bytes[off]; off += 1
    let count = Int(bytes[off]); off += 1
    guard flags & flagReserved == 0, count <= rosterLen else { return nil }
    let addrMode = flags & flagAddrMask
    guard addrMode <= addrAll else { return nil }
    guard let slots = collectSlots(bytes, &off, addrMode, rosterLen: rosterLen, count: count)
    else { return nil }
    for p in baseline {
      guard i24Valid(p.x), i24Valid(p.z) else { return nil }
    }
    let useFull = flags & flagFull != 0
    var updates: [(Int, Pose)] = []
    updates.reserveCapacity(slots.count)
    for slot in slots {
      guard let record = useFull
        ? readFull(bytes, &off)
        : readTagged(bytes, &off, basePose: baseline[slot])
      else { return nil }
      updates.append((slot, record))
    }
    guard off == bytes.count else { return nil }
    return DecodeResult(packetTick: packetTick, updates: updates)
  }

  private static func collectSlots(
    _ bytes: UnsafeRawBufferPointer,
    _ off: inout Int,
    _ addrMode: UInt8,
    rosterLen: Int,
    count: Int
  ) -> [Int]? {
    var slots: [Int] = []
    var o = off
    if addrMode == addrList {
      guard o + count <= bytes.count else { return nil }
      slots.reserveCapacity(count)
      for _ in 0..<count {
        let slot = Int(bytes[o]); o += 1
        guard slot < rosterLen else { return nil }
        if let last = slots.last, slot <= last { return nil }
        slots.append(slot)
      }
    } else if addrMode == addrBitmap {
      let blen = (rosterLen + 7) / 8
      guard o + blen <= bytes.count else { return nil }
      let pad = rosterLen % 8
      if pad != 0, bytes[o + blen - 1] >> pad != 0 { return nil }
      for s in 0..<rosterLen {
        if (bytes[o + (s >> 3)] >> (s & 7)) & 1 != 0 { slots.append(s) }
      }
      o += blen
      guard slots.count == count else { return nil }
    } else if addrMode == addrAll {
      guard count == rosterLen else { return nil }
      slots = Array(0..<rosterLen)
    } else { return nil }
    off = o
    return slots
  }

  private static func readTagged(
    _ bytes: UnsafeRawBufferPointer,
    _ off: inout Int,
    basePose: Pose
  ) -> Pose? {
    guard off < bytes.count else { return nil }
    let b0 = bytes[off]
    let tag = b0 & 3
    if tag == tagDxyz || tag == tagDxyzYaw {
      guard off + 2 <= bytes.count else { return nil }
      let word = UInt16(bytes[off]) | (UInt16(bytes[off + 1]) << 8)
      off += 2
      let pdx = UInt8((word >> 2) & 0x7F)
      let pdz = UInt8((word >> 9) & 0x7F)
      var yaw = basePose.yaw
      if tag == tagDxyzYaw {
        guard off < bytes.count else { return nil }
        yaw = bytes[off]; off += 1
      }
      return addDelta(basePose, dx: unpackI7(pdx), dz: unpackI7(pdz), yaw: yaw)
    }
    if tag == tagYaw {
      guard b0 == tagYaw else { return nil }
      off += 1
      guard off < bytes.count else { return nil }
      let yaw = bytes[off]; off += 1
      return Pose(x: basePose.x, z: basePose.z, yaw: yaw)
    }
    if tag == tagAbs {
      guard b0 == tagAbs else { return nil }
      off += 1
      guard let x = readI24(bytes, &off), let z = readI24(bytes, &off), off < bytes.count else {
        return nil
      }
      let yaw = bytes[off]; off += 1
      return Pose(x: x, z: z, yaw: yaw)
    }
    return nil
  }

  private static func readFull(_ bytes: UnsafeRawBufferPointer, _ off: inout Int) -> Pose? {
    guard off + 7 <= bytes.count else { return nil }
    guard let x = readI24(bytes, &off), let z = readI24(bytes, &off) else { return nil }
    let yaw = bytes[off]; off += 1
    return Pose(x: x, z: z, yaw: yaw)
  }
}

#if DEBUG
extension MultiplayerMotion {
  /// Focused self-tests (interop hex + reset/atomic semantics). Not run by this edit.
  public static func runFocusedTests() -> Bool {
    func hex(_ s: String) -> Data {
      var d = Data()
      var i = s.startIndex
      while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        d.append(UInt8(s[i..<j], radix: 16)!)
        i = j
      }
      return d
    }
    let listYaw = hex("04030201080706050c0b0a09000100014d")
    let allYaw = hex("04030201080706050c0b0a090201014d")
    let signedList = hex("01000000020000000300000000010030f6")

    let m = MultiplayerMotion()
    guard m.reset(roster: 0x0102_0304, tick: 0x0506_0708, poses: [[100, 200, 50], [300, 400, 60]])
    else { return false }
    var visits: [(Int, Float, Float, Float)] = []
    guard m.decode(listYaw, capacity: 8, visit: { slot, xz, yaw in
      visits.append((slot, xz.x, xz.y, yaw))
    }) else { return false }
    guard visits.count == 1, visits[0].0 == 0,
      abs(visits[0].1 - 1) < 1e-5, abs(visits[0].2 - 2) < 1e-5,
      abs(visits[0].3 - Float(77) * .pi / 128) < 1e-5 else { return false }
    // Same packet again: base tick advanced → reject.
    guard m.decode(listYaw, capacity: 8, visit: { _, _, _ in }) == false else { return false }

    // Unchanged quantization: visit skipped, tick not advanced, packet reusable.
    let same = MultiplayerMotion()
    guard same.reset(
      roster: 0x0102_0304, tick: 0x0506_0708, poses: [[100, 200, 77], [300, 400, 60]])
    else { return false }
    var n = 0
    guard same.decode(listYaw, capacity: 2, visit: { _, _, _ in n += 1 }), n == 0 else {
      return false
    }
    guard same.decode(listYaw, capacity: 2, visit: { _, _, _ in }) else { return false }

    // reset rejects invalid tuples; capacity / ALL path.
    guard m.reset(roster: 0, tick: 0, poses: []) == false else { return false }
    guard m.reset(roster: 0, tick: 0, poses: [[1 << 23, 0, 0]]) == false else { return false }
    guard m.reset(roster: 0, tick: 0, poses: [[0, 0, 256]]) == false else { return false }
    guard m.reset(roster: 0x0102_0304, tick: 0x0506_0708, poses: [[100, 200, 50]]) else {
      return false
    }
    var yaw: Float = 0
    guard m.decode(allYaw, capacity: 2, visit: { _, xz, y in
      guard abs(xz.x - 1) < 1e-5, abs(xz.y - 2) < 1e-5 else { fatalError("units") }
      yaw = y
    }), abs(yaw - Float(77) * .pi / 128) < 1e-5 else { return false }

    // Signed delta; reserved flag leaves state intact.
    let s = MultiplayerMotion()
    guard s.reset(roster: 1, tick: 2, poses: [[0, 0, 0], [0, 0, 0]]) else { return false }
    var reserved = listYaw
    reserved[12] |= 0x08
    guard s.decode(reserved, capacity: 4, visit: { _, _, _ in fatalError("visit") }) == false
    else { return false }
    var signedVisits = 0
    guard s.decode(signedList, capacity: 4, visit: { slot, xz, y in
      signedVisits += 1
      guard slot == 0, abs(xz.x - 0.12) < 1e-5, abs(xz.y - (-0.05)) < 1e-5, y == 0 else {
        fatalError("signed")
      }
    }), signedVisits == 1 else { return false }

    // reset copies rows (no alias into caller arrays).
    let row = [100, 200, 50] as [Int]
    var rows: [[Int]] = [row, [300, 400, 60]]
    let copy = MultiplayerMotion()
    guard copy.reset(roster: 0x0102_0304, tick: 0x0506_0708, poses: rows) else { return false }
    rows[0][0] = 999
    rows[1][2] = 1
    visits = []
    guard copy.decode(listYaw, capacity: 4, visit: { slot, xz, yaw in
      visits.append((slot, xz.x, xz.y, yaw))
    }), visits.count == 1 else { return false }

    return true
  }
}
#endif
