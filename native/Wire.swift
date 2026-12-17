import Foundation

enum MultiplayerWire {
  enum Error: Swift.Error { case invalidFrame }
  enum Frame {
    case message([String: Any])
    case motion(Data)
  }

  private static func convert(_ data: Data,
                              using convert: (UnsafePointer<UInt8>?, Int) -> DGWireBuffer) throws -> (Data, Bool) {
    let result = data.withUnsafeBytes { convert($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
    guard let bytes = result.data else { throw Error.invalidFrame }
    defer { dg_wire_free(result) }
    return (Data(bytes: bytes, count: result.len), result.is_motion)
  }

  static func encode(_ payload: [String: Any]) throws -> Data {
    try convert(JSONSerialization.data(withJSONObject: payload), using: dg_wire_encode).0
  }

  static func decode(_ data: Data) throws -> Frame {
    let (body, isMotion) = try convert(data, using: dg_wire_decode)
    if isMotion { return .motion(body) }
    guard let value = try JSONSerialization.jsonObject(with: body) as? [String: Any] else { throw Error.invalidFrame }
    return .message(value)
  }
}

/// Bounded MessagePack subset: maps/arrays (string keys), null, bool, UTF-8 string, integers.
enum PackedFields {
  enum Error: Swift.Error { case invalid }

  private static let maxBytes = 1_048_576
  private static let maxDepth = 24
  private static let maxCount = 65_536

  static func decode(_ data: Data) throws -> Any {
    guard data.count <= maxBytes, !data.isEmpty else { throw Error.invalid }
    return try data.withUnsafeBytes { raw -> Any in
      guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
        throw Error.invalid
      }
      var pos = 0
      let value = try read(base, raw.count, &pos, depth: 0)
      guard pos == raw.count else { throw Error.invalid }
      return value
    }
  }

  private static func need(_ end: Int, _ pos: inout Int, _ n: Int) throws {
    guard n >= 0, pos <= end, end - pos >= n else { throw Error.invalid }
  }

  private static func take(_ base: UnsafePointer<UInt8>, _ end: Int, _ pos: inout Int) throws -> UInt8 {
    try need(end, &pos, 1)
    let b = base[pos]
    pos += 1
    return b
  }

  private static func u16(_ base: UnsafePointer<UInt8>, _ end: Int, _ pos: inout Int) throws -> UInt16 {
    try need(end, &pos, 2)
    let v = (UInt16(base[pos]) << 8) | UInt16(base[pos + 1])
    pos += 2
    return v
  }

  private static func u32(_ base: UnsafePointer<UInt8>, _ end: Int, _ pos: inout Int) throws -> UInt32 {
    try need(end, &pos, 4)
    let v = (UInt32(base[pos]) << 24)
      | (UInt32(base[pos + 1]) << 16)
      | (UInt32(base[pos + 2]) << 8)
      | UInt32(base[pos + 3])
    pos += 4
    return v
  }

  private static func u64(_ base: UnsafePointer<UInt8>, _ end: Int, _ pos: inout Int) throws -> UInt64 {
    try need(end, &pos, 8)
    var v: UInt64 = 0
    for i in 0..<8 {
      v = (v << 8) | UInt64(base[pos + i])
    }
    pos += 8
    return v
  }

  private static func readString(
    _ base: UnsafePointer<UInt8>, _ end: Int, _ pos: inout Int, _ len: Int
  ) throws -> String {
    guard len >= 0 else { throw Error.invalid }
    try need(end, &pos, len)
    let buf = UnsafeBufferPointer(start: base.advanced(by: pos), count: len)
    guard let s = String(bytes: buf, encoding: .utf8) else { throw Error.invalid }
    pos += len
    return s
  }

  private static func readArray(
    _ base: UnsafePointer<UInt8>, _ end: Int, _ pos: inout Int, _ count: Int, depth: Int
  ) throws -> [Any] {
    guard count >= 0, count <= maxCount else { throw Error.invalid }
    try need(end, &pos, count)
    var items: [Any] = []
    items.reserveCapacity(count)
    for _ in 0..<count {
      items.append(try read(base, end, &pos, depth: depth + 1))
    }
    return items
  }

  private static func readMap(
    _ base: UnsafePointer<UInt8>, _ end: Int, _ pos: inout Int, _ count: Int, depth: Int
  ) throws -> [String: Any] {
    guard count >= 0, count <= maxCount else { throw Error.invalid }
    try need(end, &pos, count * 2)
    var map: [String: Any] = [:]
    map.reserveCapacity(count)
    for _ in 0..<count {
      let keyVal = try read(base, end, &pos, depth: depth + 1)
      guard let key = keyVal as? String else { throw Error.invalid }
      if map[key] != nil { throw Error.invalid }
      map[key] = try read(base, end, &pos, depth: depth + 1)
    }
    return map
  }

  private static func boundedCount(_ n: UInt32) throws -> Int {
    guard n <= UInt32(maxCount) else { throw Error.invalid }
    return Int(n)
  }

  private static func read(
    _ base: UnsafePointer<UInt8>, _ end: Int, _ pos: inout Int, depth: Int
  ) throws -> Any {
    guard depth <= maxDepth else { throw Error.invalid }
    let b = try take(base, end, &pos)

    if b <= 0x7f { return NSNumber(value: Int(b)) }
    if b >= 0xe0 { return NSNumber(value: Int(Int8(bitPattern: b))) }
    if (b & 0xe0) == 0xa0 { return try readString(base, end, &pos, Int(b & 0x1f)) }
    if (b & 0xf0) == 0x90 { return try readArray(base, end, &pos, Int(b & 0x0f), depth: depth) }
    if (b & 0xf0) == 0x80 { return try readMap(base, end, &pos, Int(b & 0x0f), depth: depth) }

    switch b {
    case 0xc0: return NSNull()
    case 0xc2: return false
    case 0xc3: return true
    case 0xcc:
      return NSNumber(value: try take(base, end, &pos))
    case 0xcd:
      return NSNumber(value: try u16(base, end, &pos))
    case 0xce:
      return NSNumber(value: try u32(base, end, &pos))
    case 0xcf:
      return NSNumber(value: try u64(base, end, &pos))
    case 0xd0:
      return NSNumber(value: Int8(bitPattern: try take(base, end, &pos)))
    case 0xd1:
      return NSNumber(value: Int16(bitPattern: try u16(base, end, &pos)))
    case 0xd2:
      return NSNumber(value: Int32(bitPattern: try u32(base, end, &pos)))
    case 0xd3:
      return NSNumber(value: Int64(bitPattern: try u64(base, end, &pos)))
    case 0xd9:
      return try readString(base, end, &pos, Int(try take(base, end, &pos)))
    case 0xda:
      return try readString(base, end, &pos, Int(try u16(base, end, &pos)))
    case 0xdb:
      let n = try u32(base, end, &pos)
      guard n <= UInt32(maxBytes) else { throw Error.invalid }
      return try readString(base, end, &pos, Int(n))
    case 0xdc:
      return try readArray(base, end, &pos, Int(try u16(base, end, &pos)), depth: depth)
    case 0xdd:
      return try readArray(base, end, &pos, try boundedCount(try u32(base, end, &pos)), depth: depth)
    case 0xde:
      return try readMap(base, end, &pos, Int(try u16(base, end, &pos)), depth: depth)
    case 0xdf:
      return try readMap(base, end, &pos, try boundedCount(try u32(base, end, &pos)), depth: depth)
    default:
      throw Error.invalid
    }
  }

#if DEBUG
  /// Smoke checks for a listing-shaped fixture and common rejects. Foundation only.
  static func selfTest() {
    // {"kind":"listing","rooms":[{"id":"a","seats":2,"open":true},{"id":"b","seats":0,"open":false}],"next":null}
    let listing: [UInt8] = [
      0x83,
      0xa4, 0x6b, 0x69, 0x6e, 0x64,
      0xa7, 0x6c, 0x69, 0x73, 0x74, 0x69, 0x6e, 0x67,
      0xa5, 0x72, 0x6f, 0x6f, 0x6d, 0x73,
      0x92,
      0x83,
      0xa2, 0x69, 0x64, 0xa1, 0x61,
      0xa5, 0x73, 0x65, 0x61, 0x74, 0x73, 0x02,
      0xa4, 0x6f, 0x70, 0x65, 0x6e, 0xc3,
      0x83,
      0xa2, 0x69, 0x64, 0xa1, 0x62,
      0xa5, 0x73, 0x65, 0x61, 0x74, 0x73, 0x00,
      0xa4, 0x6f, 0x70, 0x65, 0x6e, 0xc2,
      0xa4, 0x6e, 0x65, 0x78, 0x74, 0xc0,
    ]
    let root = try! decode(Data(listing)) as! [String: Any]
    precondition((root["kind"] as? String) == "listing")
    precondition(root["next"] is NSNull)
    let rooms = root["rooms"] as! [Any]
    precondition(rooms.count == 2)
    let first = rooms[0] as! [String: Any]
    precondition((first["id"] as? String) == "a")
    precondition((first["seats"] as? NSNumber)?.intValue == 2)
    precondition((first["open"] as? Bool) == true)
    let second = rooms[1] as! [String: Any]
    precondition((second["open"] as? Bool) == false)

    func rejects(_ bytes: [UInt8]) {
      precondition((try? decode(Data(bytes))) == nil)
    }
    rejects([])
    rejects([0x01, 0x02])
    rejects([0x91])
    rejects([0x82, 0xa1, 0x6b, 0x01, 0xa1, 0x6b, 0x02])
    rejects([0xa2, 0xc3, 0x28])
    rejects([0xca, 0x00, 0x00, 0x00, 0x00])
    rejects([0xcb, 0, 0, 0, 0, 0, 0, 0, 0])
    rejects([0xc4, 0x01, 0x00])
    rejects([0x81, 0x01, 0x02])
    rejects([0xdd, 0x00, 0x01, 0x00, 0x01])
    var deep = [UInt8](repeating: 0x91, count: 25)
    deep.append(0x90)
    rejects(deep)
    precondition((try? decode(Data(count: maxBytes + 1))) == nil)
  }
#endif
}
