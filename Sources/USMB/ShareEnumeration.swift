// SPDX-License-Identifier: Apache-2.0
import Foundation

/// A normal, visible disk share returned by the server's authenticated list.
/// This is not a guarantee that subsequent tree connection will be permitted.
public struct SMBListedShare: Equatable, Sendable, Codable {
    public let name: String
    public let remark: String?
}

public enum SMBShareEnumerationError: Error, Equatable, Sendable {
    case invalidEndpoint, unsupportedTrust, malformedRPC, rejectedBind
    case rpcFault(UInt32), serverStatus(UInt32), limitExceeded, incompleteEnumeration
}

/// Narrow MS-SRVS NetrShareEnum level 1 codec (NDR32 little endian).
/// No arbitrary RPC operation, destination, or caller-supplied stub.
enum SMBShareRPC {
    static let maximumStub = 1_048_576
    static let maximumEntries = 4096
    static let maximumPages = 64
    static let maximumFragment = 4280
    static let serverSyntax = Data([0xc8,0x4f,0x32,0x4b,0x70,0x16,0xd3,0x01,0x12,0x78,0x5a,0x47,0xbf,0x6e,0xe1,0x88,3,0,0,0])
    static let ndrSyntax = Data([0x04,0x5d,0x88,0x8a,0xeb,0x1c,0xc9,0x11,0x9f,0xe8,0x08,0x00,0x2b,0x10,0x48,0x60,2,0,0,0])

    static func packet(type: UInt8, call: UInt32, body: Data) -> Data {
        var w = WireWriter()
        w.data.append(contentsOf: [5,0,type,3,0x10,0,0,0])
        w.put(UInt16(16 + body.count)); w.put(UInt16(0)); w.put(call)
        w.data.append(body)
        return w.data
    }
    static func bind(call: UInt32) -> Data {
        var w = WireWriter()
        w.put(UInt16(maximumFragment)); w.put(UInt16(maximumFragment)); w.put(UInt32(0))
        w.data.append(contentsOf: [1,0,0,0]); w.put(UInt16(0)); w.data.append(contentsOf: [1,0])
        w.data.append(serverSyntax); w.data.append(ndrSyntax)
        return packet(type: 11, call: call, body: w.data)
    }
    static func enumerate(call: UInt32, resume: UInt32, preferred: UInt32 = 16_384) -> Data {
        var stub = WireWriter()
        // NULL server name means this server on the authenticated pipe.
        // Inline ref InfoStruct, level/discriminant, deferred container.
        let fields: [UInt32] = [0,1,1,0x20000,0,0,preferred,0x20004,resume]
        for value in fields { stub.put(value) }
        var body = WireWriter()
        body.put(UInt32(stub.data.count)); body.put(UInt16(0)); body.put(UInt16(15))
        body.data.append(stub.data)
        return packet(type: 0, call: call, body: body.data)
    }
    struct Fragment {
        let type: UInt8, flags: UInt8
        let body: Data
    }
    static func takeFragment(from buffer: inout Data, call: UInt32, limit: Int = maximumFragment) throws -> Fragment? {
        guard buffer.count >= 16 else { return nil }
        let r = WireReader(buffer)
        let length = Int(r.le(8, as: UInt16.self))
        guard r.data[0] == 5, r.data[1] == 0, r.data[3] & ~UInt8(3) == 0,
              r.le(4, as: UInt32.self) == 0x10, (16...limit).contains(length),
              r.le(10, as: UInt16.self) == 0, r.le(12, as: UInt32.self) == call
        else { throw SMBShareEnumerationError.malformedRPC }
        guard buffer.count >= length else { return nil }
        let fragment = Fragment(type: r.data[2], flags: r.data[3], body: r.data.subdata(in: 16..<length))
        buffer = Data(buffer.dropFirst(length))
        return fragment
    }
    static func verifyBind(_ fragment: Fragment) throws -> (send: Int, receive: Int) {
        guard fragment.type == 12, fragment.flags == 3 else { throw SMBShareEnumerationError.rejectedBind }
        let r = WireReader(fragment.body)
        guard r.count >= 16 else { throw SMBShareEnumerationError.malformedRPC }
        let tx = Int(r.le(0, as: UInt16.self)), rx = Int(r.le(2, as: UInt16.self))
        let addressLength = Int(r.le(8, as: UInt16.self))
        let result = (10 + addressLength + 3) & ~3
        guard tx >= 128, rx >= 128, result <= r.count - 28,
              r.data[result] == 1, r.le(result+4, as: UInt16.self) == 0,
              r.le(result+6, as: UInt16.self) == 0,
              r.data.subdata(in: (result+8)..<(result+28)) == ndrSyntax,
              result + 28 == r.count
        else { throw SMBShareEnumerationError.rejectedBind }
        return (min(rx, maximumFragment), min(tx, maximumFragment))
    }

    struct Page {
        let shares: [SMBListedShare]
        let entryCount: Int
        let resume: UInt32?
        let more: Bool
    }
    private struct NDR {
        let bytes: Data
        var offset = 0
        mutating func uint() throws -> UInt32 {
            let aligned = (offset + 3) & ~3
            guard aligned <= bytes.count - 4 else { throw SMBShareEnumerationError.malformedRPC }
            offset = aligned + 4
            return WireReader(bytes).le(aligned)
        }
        mutating func string(maximum: Int) throws -> String {
            let max = Int(try uint()), start = try uint(), count = Int(try uint())
            guard start == 0, (1...maximum).contains(count), max >= count, max <= maximum,
                  offset <= bytes.count, count <= (bytes.count - offset) / 2
            else { throw SMBShareEnumerationError.malformedRPC }
            let data = bytes.subdata(in: offset..<(offset + count * 2)); offset += count * 2
            guard data.suffix(2) == Data([0,0]),
                  let result = String(data: data.dropLast(2), encoding: .utf16LittleEndian),
                  !result.contains("\0") else { throw SMBShareEnumerationError.malformedRPC }
            return result
        }
    }
    static func decodePage(_ stub: Data) throws -> Page {
        guard stub.count <= maximumStub else { throw SMBShareEnumerationError.limitExceeded }
        var decoder = NDR(bytes: stub)
        guard try decoder.uint() == 1, try decoder.uint() == 1, try decoder.uint() != 0
        else { throw SMBShareEnumerationError.malformedRPC }
        let entries = Int(try decoder.uint())
        let ptr = try decoder.uint()
        guard entries <= maximumEntries, entries == 0 || ptr != 0 else {
            throw SMBShareEnumerationError.limitExceeded
        }
        var fixed: [(UInt32, UInt32, UInt32)] = []
        if ptr != 0 {
            guard try decoder.uint() == UInt32(entries) else { throw SMBShareEnumerationError.malformedRPC }
            for _ in 0..<entries {
                let name = try decoder.uint(), type = try decoder.uint(), remark = try decoder.uint()
                guard name != 0 else { throw SMBShareEnumerationError.malformedRPC }
                fixed.append((name, type, remark))
            }
        }
        var shares = [SMBListedShare]()
        for (_, type, remarkPtr) in fixed {
            let name = try decoder.string(maximum: 256)
            let remark = remarkPtr == 0 ? nil : try decoder.string(maximum: 8192)
            // STYPE_DISKTREE only, no special/temporary administrative or hidden
            // share names. Ignore the reserved cluster bits as MS-SRVS specifies.
            guard type & ~UInt32(0x0e00_0000) == 0, !name.hasSuffix("$") else { continue }
            guard !name.isEmpty, name.utf16.count <= 80,
                  !name.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 || "\\/:*?\"<>|[]+=;,".unicodeScalars.contains($0) }),
                  name != ".", name != ".." else { throw SMBShareEnumerationError.malformedRPC }
            shares.append(.init(name: name, remark: remark))
        }
        let total = Int(try decoder.uint())
        let resumePointer = try decoder.uint()
        let resume = resumePointer == 0 ? nil : try decoder.uint()
        let status = try decoder.uint()
        guard decoder.offset == stub.count else { throw SMBShareEnumerationError.malformedRPC }
        guard status == 0 || status == 234 else { throw SMBShareEnumerationError.serverStatus(status) }
        guard total >= entries else { throw SMBShareEnumerationError.malformedRPC }
        if status == 234, entries == 0 || resume == nil || resume == 0 {
            throw SMBShareEnumerationError.incompleteEnumeration
        }
        return Page(shares: shares, entryCount: entries, resume: resume, more: status == 234)
    }
}
