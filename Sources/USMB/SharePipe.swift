// SPDX-License-Identifier: Apache-2.0
#if canImport(CryptoKit)
import Foundation

/// A single interim STATUS_PENDING may be unsigned (MS-SMB2 3.3.4.2).
/// Treat it solely as sequencing metadata; no application bytes or credits
/// are consumed until a matching final response is validated in the chosen mode.
struct SMBPipeReply: Sendable {
    struct Pending: Sendable {
        let asyncID: UInt64
        let credits: UInt16
    }
    let packet: Data
    let pending: Pending?

    struct Receiver {
        let request: SMB2Header
        private var pending: Pending?
        private var finished = false
        init(request: SMB2Header) { self.request = request }

        mutating func receive(_ packet: Data) throws -> SMBPipeReply? {
            guard !finished else { throw USMBError.correlationMismatch }
            if try SMB2Header(decoding: packet).status == .pending {
                guard pending == nil else { throw USMBError.correlationMismatch }
                pending = try SMBPipeReply.pending(packet, request: request)
                return nil
            }
            finished = true
            return SMBPipeReply(packet: packet, pending: pending)
        }
    }

    static func pending(_ packet: Data, request: SMB2Header) throws -> Pending {
        let h = try SMB2Header(decoding: packet)
        let r = WireReader(packet)
        guard [.ioctl, .read].contains(request.command), h.command == request.command,
              h.messageID == request.messageID, h.sessionID == request.sessionID,
              h.status == .pending, h.flags == 3, h.nextCommand == 0,
              r.count == 73, r.le(64, as: UInt16.self) == 9,
              r.le(66, as: UInt16.self) == 0, r.le(68, as: UInt32.self) == 0
        else { throw USMBError.correlationMismatch }
        let id = r.le(32, as: UInt64.self)
        guard id != 0 else { throw USMBError.correlationMismatch }
        // Only one credit was requested. Never amplify an unsigned grant.
        return Pending(asyncID: id, credits: min(h.credits, 1))
    }

    func verified(exchange: SMB2ReadExchange, command: SMB2Command, key: any SMB21WireProtection) throws -> (SMB2Header, UInt16) {
        if let pending {
            let h = try SMB2Header(decoding: packet)
            guard h.command == command, h.messageID == exchange.messageID,
                  h.sessionID == exchange.sessionID, h.nextCommand == 0,
                  WireReader(packet).le(32, as: UInt64.self) == pending.asyncID,
                  h.status != .pending, h.credits == 0 else { throw USMBError.correlationMismatch }
            guard h.flags == (key.responseFlags | 2) else { throw USMBError.invalidSignature }
            try key.verify(packet)
            return (h, pending.credits)
        }
        let h = try exchange.verified(packet, command: command, key: key)
        return (h, h.credits)
    }
}

/// Only the fixed srvsvc pipe on the session's restricted IPC$ tree. The requested
/// FILE_WRITE_DATA permission is for the named-pipe RPC transport, never disk.
struct SMBSharePipeOpen {
    let exchange: SMB2ReadExchange
    func encode(using key: any SMB21WireProtection) throws -> Data {
        var w = exchange.request(.create)
        var name = WireWriter()
        for code in "srvsvc".utf16 { name.put(code) }
        w.put(UInt16(57)); w.put(UInt8(0)); w.put(UInt8(0)); w.put(UInt32(2))
        w.put(UInt64(0)); w.put(UInt64(0))
        w.put(UInt32(0x0012_019f)); w.put(UInt32(0)); w.put(UInt32(3))
        w.put(UInt32(1)); w.put(UInt32(0))
        w.put(UInt16(120)); w.put(UInt16(name.data.count)); w.put(UInt32(0)); w.put(UInt32(0))
        w.data.append(name.data)
        return try key.sign(w.data)
    }
    func decode(_ packet: Data, using key: any SMB21WireProtection) throws -> (SMB2ReadFileID, UInt16) {
        let header = try exchange.verified(packet, command: .create, key: key)
        guard header.status == .success else { throw USMBError.serverStatus(header.status) }
        let r = WireReader(packet)
        guard r.count == 152, r.le(64, as: UInt16.self) == 89,
              // A fixed named pipe open allocates a pipe instance, not a disk
              // file. Samba reports action 0 while Windows reports 1.
              r.data[66] == 0, r.le(68, as: UInt32.self) <= 1,
              r.le(144, as: UInt32.self) == 0, r.le(148, as: UInt32.self) == 0
        else { throw SMBShareEnumerationError.malformedRPC }
        let id = SMB2ReadFileID(persistent: r.le(128), volatile: r.le(136))
        guard id.valid else { throw SMBShareEnumerationError.malformedRPC }
        return (id, header.credits)
    }
}

/// FSCTL_PIPE_TRANSCEIVE, only for the private pipe codec.
struct SMBSharePipeExchange {
    static let code: UInt32 = 0x0011_c017
    let exchange: SMB2ReadExchange
    let pipe: SMB2ReadFileID
    let maximum: Int
    let payload: Data
    func encode(using key: any SMB21WireProtection) throws -> Data {
        guard pipe.valid, (128...65_536).contains(maximum), (16...4280).contains(payload.count)
        else { throw SMBShareEnumerationError.limitExceeded }
        var w = exchange.request(.ioctl)
        w.put(UInt16(57)); w.put(UInt16(0)); w.put(Self.code); pipe.write(to: &w)
        w.put(UInt32(120)); w.put(UInt32(payload.count)); w.put(UInt32(0))
        w.put(UInt32(120)); w.put(UInt32(0)); w.put(UInt32(maximum))
        w.put(UInt32(1)); w.put(UInt32(0)); w.data.append(payload)
        return try key.sign(w.data)
    }
    func decode(_ reply: SMBPipeReply, using key: any SMB21WireProtection) throws -> (Data, UInt16) {
        let (header, credits) = try reply.verified(exchange: exchange, command: .ioctl, key: key)
        let packet = reply.packet
        guard header.status == .success || header.status.rawValue == 0x8000_0005
        else { throw USMBError.serverStatus(header.status) }
        let r = WireReader(packet)
        guard r.count >= 112, r.le(64, as: UInt16.self) == 49,
              r.le(68, as: UInt32.self) == Self.code, r.le(72, as: UInt64.self) == pipe.persistent,
              r.le(80, as: UInt64.self) == pipe.volatile else { throw SMBShareEnumerationError.malformedRPC }
        let offset = Int(r.le(96, as: UInt32.self)), count = Int(r.le(100, as: UInt32.self))
        guard offset >= 112, offset <= r.count, (1...maximum).contains(count),
              count <= r.count - offset else { throw SMBShareEnumerationError.malformedRPC }
        return (r.data.subdata(in: offset..<(offset + count)), credits)
    }
}

/// A continuation reads only the pipe tied to the current IPC$ operation.
/// STATUS_BUFFER_OVERFLOW is a valid partial read, not success on its own.
func decodeSMBPipeRead(_ reply: SMBPipeReply, request: SMB2BoundedRead, key: any SMB21WireProtection) throws -> (Data, UInt16) {
    let (h, credits) = try reply.verified(exchange: request.exchange, command: .read, key: key)
    guard h.status == .success || h.status.rawValue == 0x8000_0005 else { throw USMBError.serverStatus(h.status) }
    let r = WireReader(reply.packet)
    guard r.count >= 80, r.le(64, as: UInt16.self) == 17 else { throw SMBShareEnumerationError.malformedRPC }
    let offset = Int(r.data[66]), count = Int(r.le(68, as: UInt32.self))
    guard offset >= 80, offset <= r.count, (1...request.count).contains(count),
          count <= r.count - offset else { throw SMBShareEnumerationError.malformedRPC }
    return (r.data.subdata(in: offset..<(offset + count)), credits)
}
#endif
