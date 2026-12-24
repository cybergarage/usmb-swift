#if canImport(CryptoKit)
import Foundation
import Network

/// Internal wire codec for a direct disk share. No DFS referrals, named
/// pipes, printers, or SMB3 encryption are supported by this milestone.
enum SMB2TreeWireError: Error, Equatable {
    case invalidSharePath, invalidIdentifier, malformedReply, unsupportedShare
}

struct SMB2SharePath: Equatable, Sendable {
    let server: String
    let share: String

    init(server: String, share: String) throws {
        let hostChars = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        let dnsOrNetBIOS = !server.isEmpty && server.allSatisfy { hostChars.contains($0) }
        let ipv6 = !server.contains("%") && IPv6Address(server) != nil
        guard server.utf16.count < 256, dnsOrNetBIOS || ipv6,
              server != ".", server != "..", !share.isEmpty, share.utf16.count <= 80,
              share != ".", share != "..",
              !share.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7f || "\\/:*?\"<>|[]+=;,".unicodeScalars.contains($0) })
        else { throw SMB2TreeWireError.invalidSharePath }
        self.server = server; self.share = share
    }

    var encoded: Data {
        var writer = WireWriter()
        for code in "\\\\\(server)\\\(share)".utf16 { writer.put(code) }
        return writer.data
    }
}

struct SMB2TreeConnectRequest {
    let messageID: UInt64
    let sessionID: UInt64
    let path: SMB2SharePath
    let supportsMultiCredit: Bool

    func encode(using key: any SMB21WireProtection) throws -> Data {
        guard messageID > 0, sessionID > 0 else { throw SMB2TreeWireError.invalidIdentifier }
        var writer = WireWriter(data: SMB2Header.synchronousRequest(command: .treeConnect,
            messageID: messageID, sessionID: sessionID, creditCharge: supportsMultiCredit ? 1 : 0))
        let bytes = path.encoded
        writer.put(UInt16(9)); writer.put(UInt16(0))
        writer.put(UInt16(72)); writer.put(UInt16(bytes.count)); writer.data.append(bytes)
        return try key.sign(writer.data)
    }
}

struct SMB2TreeConnectReply: Sendable {
    let treeID: UInt32
    let creditsGranted: UInt16
    let shareFlags: UInt32
    let capabilities: UInt32
    let maximalAccess: UInt32

    init(decoding packet: Data, request: SMB2TreeConnectRequest, using key: any SMB21WireProtection, expectedType: UInt8 = 1) throws {
        let header = try SMB2Header(decoding: packet)
        guard header.command == .treeConnect, header.messageID == request.messageID,
              header.sessionID == request.sessionID, header.nextCommand == 0
        else { throw USMBError.correlationMismatch }
        guard header.flags == key.responseFlags else { throw USMBError.invalidSignature }
        try key.verify(packet)
        guard header.status == .success else { throw USMBError.serverStatus(header.status) }
        let bytes = WireReader(packet)
        guard header.treeID != 0, bytes.count == 80, bytes.le(64, as: UInt16.self) == 16
        else { throw SMB2TreeWireError.malformedReply }
        // Only a direct disk share. Reject DFS-capable or encryption-required
        // targets rather than silently treating them as ordinary local paths.
        let flags = bytes.le(68, as: UInt32.self)
        let caps = bytes.le(72, as: UInt32.self)
        guard bytes.data[66] == expectedType, flags & 0x0000_8003 == 0, caps & 0x0000_0008 == 0
        else { throw SMB2TreeWireError.unsupportedShare }
        treeID = header.treeID; creditsGranted = header.credits
        shareFlags = flags; capabilities = caps; maximalAccess = bytes.le(76)
    }
}

struct SMB2TreeDisconnectRequest {
    let messageID: UInt64
    let sessionID: UInt64
    let treeID: UInt32
    let supportsMultiCredit: Bool

    func encode(using key: any SMB21WireProtection) throws -> Data {
        guard messageID > 0, sessionID > 0, treeID > 0 else { throw SMB2TreeWireError.invalidIdentifier }
        var header = SMB2Header.synchronousRequest(command: .treeDisconnect,
            messageID: messageID, sessionID: sessionID, creditCharge: supportsMultiCredit ? 1 : 0)
        var field = WireWriter(); field.put(treeID)
        header.replaceSubrange(36..<40, with: field.data)
        var writer = WireWriter(data: header)
        writer.put(UInt16(4)); writer.put(UInt16(0))
        return try key.sign(writer.data)
    }

    func verifyReply(_ packet: Data, using key: any SMB21WireProtection) throws -> UInt16 {
        let header = try SMB2Header(decoding: packet)
        guard header.command == .treeDisconnect, header.messageID == messageID, header.treeID == treeID,
              header.sessionID == sessionID, header.nextCommand == 0 else { throw USMBError.correlationMismatch }
        guard header.flags == key.responseFlags else { throw USMBError.invalidSignature }
        try key.verify(packet)
        guard header.status == .success else { throw USMBError.serverStatus(header.status) }
        let bytes = WireReader(packet)
        guard bytes.count == 68, bytes.le(64, as: UInt16.self) == 4 else { throw SMB2TreeWireError.malformedReply }
        return header.credits
    }
}
#endif
