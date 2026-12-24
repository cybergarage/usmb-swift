// SPDX-License-Identifier: Apache-2.0
#if canImport(CryptoKit)
import Foundation

enum SMB2ReadWireError: Error, Equatable {
    case invalidRelativePath, invalidRange, malformedReply, unsupportedFile
}

struct SMB2ReadOnlyPath: Sendable {
    let encoded: Data

    init(components: [String]) throws {
        let forbidden = CharacterSet(charactersIn: "\\/:*?\"<>|")
        guard !components.isEmpty, components.count <= 64, components.allSatisfy({ name in
            !name.isEmpty && name.utf16.count <= 255 && name != "." && name != ".."
            && !name.hasSuffix(".") && !name.hasSuffix(" ")
            && !name.unicodeScalars.contains(where: {
                $0.value < 32 || $0.value == 127 || forbidden.contains($0)
            })
        }) else { throw SMB2ReadWireError.invalidRelativePath }
        var path = WireWriter()
        for code in components.joined(separator: "\\").utf16 { path.put(code) }
        guard path.data.count <= 8192 else { throw SMB2ReadWireError.invalidRelativePath }
        encoded = path.data
    }
}

struct SMB2ReadFileID: Sendable, Equatable {
    let persistent: UInt64
    let volatile: UInt64
    var valid: Bool { (persistent != 0 || volatile != 0) && persistent != .max && volatile != .max }
    func write(to writer: inout WireWriter) {
        writer.put(persistent)
        writer.put(volatile)
    }
}

struct SMB2ReadExchange: Sendable {
    let messageID: UInt64
    let sessionID: UInt64
    let treeID: UInt32
    let supportsMultiCredit: Bool

    func request(_ command: SMB2Command) -> WireWriter {
        var bytes = SMB2Header.synchronousRequest(command: command, messageID: messageID, sessionID: sessionID,
                                                   creditCharge: supportsMultiCredit ? 1 : 0)
        var treeField = WireWriter()
        treeField.put(treeID)
        bytes.replaceSubrange(36..<40, with: treeField.data)
        return WireWriter(data: bytes)
    }

    func verified(_ packet: Data, command: SMB2Command, key: any SMB21WireProtection) throws -> SMB2Header {
        let header = try correlated(packet, command: command)
        guard header.flags == key.responseFlags else { throw USMBError.invalidSignature }
        try key.verify(packet)
        return header
    }

    func verified(_ reply: SMB311AuthenticatedReply, command: SMB2Command) throws -> SMB2Header {
        // AEAD and protection-level correlation are already verified. Recheck
        // against this operation's own ID, exact tree and command.
        let header = try correlated(reply.packet, command: command)
        guard header.flags == 1 else { throw USMBError.correlationMismatch }
        return header
    }

    private func correlated(_ packet: Data, command: SMB2Command) throws -> SMB2Header {
        let header = try SMB2Header(decoding: packet)
        guard header.command == command, header.messageID == messageID, header.sessionID == sessionID,
              header.treeID == treeID, header.nextCommand == 0 else { throw USMBError.correlationMismatch }
        return header
    }

}

struct SMB2ReadOnlyOpen: Sendable {
    let exchange: SMB2ReadExchange
    enum Kind: Sendable { case regularFile, directory }
    let kind: Kind
    private let name: Data

    init(exchange: SMB2ReadExchange, path: SMB2ReadOnlyPath) {
        self.exchange = exchange; name = path.encoded; kind = .regularFile
    }

    init(exchange: SMB2ReadExchange, directory: SMB2ReadOnlyPath?) {
        self.exchange = exchange; name = directory?.encoded ?? Data(); kind = .directory
    }

    // MS-SMB2 2.2.13: CREATE is the wire verb even for an existing-file open.
    func encode(using key: any SMB21WireProtection) throws -> Data {
        try key.sign(encodeForEncryption())
    }

    /// Inner SMB message for the encrypted transform; not a plaintext send path.
    func encodeForEncryption() throws -> Data {
        var bytes = exchange.request(.create)
        bytes.put(UInt16(57))
        bytes.put(UInt8(0)) // SecurityFlags
        bytes.put(UInt8(0)) // No oplock
        bytes.put(UInt32(2)) // Impersonation
        bytes.put(UInt64(0)); bytes.put(UInt64(0))
        bytes.put(UInt32(0x0000_0081)) // FILE_READ_DATA / FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES
        bytes.put(UInt32(0))
        bytes.put(UInt32(7)) // Read/write/delete sharing, not requested access rights.
        bytes.put(UInt32(1)) // FILE_OPEN: fail if the file does not exist.
        // FILE_OPEN_REPARSE_POINT with FILE_NON_DIRECTORY_FILE or FILE_DIRECTORY_FILE.
        bytes.put(UInt32(kind == .regularFile ? 0x0020_0040 : 0x0020_0001))
        bytes.put(UInt16(120)); bytes.put(UInt16(name.count))
        bytes.put(UInt32(0)); bytes.put(UInt32(0)) // No create contexts.
        if name.isEmpty { bytes.put(UInt8(0)) } // Root: no name, Buffer still present.
        else { bytes.data.append(name) }
        return bytes.data
    }

    // MS-SMB2 2.2.14: only an existing, regular file with no contexts.
    func decode(_ packet: Data, using key: any SMB21WireProtection) throws -> (id: SMB2ReadFileID, size: UInt64, credits: UInt16) {
        try decodeVerified(packet, header: exchange.verified(packet, command: .create, key: key))
    }

    func decode(_ reply: SMB311AuthenticatedReply) throws -> (id: SMB2ReadFileID, size: UInt64, credits: UInt16) {
        try decodeVerified(reply.packet, header: exchange.verified(reply, command: .create))
    }

    private func decodeVerified(_ packet: Data, header: SMB2Header) throws -> (id: SMB2ReadFileID, size: UInt64, credits: UInt16) {
        guard header.status == .success else { throw USMBError.serverStatus(header.status) }
        let reader = WireReader(packet)
        guard reader.count == 152, reader.le(64, as: UInt16.self) == 89,
              reader.data[66] == 0, reader.data[67] == 0,
              reader.le(68, as: UInt32.self) == 1,
              reader.le(144, as: UInt32.self) == 0, reader.le(148, as: UInt32.self) == 0
        else { throw SMB2ReadWireError.malformedReply }
        let attributes = reader.le(120, as: UInt32.self)
        guard attributes & 0x0000_0400 == 0,
              (attributes & 0x10 != 0) == (kind == .directory)
        else { throw SMB2ReadWireError.unsupportedFile }
        let id = SMB2ReadFileID(persistent: reader.le(128), volatile: reader.le(136))
        guard id.valid else { throw SMB2ReadWireError.malformedReply }
        return (id, reader.le(112), header.credits)
    }
}

struct SMB2BoundedRead: Sendable {
    static let maximumChunk = 65_536
    let exchange: SMB2ReadExchange
    let file: SMB2ReadFileID
    let offset: UInt64
    let count: Int

    init(exchange: SMB2ReadExchange, file: SMB2ReadFileID, offset: UInt64, count: Int) throws {
        guard file.valid, (1...Self.maximumChunk).contains(count), offset <= UInt64.max - UInt64(count)
        else { throw SMB2ReadWireError.invalidRange }
        self.exchange = exchange; self.file = file; self.offset = offset; self.count = count
    }

    func encode(using key: any SMB21WireProtection) throws -> Data {
        try key.sign(encodeForEncryption())
    }

    /// Inner SMB message for the encrypted transform; not a plaintext send path.
    func encodeForEncryption() throws -> Data {
        var bytes = exchange.request(.read)
        bytes.put(UInt16(49)); bytes.put(UInt8(0)); bytes.put(UInt8(0))
        bytes.put(UInt32(count)); bytes.put(offset)
        file.write(to: &bytes)
        bytes.put(UInt32(0)); bytes.put(UInt32(0)); bytes.put(UInt32(0))
        bytes.put(UInt16(0)); bytes.put(UInt16(0)); bytes.put(UInt8(0))
        return bytes.data
    }

    func decode(_ packet: Data, using key: any SMB21WireProtection) throws -> (data: Data, credits: UInt16) {
        try decodeVerified(packet, header: exchange.verified(packet, command: .read, key: key))
    }

    func decode(_ reply: SMB311AuthenticatedReply) throws -> (data: Data, credits: UInt16) {
        try decodeVerified(reply.packet, header: exchange.verified(reply, command: .read))
    }

    private func decodeVerified(_ packet: Data, header: SMB2Header) throws -> (data: Data, credits: UInt16) {
        let reader = WireReader(packet)
        if header.status.rawValue == 0xc000_0011 { // STATUS_END_OF_FILE
            // SMB2.1 ERROR response: 8 fixed bytes and Buffer[1] even with zero byte count.
            guard reader.count >= 73, reader.le(64, as: UInt16.self) == 9,
                  reader.le(66, as: UInt16.self) == 0 else { throw SMB2ReadWireError.malformedReply }
            let length = Int(reader.le(68, as: UInt32.self))
            guard reader.count == 72 + max(1, length) else { throw SMB2ReadWireError.malformedReply }
            return (Data(), header.credits)
        }
        guard header.status == .success else { throw USMBError.serverStatus(header.status) }
        guard reader.count >= 80, reader.le(64, as: UInt16.self) == 17 else { throw SMB2ReadWireError.malformedReply }
        let start = Int(reader.data[66])
        let length = Int(reader.le(68, as: UInt32.self))
        guard (1...count).contains(length), start >= 80, start <= reader.count,
              length <= reader.count - start else { throw SMB2ReadWireError.malformedReply }
        return (reader.data.subdata(in: start..<(start + length)), header.credits)
    }
}

struct SMB2ReadFileClose: Sendable {
    let exchange: SMB2ReadExchange
    let file: SMB2ReadFileID

    func encode(using key: any SMB21WireProtection) throws -> Data {
        try key.sign(encodeForEncryption())
    }

    /// Inner SMB message for the encrypted transform; not a plaintext send path.
    func encodeForEncryption() throws -> Data {
        guard file.valid else { throw SMB2ReadWireError.invalidRange }
        var bytes = exchange.request(.close)
        bytes.put(UInt16(24)); bytes.put(UInt16(0)); bytes.put(UInt32(0))
        file.write(to: &bytes)
        return bytes.data
    }

    func decode(_ packet: Data, using key: any SMB21WireProtection) throws -> UInt16 {
        try decodeVerified(packet, header: exchange.verified(packet, command: .close, key: key))
    }

    func decode(_ reply: SMB311AuthenticatedReply) throws -> UInt16 {
        try decodeVerified(reply.packet, header: exchange.verified(reply, command: .close))
    }

    private func decodeVerified(_ packet: Data, header: SMB2Header) throws -> UInt16 {
        guard header.status == .success else { throw USMBError.serverStatus(header.status) }
        let reader = WireReader(packet)
        guard reader.count == 124, reader.le(64, as: UInt16.self) == 60
        else { throw SMB2ReadWireError.malformedReply }
        return header.credits
    }
}
#endif
