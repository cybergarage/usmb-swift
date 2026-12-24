import Foundation

public enum USMBError: Error, Equatable, Sendable {
    case malformedHeader, malformedNegotiate, unsupportedDialect(UInt16)
    case malformedSessionSetup, unsupportedSessionFlags(UInt16), invalidSigningKey, invalidSignature
    case invalidFrameLength(Int), invalidFramePrefix, truncatedFrame
    case correlationMismatch, serverStatus(SMBStatus)
    case transportClosed, transportBusy, timeout
    case authenticationIncomplete, authenticationRoundLimit, creditExhausted, malformedLogoff
}

public struct SMBStatus: RawRepresentable, Hashable, Sendable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }
    public static let success = Self(rawValue: 0)
    public static let pending = Self(rawValue: 0x0000_0103)
    public static let moreProcessingRequired = Self(rawValue: 0xc000_0016)
    public static let accessDenied = Self(rawValue: 0xc000_0022)
    public static let notSupported = Self(rawValue: 0xc000_00bb)
}

public enum SMB2Command: UInt16, Sendable {
    case negotiate = 0, sessionSetup, logoff, treeConnect, treeDisconnect, create, close, flush, read, write, lock, ioctl, cancel, echo, queryDirectory, changeNotify, queryInfo, setInfo, oplockBreak
}

public enum SMB2Dialect: UInt16, Sendable {
    case smb202 = 0x0202
    case smb210 = 0x0210
}

public struct SMB2Capabilities: OptionSet, Hashable, Sendable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }
    public static let dfs = Self(rawValue: 0x0000_0001)
    public static let leasing = Self(rawValue: 0x0000_0002)
    public static let largeMTU = Self(rawValue: 0x0000_0004)
}

public struct SMB2SecurityMode: OptionSet, Hashable, Sendable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }
    public static let signingEnabled = Self(rawValue: 1)
    public static let signingRequired = Self(rawValue: 2)
}

/// The fixed, synchronous SMB2 header. Parsing a header does not accept a
/// response; the calling operation must correlate it with its request.
public struct SMB2Header: Equatable, Sendable {
    public static let size = 64
    public let command: SMB2Command
    public let status: SMBStatus
    public let credits: UInt16
    public let flags: UInt32
    public let nextCommand: UInt32
    public let messageID: UInt64
    public let treeID: UInt32
    public let sessionID: UInt64

    public init(decoding packet: Data) throws {
        let bytes = WireReader(packet)
        guard bytes.count >= Self.size, bytes.le(0, as: UInt32.self) == 0x424d_53fe,
              bytes.le(4, as: UInt16.self) == 64,
              let command = SMB2Command(rawValue: bytes.le(12)) else { throw USMBError.malformedHeader }
        self.command = command
        status = .init(rawValue: bytes.le(8))
        credits = bytes.le(14)
        flags = bytes.le(16)
        nextCommand = bytes.le(20)
        messageID = bytes.le(24)
        treeID = bytes.le(36)
        sessionID = bytes.le(40)
    }

    static func negotiateRequest(messageID: UInt64) -> Data {
        synchronousRequest(command: .negotiate, messageID: messageID, sessionID: 0)
    }

    static func synchronousRequest(command: SMB2Command, messageID: UInt64, sessionID: UInt64, creditCharge: UInt16 = 0) -> Data {
        var writer = WireWriter()
        writer.put(UInt32(0x424d_53fe)); writer.put(UInt16(64)); writer.put(creditCharge)
        writer.put(UInt32(0)); writer.put(command.rawValue); writer.put(UInt16(1))
        writer.put(UInt32(0)); writer.put(UInt32(0)); writer.put(messageID)
        writer.put(UInt32(0)); writer.put(UInt32(0)); writer.put(sessionID)
        writer.data.append(Data(repeating: 0, count: 16))
        return writer.data
    }
}

public struct SMB2NegotiateRequest: Sendable {
    public let clientID: UUID
    public init(clientID: UUID = UUID()) { self.clientID = clientID }

    /// This phase offers only SMB 2.1; no fallback to older or weaker dialects.
    public func encode(messageID: UInt64 = 0) -> Data {
        return encode(messageID: messageID, requireSigning: true)
    }

    func encode(messageID: UInt64 = 0, requireSigning: Bool) -> Data {
        var writer = WireWriter(data: SMB2Header.negotiateRequest(messageID: messageID))
        writer.put(UInt16(36)); writer.put(UInt16(1))
        writer.put((requireSigning ? SMB2SecurityMode([.signingEnabled, .signingRequired]) : .signingEnabled).rawValue)
        writer.put(UInt16(0)); writer.put(UInt32(0))
        let raw = clientID.uuid
        let guid = [raw.3, raw.2, raw.1, raw.0, raw.5, raw.4, raw.7, raw.6,
                    raw.8, raw.9, raw.10, raw.11, raw.12, raw.13, raw.14, raw.15]
        writer.data.append(contentsOf: guid)
        writer.put(UInt64(0)); writer.put(SMB2Dialect.smb210.rawValue)
        return writer.data
    }
}

public struct SMB2Negotiation: Equatable, Sendable {
    public let dialect: SMB2Dialect
    public let securityMode: SMB2SecurityMode
    public let serverID: UUID
    public let capabilities: SMB2Capabilities
    public let maxTransactionSize: UInt32
    public let maxReadSize: UInt32
    public let maxWriteSize: UInt32
    public let creditsGranted: UInt16
    /// Opaque advertised mechanism list. Not an authenticated token or identity.
    public let securityBlob: Data

    public init(decoding packet: Data, messageID: UInt64) throws {
        let header = try SMB2Header(decoding: packet)
        guard header.command == .negotiate, header.messageID == messageID, header.flags == 1,
              header.nextCommand == 0, header.treeID == 0, header.sessionID == 0
        else { throw USMBError.correlationMismatch }
        guard header.status == .success else { throw USMBError.serverStatus(header.status) }
        let bytes = WireReader(packet)
        guard bytes.count >= 128, bytes.le(64, as: UInt16.self) == 65, header.credits > 0
        else { throw USMBError.malformedNegotiate }
        let dialectValue = bytes.le(68, as: UInt16.self)
        guard dialectValue == SMB2Dialect.smb210.rawValue else { throw USMBError.unsupportedDialect(dialectValue) }
        dialect = .smb210
        let mode = SMB2SecurityMode(rawValue: bytes.le(66))
        guard mode.contains(.signingEnabled), mode.subtracting([.signingEnabled, .signingRequired]).isEmpty
        else { throw USMBError.malformedNegotiate }
        securityMode = mode
        let id = Array(bytes.data[72..<88])
        serverID = UUID(uuid: (id[3], id[2], id[1], id[0], id[5], id[4], id[7], id[6],
                               id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15]))
        capabilities = .init(rawValue: bytes.le(88))
        maxTransactionSize = bytes.le(92)
        maxReadSize = bytes.le(96)
        maxWriteSize = bytes.le(100)
        creditsGranted = header.credits
        guard maxTransactionSize > 0, maxReadSize > 0, maxWriteSize > 0 else { throw USMBError.malformedNegotiate }
        let offset = Int(bytes.le(120, as: UInt16.self))
        let length = Int(bytes.le(122, as: UInt16.self))
        if length == 0 { securityBlob = Data() }
        else {
            guard offset >= 128, offset <= bytes.count, length <= bytes.count - offset
            else { throw USMBError.malformedNegotiate }
            securityBlob = bytes.data.subdata(in: offset..<(offset + length))
        }
    }
}

struct WireReader {
    // Normalizing Data (including slices) keeps protocol offsets zero-based.
    let data: Data
    var count: Int { data.count }
    init(_ data: Data) { self.data = Data(data) }
    func le<T: FixedWidthInteger>(_ offset: Int, as: T.Type = T.self) -> T {
        (0..<MemoryLayout<T>.size).reduce(0) { value, index in
            value | (T(data[offset + index]) << (index * 8))
        }
    }
}

struct WireWriter {
    var data = Data()
    mutating func put<T: FixedWidthInteger>(_ value: T) {
        for index in 0..<MemoryLayout<T>.size {
            data.append(UInt8(truncatingIfNeeded: value >> (index * 8)))
        }
    }
}
