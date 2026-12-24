// SPDX-License-Identifier: Apache-2.0
#if canImport(CryptoKit)
import Foundation

enum SMB2DirectoryWireError: Error, Equatable {
    case malformedReply, repeatedPage
}

/// MS-FSCC FileDirectoryInformation entry, excluding dot entries and reparse points.
struct SMB2DirectoryEntry: Equatable, Sendable {
    let name: String
    let isDirectory: Bool
    let size: UInt64
}

struct SMB2DirectoryPage: Sendable {
    let entries: [SMB2DirectoryEntry]
    let finished: Bool
    let credits: UInt16
    /// The raw names are used only to detect a short cycle in server pagination.
    let names: [String]
}

struct SMB2QueryDirectory: Sendable {
    static let bufferSize = 65_536
    let exchange: SMB2ReadExchange
    let fileID: SMB2ReadFileID
    let restart: Bool
    let maximumBytes: Int

    func encode(using key: any SMB21WireProtection) throws -> Data {
        try key.sign(encodeForEncryption())
    }

    /// Inner SMB message for the encrypted transform; not a plaintext send path.
    func encodeForEncryption() throws -> Data {
        guard fileID.valid, (576...Self.bufferSize).contains(maximumBytes) else { throw SMB2ReadWireError.invalidRange }
        var wire = exchange.request(.queryDirectory)
        wire.put(UInt16(33))
        wire.put(UInt8(1)) // FileDirectoryInformation
        wire.put(UInt8(restart ? 1 : 0)) // SMB2_RESTART_SCANS only for first page
        wire.put(UInt32(0))
        fileID.write(to: &wire)
        // Samba requires a pattern even for continuation. Repeat the same "*"
        // without RESTART_SCANS or REOPEN; the existing cursor still advances.
        wire.put(UInt16(96)); wire.put(UInt16(2))
        wire.put(UInt32(maximumBytes))
        wire.put(UInt16(42))
        return wire.data
    }

    func decode(_ packet: Data, using key: any SMB21WireProtection) throws -> SMB2DirectoryPage {
        try decodeVerified(packet, header: exchange.verified(packet, command: .queryDirectory, key: key))
    }

    func decode(_ reply: SMB311AuthenticatedReply) throws -> SMB2DirectoryPage {
        try decodeVerified(reply.packet, header: exchange.verified(reply, command: .queryDirectory))
    }

    private func decodeVerified(_ packet: Data, header: SMB2Header) throws -> SMB2DirectoryPage {
        let wire = WireReader(packet)
        if header.status.rawValue == 0x8000_0006 || (restart && header.status.rawValue == 0xc000_000f) {
            // STATUS_NO_MORE_FILES or (first query only) STATUS_NO_SUCH_FILE.
            // MS-SMB2 2.2.2: StructureSize remains 9 even if ErrorData is empty.
            // Windows sends 72 bytes for ByteCount=0; Samba includes one pad byte.
            guard wire.count >= 72, wire.le(64, as: UInt16.self) == 9,
                  wire.le(66, as: UInt16.self) == 0,
                  wire.count == 72 + Int(wire.le(68, as: UInt32.self)) ||
                  (wire.count == 73 && wire.le(68, as: UInt32.self) == 0)
            else { throw SMB2DirectoryWireError.malformedReply }
            return SMB2DirectoryPage(entries: [], finished: true, credits: header.credits, names: [])
        }
        guard header.status == .success else { throw USMBError.serverStatus(header.status) }
        guard wire.count >= 72, wire.le(64, as: UInt16.self) == 9 else { throw SMB2DirectoryWireError.malformedReply }
        let start = Int(wire.le(66, as: UInt16.self))
        let length = Int(wire.le(68, as: UInt32.self))
        guard start >= 72, start <= wire.count, length >= 64, length <= maximumBytes,
              length <= wire.count - start else { throw SMB2DirectoryWireError.malformedReply }

        var entries: [SMB2DirectoryEntry] = []
        var rawNames: [String] = []
        var cursor = start
        let end = start + length
        while end - cursor >= 64 {
            let next = Int(wire.le(cursor, as: UInt32.self))
            let nameLength = Int(wire.le(cursor + 60, as: UInt32.self))
            guard (2...510).contains(nameLength), nameLength.isMultiple(of: 2),
                  nameLength <= end - cursor - 64
            else { throw SMB2DirectoryWireError.malformedReply }
            let occupied = 64 + nameLength
            // A nonterminal entry must advance to another aligned full header.
            if next != 0 {
                guard next >= occupied, next.isMultiple(of: 8), next <= end - cursor - 64
                else { throw SMB2DirectoryWireError.malformedReply }
            } else {
                // A terminal entry may include up to 7 bytes of alignment padding.
                guard end - cursor - occupied < 8 else { throw SMB2DirectoryWireError.malformedReply }
            }
            let nameStart = cursor + 64
            guard let name = String(data: wire.data.subdata(in: nameStart..<(nameStart + nameLength)),
                                    encoding: .utf16LittleEndian)
            else { throw SMB2DirectoryWireError.malformedReply }
            let attributes = wire.le(cursor + 56, as: UInt32.self)
            rawNames.append(name)
            if name != ".", name != ".." {
                guard (try? SMB2ReadOnlyPath(components: [name])) != nil
                else { throw SMB2DirectoryWireError.malformedReply }
                if attributes & 0x400 == 0 {
                    entries.append(SMB2DirectoryEntry(name: name, isDirectory: attributes & 0x10 != 0,
                                                     size: wire.le(cursor + 40)))
                }
            }
            if next == 0 {
                return SMB2DirectoryPage(entries: entries, finished: false, credits: header.credits, names: rawNames)
            }
            cursor += next
        }
        throw SMB2DirectoryWireError.malformedReply
    }
}
#endif
