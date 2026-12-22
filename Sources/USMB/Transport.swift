import Foundation

public enum DirectTCP {
    public static let maximumPayload = 0x00ff_ffff
    public static let defaultMaximumPayload = 1_048_576

    /// Frame one SMB2 message. The 24-bit network-order length excludes the prefix.
    public static func frame(_ packet: Data, maximum: Int = defaultMaximumPayload) throws -> Data {
        guard (SMB2Header.size...maximumPayload).contains(maximum),
              packet.count >= SMB2Header.size, packet.count <= maximum
        else { throw USMBError.invalidFrameLength(packet.count) }
        let length = packet.count
        var bytes = Data([0, UInt8(length >> 16), UInt8(truncatingIfNeeded: length >> 8), UInt8(truncatingIfNeeded: length)])
        bytes.append(packet)
        return bytes
    }
}

/// Stream parser. Partial buffered data are bounded by a single configured frame.
/// On error, discard the decoder and underlying stream; there is no resynchronization.
public struct DirectTCPDecoder: Sendable {
    public let maximum: Int
    private var prefix = Data()
    private var payload = Data()
    private var expected: Int?

    public init(maximum: Int = DirectTCP.defaultMaximumPayload) throws {
        guard (SMB2Header.size...DirectTCP.maximumPayload).contains(maximum)
        else { throw USMBError.invalidFrameLength(maximum) }
        self.maximum = maximum
    }

    public var hasPartialFrame: Bool { !prefix.isEmpty || expected != nil }

    public mutating func append(_ chunk: Data) throws -> [Data] {
        var frames: [Data] = []
        var position = chunk.startIndex
        while position < chunk.endIndex {
            if expected == nil {
                let end = position + min(4 - prefix.count, chunk.endIndex - position)
                prefix.append(contentsOf: chunk[position..<end])
                position = end
                guard prefix.count == 4 else { break }
                guard prefix[0] == 0 else { throw USMBError.invalidFramePrefix }
                let count = Int(prefix[1]) << 16 | Int(prefix[2]) << 8 | Int(prefix[3])
                guard (SMB2Header.size...maximum).contains(count) else { throw USMBError.invalidFrameLength(count) }
                expected = count
                prefix.removeAll()
            }
            if let count = expected {
                let end = position + min(count - payload.count, chunk.endIndex - position)
                payload.append(contentsOf: chunk[position..<end])
                position = end
                if payload.count == count {
                    frames.append(payload)
                    payload = Data()
                    expected = nil
                }
            }
        }
        return frames
    }

    public func finish() throws {
        if hasPartialFrame { throw USMBError.truncatedFrame }
    }
}

/// Ordered, non-multiplexed request/response exchanges on one logical connection.
/// Payloads exclude TCP framing. After an exchange error the stream must be
/// discarded, not reused. Session establishment takes exclusive ownership.
public protocol SMB2Transport: Sendable {
    func exchange(_ request: Data) async throws -> Data
    func close() async
}

public enum SMB2Negotiator {
    /// Probe the peer's reported SMB 2.1 properties and close the connection
    /// on both success and failure. This establishes no authenticated session.
    public static func probe(over transport: any SMB2Transport, clientID: UUID = UUID()) async throws -> SMB2Negotiation {
        do {
            try Task.checkCancellation()
            let packet = try await transport.exchange(SMB2NegotiateRequest(clientID: clientID).encode())
            try Task.checkCancellation()
            let negotiation = try SMB2Negotiation(decoding: packet, messageID: 0)
            await transport.close()
            return negotiation
        } catch {
            await transport.close()
            throw error
        }
    }
}
