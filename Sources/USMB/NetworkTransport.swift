#if canImport(Network)
import Foundation
import Network

/// Direct TCP framing over a sequential Network.framework connection.
/// Callers choose the destination explicitly; there is no network discovery.
public actor SMB2NetworkTransport: SMB2Transport {
    private let connection: NWConnection
    private let timeout: Duration
    private let maximum: Int
    private var started = false
    private var closed = false
    private var exchanging = false

    public init(host: String, port: UInt16 = 445, timeout: Duration = .seconds(10),
                maximumPayload: Int = DirectTCP.defaultMaximumPayload) throws {
        guard let port = NWEndpoint.Port(rawValue: port), port.rawValue > 0,
              !host.isEmpty, timeout > .zero else { throw USMBError.transportClosed }
        _ = try DirectTCPDecoder(maximum: maximumPayload)
        connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: .tcp)
        self.timeout = timeout
        self.maximum = maximumPayload
    }

    public func close() {
        closed = true
        connection.cancel()
    }

    public func exchange(_ request: Data) async throws -> Data {
        try await exchangeFrame(request, permitPipePending: false).packet
    }

    /// Only internal named-pipe operations may consume a correlated interim
    /// notification. No RPC data is accepted until the final reply passes
    /// the selected session protection and correlation checks.
    func exchangePipe(_ request: Data) async throws -> SMBPipeReply {
        try await exchangeFrame(request, permitPipePending: true)
    }

    private func exchangeFrame(_ request: Data, permitPipePending: Bool) async throws -> SMBPipeReply {
        guard !closed else { throw USMBError.transportClosed }
        guard !exchanging else { throw USMBError.transportBusy }
        let framed = try DirectTCP.frame(request, maximum: maximum)
        let requestHeader = permitPipePending ? try SMB2Header(decoding: request) : nil
        let connect = !started
        started = true
        exchanging = true
        defer { exchanging = false }
        let connection = self.connection
        let timeout = self.timeout
        let maximum = self.maximum
        do {
            let response = try await withTaskCancellationHandler {
                try await withThrowingTaskGroup(of: SMBPipeReply.self) { group in
                    group.addTask { try await Self.transfer(framed, over: connection, connect: connect, maximum: maximum, pipeRequest: requestHeader) }
                    group.addTask {
                        try await Task.sleep(for: timeout)
                        throw USMBError.timeout
                    }
                    defer { group.cancelAll() }
                    guard let response = try await group.next() else { throw USMBError.transportClosed }
                    return response
                }
            } onCancel: {
                connection.cancel()
            }
            try Task.checkCancellation()
            guard !closed else { throw USMBError.transportClosed }
            return response
        } catch {
            close()
            throw error
        }
    }

    private static func transfer(_ framed: Data, over connection: NWConnection, connect: Bool, maximum: Int, pipeRequest: SMB2Header?) async throws -> SMBPipeReply {
        try await withTaskCancellationHandler {
            if connect {
                let (states, emitter) = AsyncThrowingStream<Void, Error>.makeStream(bufferingPolicy: .bufferingNewest(1))
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready: emitter.yield(()); emitter.finish()
                    case .failed(let error): emitter.finish(throwing: error)
                    case .cancelled: emitter.finish(throwing: USMBError.transportClosed)
                    default: break
                    }
                }
                try Task.checkCancellation()
                connection.start(queue: DispatchQueue(label: "USMB.DirectTCP"))
                var iterator = states.makeAsyncIterator()
                guard try await iterator.next() != nil else { throw CancellationError() }
            }
            try Task.checkCancellation()
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                connection.send(content: framed, completion: .contentProcessed { error in
                    if let error { continuation.resume(throwing: error) }
                    else { continuation.resume() }
                })
            }
            var decoder = try DirectTCPDecoder(maximum: maximum)
            var pipeReceiver = pipeRequest.map { SMBPipeReply.Receiver(request: $0) }
            while true {
                try Task.checkCancellation()
                let chunk: (Data, Bool) = try await withCheckedThrowingContinuation { continuation in
                    connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { data, _, complete, error in
                        if let error { continuation.resume(throwing: error) }
                        else { continuation.resume(returning: (data ?? Data(), complete)) }
                    }
                }
                let frames = try decoder.append(chunk.0)
                for (index, packet) in frames.enumerated() {
                    let response: SMBPipeReply
                    if pipeReceiver != nil {
                        guard let final = try pipeReceiver?.receive(packet) else { continue }
                        response = final
                    } else { response = SMBPipeReply(packet: packet, pending: nil) }
                    guard index == frames.count - 1, !decoder.hasPartialFrame else { throw USMBError.correlationMismatch }
                    try Task.checkCancellation()
                    return response
                }
                if chunk.1 {
                    try decoder.finish()
                    throw USMBError.transportClosed
                }
            }
        } onCancel: {
            connection.cancel()
        }
    }
}
#endif
