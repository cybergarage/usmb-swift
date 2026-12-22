// SPDX-License-Identifier: Apache-2.0
#if os(macOS)
import CryptoKit
import Foundation
@testable import USMB

// Test-only RFC 4178 mechListMIC for the negotiated ESS, no-key-exchange NTLM
// profile: MS-NLMP 3.4.4.2 and 3.4.5.2. This is not SMB message signing.
enum FixtureNTLMMIC {
    enum Direction: String { case client, server }
    enum ValidationError: Error { case invalidMIC }

    private static func key(_ exportedKey: Data, _ direction: Direction) -> SymmetricKey {
        let label = Data("session key to \(direction.rawValue)-to-\(direction == .client ? "server" : "client") signing key magic constant\0".utf8)
        return SymmetricKey(data: Data(Insecure.MD5.hash(data: exportedKey + label)))
    }

    private static let version = Data([1, 0, 0, 0])
    private static let sequence = Data(repeating: 0, count: 4)
    private static var input: Data { sequence + SPNEGO.ntlmMechanismList }

    static func clientResponse(_ exportedKey: Data) -> Data {
        let checksum = HMAC<Insecure.MD5>.authenticationCode(for: input, using: key(exportedKey, .client))
        return version + Data(checksum.prefix(8)) + sequence
    }

    static func requireServerMIC(_ mic: Data, exportedKey: Data) throws {
        guard mic.count == 16, mic.prefix(4) == version, mic.suffix(4) == sequence
        else { throw ValidationError.invalidMIC }
        let signingKey = key(exportedKey, .server)
        let checksum = HMAC<Insecure.MD5>.authenticationCode(for: input, using: signingKey)
        // Use CryptoKit's constant-time complete-tag verification, supplying
        // the untransmitted 8 bytes of the local calculation.
        let candidate = Data(mic.dropFirst(4).prefix(8)) + Data(checksum.suffix(8))
        guard HMAC<Insecure.MD5>.isValidAuthenticationCode(candidate, authenticating: input, using: signingKey)
        else { throw ValidationError.invalidMIC }
    }
}
#endif

#if os(macOS)
import Testing

@Test func ntlmMechListMICDirectionAndTampering() throws {
    // Independent Python hashlib/hmac fixture, exported key bytes 0...15.
    let key = Data(0...15)
    let client = hex("0100000049ea442beb10414700000000")
    let server = hex("010000000afb34903a3e4e5400000000")
    #expect(FixtureNTLMMIC.clientResponse(key) == client)
    try FixtureNTLMMIC.requireServerMIC(server, exportedKey: key)
    #expect(throws: FixtureNTLMMIC.ValidationError.self) {
        try FixtureNTLMMIC.requireServerMIC(client, exportedKey: key)
    }
    for index in server.indices {
        var different = server
        different[index] ^= 1
        #expect(throws: FixtureNTLMMIC.ValidationError.self) {
            try FixtureNTLMMIC.requireServerMIC(different, exportedKey: key)
        }
    }
}
#endif
