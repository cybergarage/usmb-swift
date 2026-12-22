// SPDX-License-Identifier: Apache-2.0

#if os(macOS)
import Foundation
import Testing
@testable import USMB

@Test func ntlmMechListMICDirectionAndTampering() throws {
    // Independent Python hashlib/hmac fixture, exported key bytes 0...15.
    let key = Data(0...15)
    let client = hex("0100000049ea442beb10414700000000")
    let server = hex("010000000afb34903a3e4e5400000000")
    #expect(NTLMMechListMIC.clientResponse(key) == client)
    try NTLMMechListMIC.requireServerMIC(server, exportedKey: key)
    #expect(throws: NTLMMechListMIC.ValidationError.self) {
        try NTLMMechListMIC.requireServerMIC(client, exportedKey: key)
    }
    for index in server.indices {
        var different = server
        different[index] ^= 1
        #expect(throws: NTLMMechListMIC.ValidationError.self) {
            try NTLMMechListMIC.requireServerMIC(different, exportedKey: key)
        }
    }
}
#endif
