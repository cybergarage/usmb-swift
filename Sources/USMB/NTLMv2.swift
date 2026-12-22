// SPDX-License-Identifier: Apache-2.0
import CommonCrypto
import CryptoKit
import Foundation

/// Internal MS-NLMP 3.3.2 interoperability primitive. Not an authentication provider.
enum NTLMv2 {
    enum InputError: Error, Equatable {
        case invalidIdentity, invalidPassword, invalidChallenge, invalidTargetInfo, digestFailed
    }

    struct Response: Sendable {
        let ntChallengeResponse: Data
        let lmChallengeResponse: Data
        let sessionBaseKey: Data
    }

    static func compute(
        user: String, domain: String, password: String,
        serverChallenge: Data, clientChallenge: Data, timestamp: UInt64,
        targetInfo: Data
    ) throws -> Response {
        try validate(user: user, domain: domain, password: password)
        guard serverChallenge.count == 8, clientChallenge.count == 8
        else { throw InputError.invalidChallenge }

        let info: NTLMTargetInfo
        do { info = try NTLMTargetInfo(decoding: targetInfo) }
        catch { throw InputError.invalidTargetInfo }
        let serverTimestamp = info.timestamp
        var passwordBytes = utf16LE(password)
        defer { passwordBytes.resetBytes(in: 0..<passwordBytes.count) }
        var hash = Data(count: Int(CC_MD4_DIGEST_LENGTH))
        defer { hash.resetBytes(in: 0..<hash.count) }
        let hashSucceeded = hash.withUnsafeMutableBytes { digest in
            passwordBytes.withUnsafeBytes { bytes in
                CC_MD4(bytes.baseAddress, CC_LONG(bytes.count),
                       digest.bindMemory(to: UInt8.self).baseAddress) != nil
            }
        }
        guard hashSucceeded else { throw InputError.digestFailed }
        let responseKey = SymmetricKey(data: hmac(key: SymmetricKey(data: hash),
                                                  data: utf16LE(user.uppercased() + domain)))

        var blob = Data([1, 1, 0, 0, 0, 0, 0, 0])
        var time = (serverTimestamp ?? timestamp).littleEndian
        withUnsafeBytes(of: &time) { blob.append(contentsOf: $0) }
        blob.append(clientChallenge)
        blob.append(Data(repeating: 0, count: 4))
        blob.append(targetInfo)
        blob.append(Data(repeating: 0, count: 4))

        let proof = hmac(key: responseKey, data: serverChallenge + blob)
        // MS-NLMP 3.1.5.1.2: omit LMv2 response when a server timestamp is present.
        let lmResponse = serverTimestamp != nil
            ? Data(repeating: 0, count: 24)
            : hmac(key: responseKey, data: serverChallenge + clientChallenge) + clientChallenge
        return Response(ntChallengeResponse: proof + blob,
                        lmChallengeResponse: lmResponse,
                        sessionBaseKey: hmac(key: responseKey, data: proof))
    }

    static func validate(user: String, domain: String, password: String) throws {
        // Swift's full Unicode uppercase mapping can differ from Windows' username
        // mapping. Until that mapping is validated, accept ASCII account names only.
        // Domain and password retain their exact UTF-16 code units and case.
        guard !user.isEmpty, user.utf8.count <= 256,
              user.utf8.allSatisfy({ (0x20...0x7e).contains($0) }),
              domain.utf16.count <= 256, !domain.utf16.contains(0)
        else { throw InputError.invalidIdentity }
        guard !password.isEmpty, password.utf16.count <= 1024,
              !password.utf16.contains(0)
        else { throw InputError.invalidPassword }
    }

    static func hmac(key: SymmetricKey, data: Data) -> Data {
        Data(HMAC<Insecure.MD5>.authenticationCode(for: data, using: key))
    }

    static func utf16LE(_ value: String) -> Data {
        var result = Data()
        result.reserveCapacity(value.utf16.count * 2)
        for unit in value.utf16 {
            result.append(UInt8(truncatingIfNeeded: unit))
            result.append(UInt8(unit >> 8))
        }
        return result
    }

}
