import Foundation
import CommonCrypto
import CryptoKit

/// Swift re-derivation of the Huawei auth crypto primitives we need.
///
/// Facts (constants, algorithms, key selection) are re-derived from the Huawei
/// Link Protocol as documented by Gadgetbridge's `HuaweiCrypto.java`; no code is
/// copied. The static "digest secrets" are protocol constants, not keys owned by
/// anyone — they ship in the watch firmware and every client must use the same
/// bytes to interoperate.
enum HuaweiCrypto {
    /// Static digest secrets, selected by authVersion (1 / 2 / 3).
    /// The Watch D reports authVersion 1, so v1 is the one in play.
    static let digestSecretV1: [UInt8] = [
        0x70, 0xFB, 0x6C, 0x24, 0x03, 0x5F, 0xDB, 0x55,
        0x2F, 0x38, 0x89, 0x8A, 0xEE, 0xDE, 0x3F, 0x69,
    ]
    static let digestSecretV2: [UInt8] = [
        0x93, 0xAC, 0xDE, 0xF7, 0x6A, 0xCB, 0x09, 0x85,
        0x7D, 0xBF, 0xE5, 0x26, 0x1A, 0xAB, 0xCD, 0x78,
    ]
    static let digestSecretV3: [UInt8] = [
        0x9C, 0x27, 0x63, 0xA9, 0xCC, 0xE1, 0x34, 0x76,
        0x6D, 0xE3, 0xFF, 0x61, 0x18, 0x20, 0x05, 0x53,
    ]

    static func digestSecret(authVersion: Int) -> [UInt8] {
        switch authVersion {
        case 1: return digestSecretV1
        case 2: return digestSecretV2
        default: return digestSecretV3
        }
    }

    enum CryptoError: Error, CustomStringConvertible {
        case cbc(Int32)
        var description: String {
            switch self {
            case .cbc(let s): return "AES-CBC failed (CCCryptorStatus \(s))"
            }
        }
    }

    /// AES-128-CBC decrypt with PKCS7 padding (CommonCrypto).
    static func aesCBCDecrypt(_ ciphertext: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: ciphertext.count + kCCBlockSizeAES128)
        var moved = 0
        let status = CCCrypt(
            CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
            key, key.count, iv,
            ciphertext, ciphertext.count,
            &out, out.count, &moved)
        guard status == kCCSuccess else { throw CryptoError.cbc(status) }
        return Array(out.prefix(moved))
    }

    // MARK: HiChain primitives (CryptoKit)

    static func sha256(_ data: [UInt8]) -> [UInt8] {
        Array(SHA256.hash(data: Data(data)))
    }

    static func hmacSha256(key: [UInt8], _ message: [UInt8]) -> [UInt8] {
        let mac = HMAC<SHA256>.authenticationCode(for: Data(message), using: SymmetricKey(data: Data(key)))
        return Array(mac)
    }

    static func hkdfSha256(ikm: [UInt8], salt: [UInt8], info: [UInt8], length: Int) -> [UInt8] {
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: Data(ikm)),
            salt: Data(salt), info: Data(info), outputByteCount: length)
        return key.withUnsafeBytes { Array($0) }
    }

    enum GCMError: Error, CustomStringConvertible {
        case open
        var description: String { "AES-GCM authentication failed (wrong key/nonce/aad or corrupt data)" }
    }

    /// AES-GCM encrypt. Returns ciphertext||tag (16-byte tag), nonce supplied separately.
    static func aesGcmEncrypt(_ plaintext: [UInt8], key: [UInt8], nonce: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        let box = try AES.GCM.seal(Data(plaintext),
                                   using: SymmetricKey(data: Data(key)),
                                   nonce: try AES.GCM.Nonce(data: Data(nonce)),
                                   authenticating: Data(aad))
        return Array(box.ciphertext) + Array(box.tag)
    }

    /// AES-GCM decrypt of ciphertext||tag.
    static func aesGcmDecrypt(_ ctAndTag: [UInt8], key: [UInt8], nonce: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        guard ctAndTag.count >= 16 else { throw GCMError.open }
        let ct = Array(ctAndTag[..<(ctAndTag.count - 16)])
        let tag = Array(ctAndTag[(ctAndTag.count - 16)...])
        let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: Data(nonce)),
                                        ciphertext: Data(ct), tag: Data(tag))
        do {
            return Array(try AES.GCM.open(box, using: SymmetricKey(data: Data(key)), authenticating: Data(aad)))
        } catch { throw GCMError.open }
    }

    /// The watch's PIN response: tag1 = ciphertext, tag2 = IV, AES-128-CBC under
    /// the static digest secret for the given authVersion. (encryptMethod 0 = CBC;
    /// encryptMethod 1 would be AES-GCM, added when we need it.)
    static func decryptPinCode(message: [UInt8], iv: [UInt8], authVersion: Int) throws -> [UInt8] {
        try aesCBCDecrypt(message, key: digestSecret(authVersion: authVersion), iv: iv)
    }
}
