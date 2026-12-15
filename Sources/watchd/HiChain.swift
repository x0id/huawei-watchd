import Foundation

/// HiChain3 authentication engine (re-derived from the Huawei Link Protocol as
/// documented by Gadgetbridge; no code copied).
///
/// First-time pairing runs TWO chained 4-step ISO-PAKE operations:
///   operationCode 1 (auth): PIN-seeded PSK → yields an encrypted authToken.
///   operationCode 2 (bind): authToken-seeded PSK → yields the long-term returnKey.
/// The returnKey is what we persist; later reconnects run operationCode 2 alone,
/// seeding the PSK from the stored returnKey (no PIN).
///
/// Message payloads are JSON strings inside TLV tag 1; packets are sliced.
final class HiChainEngine {
    static let groupId = "7B0BC0CBCE474F6C238D9661C63400B797B166EA7849B3A370FC73A9A236E989"

    enum Action {
        case send([[UInt8]])   // one or more physical packets to write on fe01
        /// Auth complete. `persistentKey` is the long-term key to store (the op1
        /// authToken for a first pairing, or the already-stored key on reconnect —
        /// it is what seeds op2's PSK next time, and it does NOT change between
        /// reconnects). `sessionKey` is the per-session returnKey that encrypts
        /// post-auth traffic for THIS connection only.
        case done(persistentKey: [UInt8], sessionKey: [UInt8])
        case error(String)
        case ignore            // not a HiChain frame (e.g. an unsolicited push)
    }

    // Inputs
    private let androidIdString: String
    private let androidId: [UInt8]
    private let pinHex: String          // uppercase hex of the PIN bytes from GetPincode
    private let sliceSize: Int

    // Operation state
    private var operationCode = 1
    private var requestId: Int64 = 0
    private var step = 1

    private var seed: [UInt8] = []
    private var randSelf: [UInt8] = []
    private var randPeer: [UInt8] = []
    private var authIdPeer: [UInt8] = []
    private var psk: [UInt8] = []
    private var sessionKey: [UInt8] = []
    private var challenge: [UInt8] = []   // opCode1 step3
    private var secretKey: [UInt8] = []   // authToken (after opCode1), then returnKey (after opCode2)

    init(androidIdString: String, pin: [UInt8], sliceSize: Int) {
        self.androidIdString = androidIdString
        self.androidId = Array(androidIdString.utf8)
        self.pinHex = pin.map { String(format: "%02X", $0) }.joined()
        self.sliceSize = max(64, sliceSize)
    }

    // MARK: Helpers

    private static func random(_ n: Int) -> [UInt8] { (0..<n).map { _ in UInt8.random(in: 0...255) } }
    private func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02X", $0) }.joined() }
    private func unhex(_ s: String) -> [UInt8] {
        var out: [UInt8] = []; var i = s.startIndex
        while let j = s.index(i, offsetBy: 2, limitedBy: s.endIndex), j <= s.endIndex {
            if let v = UInt8(s[i..<j], radix: 16) { out.append(v) }
            i = j
        }
        return out
    }
    private var versionObject: [String: Any] { ["minVersion": "1.0.0", "currentVersion": "2.0.16"] }

    /// Build the `value` JSON object for a step.
    private func valueJSON(messageId: Int, payload: [String: Any], isDeviceLevel: Bool) -> String {
        var value: [String: Any] = [
            "authForm": 0,
            "payload": payload,
            "groupAndModuleVersion": "2.0.1",
            "message": messageId,
        ]
        if operationCode == 1 {
            value["requestId"] = String(requestId)
            value["groupId"] = HiChainEngine.groupId
            value["groupName"] = "health_group_name"
            value["groupOp"] = 2
            value["groupType"] = 256
            value["peerDeviceId"] = androidIdString
            value["connDeviceId"] = androidIdString
            value["appId"] = "com.huawei.health"
            value["ownerName"] = ""
        }
        if isDeviceLevel { value["isDeviceLevel"] = false }
        let data = (try? JSONSerialization.data(withJSONObject: value, options: [])) ?? Data()
        return String(data: data, encoding: .utf8) ?? "{}"
    }

    private func packets(jsonValue: String) -> [[UInt8]] {
        var rid = [UInt8](repeating: 0, count: 8)
        var v = UInt64(bitPattern: requestId).bigEndian
        withUnsafeBytes(of: &v) { rid = Array($0) }
        let tlvs = [
            HuaweiFrame.TLV(tag: 0x01, value: Array(jsonValue.utf8)),
            HuaweiFrame.TLV(tag: 0x02, value: [UInt8(operationCode)]),
            HuaweiFrame.TLV(tag: 0x03, value: rid),
        ]
        return HuaweiFrame.buildSliced(service: HuaweiFrame.serviceDeviceConfig,
                                       command: HuaweiFrame.cmdHiChain, tlvs: tlvs, sliceSize: sliceSize)
    }

    private var messageId: Int { operationCode == 2 ? (step | 0x10) : step }

    /// Build the request for the current `step`/`operationCode`.
    private func buildStepRequest() -> [[UInt8]] {
        var payload: [String: Any] = ["version": versionObject]

        if step == 1 {
            seed = Self.random(32)
            randSelf = Self.random(16)
            payload["isoSalt"] = hex(randSelf)
            payload["peerAuthId"] = hex(androidId)
            payload["operationCode"] = operationCode
            payload["seed"] = hex(seed)
            payload["peerUserType"] = 0
            if operationCode == 2 {
                payload["pkgName"] = "com.huawei.devicegroupmanage"
                payload["serviceType"] = HiChainEngine.groupId
                payload["keyLength"] = 0x20
            }
            return packets(jsonValue: valueJSON(messageId: messageId, payload: payload,
                                                 isDeviceLevel: operationCode == 2))
        }

        if step == 2 {
            let msg = randSelf + randPeer + authIdPeer + androidId
            let selfToken = HuaweiCrypto.hmacSha256(key: psk, msg)
            payload["peerAuthId"] = hex(androidId)
            payload["token"] = hex(selfToken)
            return packets(jsonValue: valueJSON(messageId: messageId, payload: payload,
                                                 isDeviceLevel: operationCode == 2))
        }

        if step == 3 {
            sessionKey = HuaweiCrypto.hkdfSha256(ikm: psk, salt: randSelf + randPeer,
                                                 info: Array("hichain_iso_session_key".utf8), length: 32)
            if operationCode == 1 {
                let nonce = Self.random(12)
                challenge = Self.random(16)
                let encData = (try? HuaweiCrypto.aesGcmEncrypt(challenge, key: sessionKey, nonce: nonce,
                                                               aad: Array("hichain_iso_exchange".utf8))) ?? []
                payload["nonce"] = hex(nonce)
                payload["encData"] = hex(encData)
                return packets(jsonValue: valueJSON(messageId: messageId, payload: payload, isDeviceLevel: false))
            }
            step = 4 // operationCode 2 skips sending step 3
        }

        // step == 4
        let nonce = Self.random(12)
        let encResult = (try? HuaweiCrypto.aesGcmEncrypt([0, 0, 0, 0], key: sessionKey, nonce: nonce,
                                                         aad: Array("hichain_iso_result".utf8))) ?? []
        payload["nonce"] = hex(nonce)
        payload["encResult"] = hex(encResult)
        payload["operationCode"] = operationCode
        return packets(jsonValue: valueJSON(messageId: messageId, payload: payload, isDeviceLevel: false))
    }

    /// Begin first-time pairing (operationCode 1 → 2).
    func start() -> Action {
        operationCode = 1
        requestId = Int64(Date().timeIntervalSince1970 * 1000)
        step = 1
        log("HiChain op\(operationCode) step1: sending seed + randSelf (watch will prompt to confirm) …")
        return .send(buildStepRequest())
    }

    /// Begin a silent reconnect (operationCode 2 only), seeding the PSK from the
    /// stored long-term key. No PIN, no on-watch confirm. Gadgetbridge ratchets:
    /// a fresh returnKey is derived and must be re-persisted on success.
    func startReconnect(storedKey: [UInt8]) -> Action {
        operationCode = 2
        secretKey = storedKey
        requestId = Int64(Date().timeIntervalSince1970 * 1000)
        step = 1
        log("HiChain op2 step1 (reconnect): proving knowledge of the stored key …")
        return .send(buildStepRequest())
    }

    /// Optional progress logger, set by the caller.
    var log: (String) -> Void = { _ in }

    /// Process a HiChain response frame and decide the next action.
    func handle(_ frame: HuaweiFrame.Frame) -> Action {
        guard frame.service == HuaweiFrame.serviceDeviceConfig, frame.command == HuaweiFrame.cmdHiChain else {
            return .ignore
        }
        func tlv(_ t: UInt8) -> [UInt8]? { frame.tlvs.first { $0.tag == t }?.value }

        let type = tlv(0x04)?.first ?? 0
        var respStep = 0
        var payload: [String: Any] = [:]

        if type == 0 {
            guard let raw = tlv(0x01),
                  let obj = try? JSONSerialization.jsonObject(with: Data(raw)) as? [String: Any],
                  let pl = obj["payload"] as? [String: Any] else {
                return .error("HiChain response: could not parse JSON payload")
            }
            payload = pl
            if let ec = payload["errorCode"] as? Int, ec != 0 { return .error("HiChain errorCode \(ec)") }
            if payload["isoSalt"] != nil { respStep = 1 }
            else if payload["returnCodeMac"] != nil { respStep = 2 }
            else if payload["encAuthToken"] != nil { respStep = 3 }
            else { return .error("HiChain response: unrecognized payload keys") }
        } else {
            respStep = 4
        }

        switch respStep {
        case 1:
            guard let salt = (payload["isoSalt"] as? String),
                  let peerId = (payload["peerAuthId"] as? String),
                  let token = (payload["token"] as? String) else {
                return .error("HiChain step1: missing isoSalt/peerAuthId/token")
            }
            randPeer = unhex(salt)
            authIdPeer = unhex(peerId)
            // PSK seed: PIN (opCode1) or the stored authToken (opCode2 bind).
            let key = operationCode == 1
                ? HuaweiCrypto.sha256(Array(pinHex.utf8))
                : secretKey
            psk = HuaweiCrypto.hmacSha256(key: key, seed)
            let check = HuaweiCrypto.hmacSha256(key: psk, randPeer + randSelf + androidId + authIdPeer)
            guard check == unhex(token) else {
                return .error("HiChain step1 peer-token mismatch — wrong PIN/key. "
                              + "(If the PIN had a trailing 00, trimming it may be required.)")
            }
            log("HiChain op\(operationCode) step1 ✓ peer token verified; sending our token (step2) …")
            step = 2
            return .send(buildStepRequest())

        case 2:
            guard let mac = payload["returnCodeMac"] as? String else {
                return .error("HiChain step2: missing returnCodeMac")
            }
            let check = HuaweiCrypto.hmacSha256(key: psk, [0, 0, 0, 0])
            guard check == unhex(mac) else { return .error("HiChain step2 returnCodeMac mismatch") }
            log("HiChain op\(operationCode) step2 ✓ returnCodeMac verified; sending step3 …")
            step = 3
            return .send(buildStepRequest())

        case 3:
            if operationCode == 1 {
                guard let nonceS = payload["nonce"] as? String,
                      let encS = payload["encAuthToken"] as? String else {
                    return .error("HiChain step3: missing nonce/encAuthToken")
                }
                do {
                    secretKey = try HuaweiCrypto.aesGcmDecrypt(unhex(encS), key: sessionKey,
                                                               nonce: unhex(nonceS), aad: challenge)
                } catch { return .error("HiChain step3 authToken decrypt failed: \(error)") }
                log("HiChain op1 step3 ✓ decrypted authToken (\(secretKey.count)B); sending step4 …")
            }
            step = 4
            return .send(buildStepRequest())

        case 4:
            if operationCode == 1 {
                log("HiChain op1 complete (auth). Starting op2 (bind) with the authToken …")
                operationCode = 2
                requestId = Int64(Date().timeIntervalSince1970 * 1000)
                step = 1
                psk = []; sessionKey = []; randPeer = []; authIdPeer = []
                return .send(buildStepRequest())
            } else {
                let returnKey = HuaweiCrypto.hkdfSha256(ikm: sessionKey, salt: randSelf + randPeer,
                                                        info: Array("hichain_return_key".utf8), length: 32)
                // `secretKey` here is the authToken (first pairing) or the stored
                // key (reconnect) — the stable long-term key that seeds op2 next
                // time. The returnKey is only this session's encryption key.
                log("HiChain op2 complete (bind). Session key derived (\(returnKey.count)B); "
                    + "persisting the long-term key (\(secretKey.count)B).")
                return .done(persistentKey: secretKey, sessionKey: returnKey)
            }

        default:
            return .error("HiChain: unexpected response step \(respStep)")
        }
    }
}
