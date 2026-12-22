import Foundation

/// Huawei Link Protocol framing.
///
///   byte 0        : magic 0x5A
///   bytes 1..2    : length (big-endian) of `content`
///   content[0]    : slice flag (0x00 = single / complete packet)
///   content[1]    : service id
///   content[2]    : command id
///   content[3..]  : TLVs (tag:1, length:1, value:length)
///   last 2 bytes  : CRC-16/XMODEM (poly 0x1021, init 0x0000), big-endian,
///                   computed over magic..end-of-content.
///
/// Known-good LinkParams request (service 1, command 1, four empty TLVs):
///   5A 00 0B 00 01 01 01 00 02 00 03 00 04 00 F1 3B
enum HuaweiFrame {
    static let magic: UInt8 = 0x5A

    struct TLV {
        let tag: UInt8
        let value: [UInt8]
    }

    // CRC-16/XMODEM, verified against the known LinkParams frame's F1 3B trailer.
    static func crc16(_ bytes: ArraySlice<UInt8>) -> UInt16 {
        var crc: UInt16 = 0x0000
        for b in bytes {
            crc ^= UInt16(b) << 8
            for _ in 0..<8 {
                if crc & 0x8000 != 0 { crc = (crc << 1) ^ 0x1021 } else { crc <<= 1 }
            }
        }
        return crc
    }

    // MARK: VarInt (Huawei's big-endian 7-bit varint; for values <128 it is a single byte).

    static func varIntEncode(_ value: Int) -> [UInt8] {
        var size = 0, v = value
        repeat { size += 1; v >>= 7 } while v != 0
        var out = [UInt8](repeating: 0, count: size)
        out[size - 1] = UInt8(value & 0x7F)
        var value = value
        for i in stride(from: size - 2, through: 0, by: -1) {
            value >>= 7
            out[i] = UInt8((value & 0x7F) | 0x80)
        }
        return out
    }

    static func varIntDecode(_ buf: [UInt8], at offset: Int) -> (value: Int, size: Int)? {
        var result = 0, i = offset
        while i < buf.count {
            let b = Int(buf[i])
            result += (b & 0x7F)
            if (b & 0x80) == 0 { return (result, i - offset + 1) }
            result <<= 7
            i += 1
        }
        return nil
    }

    /// Serialize TLVs to bytes with VarInt lengths.
    static func serializeTLVs(_ tlvs: [TLV]) -> [UInt8] {
        var out: [UInt8] = []
        for t in tlvs {
            out.append(t.tag)
            out.append(contentsOf: varIntEncode(t.value.count))
            out.append(contentsOf: t.value)
        }
        return out
    }

    private static func frameFromContent(_ content: [UInt8]) -> [UInt8] {
        var frame: [UInt8] = [magic, UInt8(content.count >> 8), UInt8(content.count & 0xFF)]
        frame.append(contentsOf: content)
        let crc = crc16(frame[0..<frame.count])
        frame.append(UInt8(crc >> 8))
        frame.append(UInt8(crc & 0xFF))
        return frame
    }

    static func build(service: UInt8, command: UInt8, tlvs: [TLV]) -> [UInt8] {
        var content: [UInt8] = [0x00, service, command] // slice flag 0x00 = complete
        content.append(contentsOf: serializeTLVs(tlvs))
        return frameFromContent(content)
    }

    /// Build one or more physical packets, slicing when the body exceeds `sliceSize`.
    /// Mirrors Gadgetbridge's serializeSliced: slice byte 1=first/2=mid/3=last, a
    /// per-packet sequence byte, and service/command only in the first slice.
    static func buildSliced(service: UInt8, command: UInt8, tlvs: [TLV], sliceSize: Int) -> [[UInt8]] {
        let tlvBytes = serializeTLVs(tlvs)
        let headerLength = 5, bodyHeaderLength = 2, footerLength = 2
        let maxBodySize = sliceSize - headerLength - footerLength
        let packetCount = Int((Double(tlvBytes.count + bodyHeaderLength) / Double(maxBodySize)).rounded(.up))
        if packetCount <= 1 { return [build(service: service, command: command, tlvs: tlvs)] }

        var out: [[UInt8]] = []
        var cursor = 0
        var slice: UInt8 = 0x01
        var seq: UInt8 = 0x00
        var remaining = tlvBytes.count
        for i in 0..<packetCount {
            let packetSize = min(sliceSize, remaining + headerLength + footerLength)
            if i == packetCount - 1 { slice = 0x03 }
            var content: [UInt8] = [slice, seq]
            seq &+= 1
            var contentSize = packetSize - headerLength - footerLength
            if slice == 0x01 {
                content.append(service); content.append(command)
                contentSize -= bodyHeaderLength
                slice = 0x02
            }
            let chunk = Array(tlvBytes[cursor..<cursor + contentSize])
            content.append(contentsOf: chunk)
            cursor += contentSize
            remaining -= contentSize
            out.append(frameFromContent(content))
        }
        return out
    }

    /// LinkParams request: service 1, command 1, four empty TLVs (tags 1..4).
    static func linkParamsRequest() -> [UInt8] {
        build(service: 0x01, command: 0x01,
              tlvs: [TLV(tag: 1, value: []), TLV(tag: 2, value: []),
                     TLV(tag: 3, value: []), TLV(tag: 4, value: [])])
    }

    /// DeviceConfig service id and the sub-command ids we use.
    static let serviceDeviceConfig: UInt8 = 0x01
    static let cmdLinkParams: UInt8 = 0x01
    static let cmdSecurityNegotiation: UInt8 = 0x33
    static let cmdPinCode: UInt8 = 0x2C
    static let cmdHiChain: UInt8 = 0x28
    static let cmdProductInfo: UInt8 = 0x07   // GetProductInformation (first post-auth command)
    static let cmdBatteryLevel: UInt8 = 0x08  // GetBatteryLevel (reply tag1 = percentage byte)
    static let cmdTime: UInt8 = 0x05          // SetTime (TimeRequest)
    static let cmdSupportedServices: UInt8 = 0x02 // GetSupportedServices (init finalizer)
    static let cmdWearStatus: UInt8 = 0x3D    // WearStatus (GetWearStatus)
    static let cmdExpandCapability: UInt8 = 0x37 // GetExpandCapability
    static let cmdConnectStatus: UInt8 = 0x35 // GetConnectStatus
    static let cmdSetUpDeviceStatus: UInt8 = 0x3E // announce companion (relationship + name)
    static let cmdPhoneInfo: UInt8 = 0x10     // PhoneInfo (watch asks the phone for its info)

    /// Huawei's universal success/result code, carried in response tag 0x7F as a
    /// 4-byte big-endian integer (0x000186A0 = 100000).
    static let resultTag: UInt8 = 0x7F
    static let successCode: [UInt8] = [0x00, 0x01, 0x86, 0xA0]

    /// Post-auth encryption envelope tags (CryptoTags in Gadgetbridge):
    ///   0x7C encryption flag (0x01), 0x7D init vector, 0x7E ciphertext.
    static let tagCryptoEncryption: UInt8 = 0x7C
    static let tagCryptoInitVector: UInt8 = 0x7D
    static let tagCryptoCipherText: UInt8 = 0x7E

    /// Build an ENCRYPTED request. After HiChain auth, the inner TLVs are AES-GCM
    /// sealed (key = the session returnKey, 16-byte random IV, no AAD — the Watch D
    /// path, deviceSupportType 0x04) and wrapped as the 0x7C/0x7D/0x7E envelope;
    /// service/command stay in the clear frame header. Encryption happens BEFORE
    /// slicing, so we serialize+encrypt the inner TLVs, then slice the envelope.
    static func buildEncrypted(service: UInt8, command: UInt8, innerTLVs: [TLV],
                               key: [UInt8], sliceSize: Int) throws -> [[UInt8]] {
        let plaintext = serializeTLVs(innerTLVs)
        var iv = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 { iv[i] = UInt8.random(in: 0...255) }
        let cipher = try HuaweiCrypto.aesGcmEncrypt(plaintext, key: key, nonce: iv, aad: [])
        let envelope = [
            TLV(tag: tagCryptoEncryption, value: [0x01]),
            TLV(tag: tagCryptoInitVector, value: iv),
            TLV(tag: tagCryptoCipherText, value: cipher),
        ]
        return buildSliced(service: service, command: command, tlvs: envelope, sliceSize: sliceSize)
    }

    /// Like `buildEncrypted` but seals already-serialized inner bytes directly, so a
    /// captured plaintext payload can be replayed verbatim (used by the init replay).
    static func buildEncryptedRaw(service: UInt8, command: UInt8, inner: [UInt8],
                                  key: [UInt8], sliceSize: Int) throws -> [[UInt8]] {
        var iv = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 { iv[i] = UInt8.random(in: 0...255) }
        let cipher = try HuaweiCrypto.aesGcmEncrypt(inner, key: key, nonce: iv, aad: [])
        let envelope = [
            TLV(tag: tagCryptoEncryption, value: [0x01]),
            TLV(tag: tagCryptoInitVector, value: iv),
            TLV(tag: tagCryptoCipherText, value: cipher),
        ]
        return buildSliced(service: service, command: command, tlvs: envelope, sliceSize: sliceSize)
    }

    /// If `frame` carries an encrypted envelope (tag 0x7E present), decrypt it with
    /// the session key and return the inner TLVs; nil if it isn't encrypted.
    static func decryptInner(_ frame: Frame, key: [UInt8]) throws -> [TLV]? {
        guard let cipher = frame.tlvs.first(where: { $0.tag == tagCryptoCipherText })?.value,
              let iv = frame.tlvs.first(where: { $0.tag == tagCryptoInitVector })?.value else {
            return nil
        }
        let plaintext = try HuaweiCrypto.aesGcmDecrypt(cipher, key: key, nonce: iv, aad: [])
        return parseTLVs(plaintext, from: 0)
    }

    /// Like `decryptInner`, but returns the raw plaintext bytes without parsing them as
    /// TLVs. Used for the file-download BlockResponse (0x2c/0x05), whose decrypted body
    /// is a raw `fileId ‖ offset ‖ unknown ‖ data` record, not a TLV list.
    static func decryptInnerRaw(_ frame: Frame, key: [UInt8]) throws -> [UInt8]? {
        guard let cipher = frame.tlvs.first(where: { $0.tag == tagCryptoCipherText })?.value,
              let iv = frame.tlvs.first(where: { $0.tag == tagCryptoInitVector })?.value else {
            return nil
        }
        return try HuaweiCrypto.aesGcmDecrypt(cipher, key: key, nonce: iv, aad: [])
    }

    /// GetProductInformation inner TLVs: a set of empty request tags (non-AW path).
    static func productInfoRequestTLVs() -> [TLV] {
        let tags: [UInt8] = [0x01, 0x02, 0x07, 0x09, 0x0A, 0x11, 0x12, 0x16,
                             0x1A, 0x1D, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23]
        return tags.map { TLV(tag: $0, value: []) }
    }

    /// SetTime (TimeRequest) inner TLVs: tag1 = epoch seconds (4-byte BE),
    /// tag2 = [hour-offset byte, minute-offset byte] (Gadgetbridge's getTimeAndZoneId;
    /// the zone-id string it builds is not put in the TLV).
    static func timeRequestTLVs(now: Date = Date(), timeZone: TimeZone = .current) -> [TLV] {
        let epoch = UInt32(now.timeIntervalSince1970)
        let t1: [UInt8] = [UInt8(epoch >> 24), UInt8((epoch >> 16) & 0xFF),
                           UInt8((epoch >> 8) & 0xFF), UInt8(epoch & 0xFF)]
        let off = timeZone.secondsFromGMT(for: now) // includes DST
        // Match Java's integer semantics (truncation toward zero, sign-following %).
        let hour: Int = off < 0 ? (-off / 3600 + 128) : (off / 3600)
        let minute: Int = (off / 60) % 60
        let t2: [UInt8] = [UInt8(truncatingIfNeeded: hour), UInt8(truncatingIfNeeded: minute)]
        return [TLV(tag: 0x01, value: t1), TLV(tag: 0x02, value: t2)]
    }

    /// SetTimeZone (command 0x32): tag1 = epoch (4-byte BE), tag2 = [hour,minute]
    /// offset (same encoding as SetTime), tag3 = IANA zone-id string. Observed in the
    /// official-app pairing capture.
    static func setTimeZoneTLVs(now: Date = Date(), timeZone: TimeZone = .current) -> [TLV] {
        let t = timeRequestTLVs(now: now, timeZone: timeZone)
        return t + [TLV(tag: 0x03, value: Array(timeZone.identifier.utf8))]
    }

    /// GetSupportedServices inner TLVs: tag1 = the list of service ids the client
    /// supports (Gadgetbridge's knownSupportedServices). The watch replies with the
    /// subset it supports; GB runs this LAST in init as it kicks off dynamic-service
    /// setup — i.e. the milestone that finalizes a first-time pairing.
    static func supportedServicesRequestTLVs() -> [TLV] {
        let known: [UInt8] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
            0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14,
            0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1D, 0x20,
            0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2A, 0x2B, 0x2D, 0x2E,
            0x30, 0x32, 0x33, 0x34, 0x35,
        ]
        return [TLV(tag: 0x01, value: known)]
    }

    /// GetExpandCapability inner TLVs: a single empty tag1.
    static func expandCapabilityRequestTLVs() -> [TLV] { [TLV(tag: 0x01, value: [])] }

    /// GetConnectStatus inner TLVs: tag1 = 0x01.
    static func connectStatusRequestTLVs() -> [TLV] { [TLV(tag: 0x01, value: [0x01])] }

    /// GetWearStatus inner TLVs: a single empty tag1 (the phone-initiated form).
    static func wearStatusRequestTLVs() -> [TLV] { [TLV(tag: 0x01, value: [])] }

    /// SetUpDeviceStatus inner TLVs — announces this companion to the watch:
    /// tag1 = relationship (1 = main device), tag2 = device name, tag3 = 0x00.
    static func setUpDeviceStatusTLVs(relationship: UInt8, deviceName: String) -> [TLV] {
        [TLV(tag: 0x01, value: [relationship]),
         TLV(tag: 0x02, value: Array(deviceName.utf8)),
         TLV(tag: 0x03, value: [0x00])]
    }

    /// PhoneInfo response: the watch sends a PhoneInfo request listing the info tags
    /// it wants; we fill each as Gadgetbridge does — tag 0x11 = AppVersion int
    /// 1400106310 (14.1.6.310), tag 0x15 = empty, tags 0x00/0x0F skipped, everything
    /// else a single 0x00 byte.
    static func phoneInfoResponseTLVs(requestedTags: [UInt8]) -> [TLV] {
        let appVersion: UInt32 = 1400106310
        let appBytes: [UInt8] = [UInt8(appVersion >> 24), UInt8((appVersion >> 16) & 0xFF),
                                 UInt8((appVersion >> 8) & 0xFF), UInt8(appVersion & 0xFF)]
        var out: [TLV] = []
        for b in requestedTags {
            switch b {
            case 0x00, 0x0F: continue
            case 0x11: out.append(TLV(tag: 0x11, value: appBytes))
            case 0x15: out.append(TLV(tag: 0x15, value: []))
            default:   out.append(TLV(tag: b, value: [0x00]))
            }
        }
        return out
    }

    /// PinCode request (service 1, command 0x2C): a single empty TLV (tag 1).
    /// The response carries tag1=ciphertext, tag2=IV (AES-CBC under the static
    /// digest secret), which we decrypt locally — no session key needed.
    static func pinCodeRequest() -> [UInt8] {
        build(service: serviceDeviceConfig, command: cmdPinCode, tlvs: [TLV(tag: 0x01, value: [])])
    }

    /// SecurityNegotiation request (service 1, command 0x33), mirroring
    /// Gadgetbridge's DeviceConfig.SecurityNegotiation.Request tag order:
    ///   tag1=authMode, tag2=0x01 (only authMode 2/4), tag5=deviceId,
    ///   tag3=0x01, tag4=0x00, then authMode 4 adds tag6 (empty) + tag7=phoneModel,
    ///   and encryptMethod==1 adds tag0x0D=0x01.
    static func securityNegotiationRequest(authMode: UInt8,
                                           deviceId: [UInt8],
                                           phoneModel: String,
                                           encryptMethod: UInt8 = 0) -> [UInt8] {
        var tlvs: [TLV] = [TLV(tag: 0x01, value: [authMode])]
        if authMode == 0x02 || authMode == 0x04 { tlvs.append(TLV(tag: 0x02, value: [0x01])) }
        tlvs.append(TLV(tag: 0x05, value: deviceId))
        tlvs.append(TLV(tag: 0x03, value: [0x01]))
        tlvs.append(TLV(tag: 0x04, value: [0x00]))
        if authMode == 0x04 {
            tlvs.append(TLV(tag: 0x06, value: []))
            tlvs.append(TLV(tag: 0x07, value: Array(phoneModel.utf8)))
        }
        if encryptMethod == 0x01 { tlvs.append(TLV(tag: 0x0D, value: [0x01])) }
        return build(service: serviceDeviceConfig, command: cmdSecurityNegotiation, tlvs: tlvs)
    }

    struct Frame {
        let sliceFlag: UInt8
        let service: UInt8
        let command: UInt8
        let tlvs: [TLV]
        let crcOK: Bool
    }

    /// Parse TLVs (VarInt lengths) from `content` starting at `offset`.
    static func parseTLVs(_ content: [UInt8], from offset: Int) -> [TLV] {
        var tlvs: [TLV] = []
        var i = offset
        while i < content.count {
            let tag = content[i]
            i += 1
            // A lone trailing 0x00 tag is padding.
            if i == content.count && tag == 0 { break }
            guard let (len, sz) = varIntDecode(content, at: i) else { break }
            i += sz
            guard i + len <= content.count else { break }
            tlvs.append(TLV(tag: tag, value: Array(content[i..<i + len])))
            i += len
        }
        return tlvs
    }

    /// A physical packet as it came off the wire, before slice reassembly.
    ///   slice: 0 = unsliced, 1 = first, 2 = middle, 3 = last.
    ///   body:  the content after the slice/seq header — for unsliced and first
    ///          slices this begins with [service, command, …]; for middle/last
    ///          slices it is a raw TLV-byte fragment.
    struct Packet { let slice: UInt8; let body: [UInt8]; let crcOK: Bool }

    static func parsePacket(_ buf: [UInt8]) -> (packet: Packet, consumed: Int)? {
        guard buf.count >= 5, buf[0] == magic else { return nil }
        let len = (Int(buf[1]) << 8) | Int(buf[2])
        let total = 3 + len + 2
        guard buf.count >= total, len >= 1 else { return nil }

        let content = Array(buf[3..<(3 + len)])
        let gotCRC = (UInt16(buf[3 + len]) << 8) | UInt16(buf[3 + len + 1])
        let crcOK = gotCRC == crc16(buf[0..<(3 + len)])

        let slice = content[0]
        let body: [UInt8]
        if slice == 1 || slice == 2 || slice == 3 {
            body = content.count >= 2 ? Array(content[2...]) : []   // drop slice + seq
        } else {
            body = Array(content[1...])                              // drop slice flag
        }
        return (Packet(slice: slice, body: body, crcOK: crcOK), total)
    }

    /// Build a logical Frame from fully reassembled content bytes [service, command, TLVs…].
    static func frameFromReassembled(_ content: [UInt8], crcOK: Bool) -> Frame? {
        guard content.count >= 2 else { return nil }
        return Frame(sliceFlag: 0, service: content[0], command: content[1],
                     tlvs: parseTLVs(content, from: 2), crcOK: crcOK)
    }

    /// Parse a single complete UNSLICED frame (used by self-tests and simple flows).
    static func parse(_ buf: [UInt8]) -> (frame: Frame, consumed: Int)? {
        guard let (pkt, consumed) = parsePacket(buf) else { return nil }
        guard pkt.slice == 0, let frame = frameFromReassembled(pkt.body, crcOK: pkt.crcOK) else { return nil }
        return (frame, consumed)
    }
}

extension Array where Element == UInt8 {
    var hexString: String { map { String(format: "%02X", $0) }.joined(separator: " ") }
}
