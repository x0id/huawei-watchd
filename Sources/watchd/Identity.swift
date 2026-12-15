import Foundation

/// Our stable client identity.
///
/// Huawei's HiChain auth uses a client "android id" (any 16-byte value, sent as a
/// 32-char uppercase-hex ASCII string — the same format Gadgetbridge generates with
/// `bytesToHex(generateNonce())`). It is the client's `authId` in the HiChain exchange
/// and MUST stay the same across runs, or the watch won't recognise us on reconnect.
/// We generate one on first use and persist it under ~/.watchd/androidid.
enum Identity {
    private static var dir: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".watchd", isDirectory: true)
    }
    private static var file: URL { dir.appendingPathComponent("androidid") }

    /// The 32-char hex string, created and saved on first call.
    static func androidIdString() -> String {
        if let data = try? Data(contentsOf: file),
           let s = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           s.count == 32 {
            return s
        }
        let bytes = (0..<16).map { _ in UInt8.random(in: 0...255) }
        let s = bytes.map { String(format: "%02X", $0) }.joined()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? s.data(using: .utf8)?.write(to: file)
        return s
    }

    /// The bytes actually sent on the wire: the ASCII of the hex string.
    static func androidId() -> [UInt8] { Array(androidIdString().utf8) }

    // MARK: Long-term pairing key (HiChain returnKey)

    private static var secretFile: URL { dir.appendingPathComponent("secretkey") }

    static func loadSecretKey() -> [UInt8]? {
        guard let s = try? String(contentsOf: secretFile, encoding: .utf8) else { return nil }
        let hex = s.trimmingCharacters(in: .whitespacesAndNewlines)
        guard hex.count >= 2, hex.count % 2 == 0 else { return nil }
        var out: [UInt8] = []; var i = hex.startIndex
        while let j = hex.index(i, offsetBy: 2, limitedBy: hex.endIndex) {
            guard let v = UInt8(hex[i..<j], radix: 16) else { return nil }
            out.append(v); i = j
        }
        return out
    }

    static func saveSecretKey(_ key: [UInt8]) {
        let hex = key.map { String(format: "%02X", $0) }.joined()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? hex.data(using: .utf8)?.write(to: secretFile)
    }

    // MARK: Paired peripheral's CoreBluetooth identifier (for silent reconnect)

    private static var peripheralFile: URL { dir.appendingPathComponent("peripheral") }

    static func loadPeripheralId() -> UUID? {
        guard let s = try? String(contentsOf: peripheralFile, encoding: .utf8) else { return nil }
        return UUID(uuidString: s.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    static func savePeripheralId(_ id: UUID) {
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? id.uuidString.data(using: .utf8)?.write(to: peripheralFile)
    }
}
