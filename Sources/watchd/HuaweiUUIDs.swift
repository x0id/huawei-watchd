import CoreBluetooth
import Foundation

/// Known / suspected Huawei wearable GATT identifiers, used only to annotate
/// scan output. None of this is required for discovery — it just flags things
/// worth a closer look while we confirm the Watch D's service layout.
enum Huawei {
    /// Bluetooth SIG company identifier seen in Huawei manufacturer data (little-endian 0x7D 0x02).
    static let companyIdentifier: UInt16 = 0x027D

    /// Custom sync services observed on Huawei/Honor wearables.
    /// Older bands expose the fe01/fe02 pair without a single well-known service UUID;
    /// the Watch Fit 4 exposes service 0xFE86. We flag the whole 0xFExx 16-bit range.
    static let knownServices: [UInt16] = [0xFE86]

    /// Characteristics observed across the family (write / notify pairs).
    static let charLabels: [UInt16: String] = [
        0xFE01: "write (no response)",
        0xFE05: "write (no response, alt)",
        0xFE02: "notify",
        0xFE06: "notify (alt)",
        0xFE03: "notify (seen on bands)",
        0xFE04: "unknown (seen on bands)"
    ]

    /// Human label for a CBUUID if we recognize it, else nil.
    static func annotate(_ uuid: CBUUID) -> String? {
        guard let v = uuid.sixteenBit else { return nil }
        if let label = charLabels[v] { return "Huawei \(label)" }
        if knownServices.contains(v) { return "Huawei sync service (confirmed on Fit 4)" }
        if (0xFE00...0xFEFF).contains(v) { return "Huawei-range custom UUID (0xFExx)" }
        return nil
    }

    /// True if a peripheral/advertisement looks like it could be a Huawei wearable.
    static func looksRelevant(name: String?, serviceUUIDs: [CBUUID]) -> Bool {
        if let n = name?.lowercased() {
            if n.contains("huawei") || n.contains("honor") || n.contains("watch d") { return true }
        }
        for u in serviceUUIDs {
            if let v = u.sixteenBit, (0xFE00...0xFEFF).contains(v) { return true }
        }
        return false
    }
}

extension CBUUID {
    /// Returns the 16-bit short value if this UUID is a 16-bit Bluetooth UUID
    /// (either natively or embedded in the 0000xxxx-0000-1000-8000-00805F9B34FB base).
    var sixteenBit: UInt16? {
        let d = self.data
        if d.count == 2 {
            return (UInt16(d[0]) << 8) | UInt16(d[1])
        }
        if d.count == 16 {
            // Base UUID: 0000XXXX-0000-1000-8000-00805F9B34FB
            let baseSuffix: [UInt8] = [0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB]
            let bytes = [UInt8](d)
            if bytes[0] == 0x00, bytes[1] == 0x00, Array(bytes[4...]) == baseSuffix {
                return (UInt16(bytes[2]) << 8) | UInt16(bytes[3])
            }
        }
        return nil
    }
}

extension Data {
    var hex: String { map { String(format: "%02X", $0) }.joined(separator: " ") }
}
