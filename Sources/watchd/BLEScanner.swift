import CoreBluetooth
import Foundation

enum Mode {
    case scan(showAll: Bool)
    case connect(target: String)       // connect + dump the GATT tree
    case linkParams(target: String)    // connect + run the clear-text LinkParams handshake
    case secneg(target: String)        // LinkParams, then the SecurityNegotiation exchange
    case pincode(target: String)       // LinkParams, SecurityNegotiation, then GetPincode
    case pair(target: String)          // full HiChain3 pairing (…, GetPincode, then the PAKE)
    case reconnect(target: String)     // silent re-auth with the stored key (HiChain op2, no PIN)
    case battery(target: String)       // silent re-auth, then read the battery level and exit
}

/// Default phone model we present to the watch in SecurityNegotiation (tag 7).
/// Any string works; the watch may show it as the connected device's name.
private let kPhoneModel = "watchd"

// Huawei sync channel on the Watch D (confirmed by GATT dump).
private let kSyncWriteUUID  = CBUUID(string: "FE01") // write / writeWithoutResponse
private let kSyncNotifyUUID = CBUUID(string: "FE02") // notify

// Standard Device Information Service characteristics (readable without auth).
private let disNames: [CBUUID: String] = [
    CBUUID(string: "2A29"): "manufacturer",
    CBUUID(string: "2A24"): "model",
    CBUUID(string: "2A25"): "serial",
    CBUUID(string: "2A26"): "firmware",
    CBUUID(string: "2A27"): "hardware",
    CBUUID(string: "2A28"): "software",
]

/// Minimal CoreBluetooth central for exploring the Watch D's advertisement and GATT layout.
final class BLEScanner: NSObject {
    private var central: CBCentralManager!
    private let mode: Mode
    private let timeout: TimeInterval

    // Keep strong references to peripherals we connect to; CoreBluetooth won't.
    private var connecting: CBPeripheral?
    private var seen: Set<UUID> = []

    // GATT discovery bookkeeping for connect mode.
    private var pendingServices = 0

    // LinkParams-mode state.
    private var writeChar: CBCharacteristic?
    private var notifyChar: CBCharacteristic?
    private var disChars: [CBCharacteristic] = []
    private var rxBuffer: [UInt8] = []
    private var linkParamsSent = false
    private var secNegSent = false
    private var pinSent = false
    private var authVersion = 1        // from LinkParams tag5[1]
    private var encryptMethod: UInt8 = 0 // from LinkParams tag0x0C (absent → 0 = AES-CBC)
    private var sliceSize = 0xF4       // from LinkParams tag2 (default 244)
    private var sliceAccum: [UInt8] = [] // reassembly buffer for sliced responses
    private var hichain: HiChainEngine?

    // Post-auth encrypted channel state.
    private var sessionKey: [UInt8] = []  // the HiChain returnKey; encrypts this session's traffic
    private var postAuthSent = false      // an encrypted command has been written
    private var postAuthConfirmed = false // the watch answered over the authenticated channel

    // Post-auth init sequence (the first-pair "configure" dance the watch waits for).
    private struct InitStep { let service: UInt8; let cmd: UInt8; let inner: () -> [UInt8]; let label: String }
    private var initQueue: [InitStep] = []
    private var initIndex = 0
    private var initGen = 0   // guards the per-step timeout against a reply that already advanced

    /// The target id/name for any mode that connects to one peripheral.
    private var targetString: String? {
        switch mode {
        case .scan: return nil
        case .connect(let t), .linkParams(let t), .secneg(let t), .pincode(let t),
             .pair(let t), .reconnect(let t), .battery(let t): return t
        }
    }

    /// True for the modes that re-authenticate silently with the stored key (HiChain
    /// op2, no PIN, no on-watch confirm): reconnect and battery. They share the
    /// bonded-peripheral retrieval path and skip GetPincode.
    private var silentAuth: Bool {
        switch mode {
        case .reconnect, .battery: return true
        default: return false
        }
    }

    init(mode: Mode, timeout: TimeInterval) {
        self.mode = mode
        self.timeout = timeout
        super.init()
    }

    func start() {
        // Arm a watchdog on a background thread FIRST. If the Bluetooth stack is
        // unreachable (e.g. a sandbox with no access to bluetoothd), creating the
        // CBCentralManager below can block the main thread indefinitely; a global-queue
        // timer runs on its own thread and still fires, so the process never hangs.
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout + 2) { [weak self] in
            self?.finishTimeout()
        }
        diag("creating CBCentralManager …")
        central = CBCentralManager(delegate: self, queue: nil)
        diag("CBCentralManager created; waiting for state callback …")
    }

    private func finishTimeout() {
        switch mode {
        case .scan:
            log("\nScan window elapsed (\(Int(timeout))s). Done.")
            if seen.isEmpty {
                log("No BLE peripherals seen. Is the watch awake and not already connected to a phone?")
                log("Also check: System Settings → Privacy & Security → Bluetooth → allow your terminal.")
            }
            exit(0)
        case .connect:
            log("\nTimed out before completing GATT discovery (\(Int(timeout))s).")
            exit(2)
        case .linkParams:
            log("\nTimed out during the LinkParams exchange (\(Int(timeout))s).")
            if !linkParamsSent {
                log("Never reached the point of sending the request — connection or discovery stalled.")
            } else {
                log("Request was sent but no complete response arrived on fe02.")
                if !rxBuffer.isEmpty { log("Partial bytes received: \(rxBuffer.hexString)") }
            }
            exit(2)
        case .secneg:
            log("\nTimed out during the SecurityNegotiation exchange (\(Int(timeout))s).")
            if !linkParamsSent {
                log("Never sent LinkParams — connection or discovery stalled.")
            } else if !secNegSent {
                log("LinkParams was sent but no response arrived, so SecurityNegotiation never started.")
            } else {
                log("SecurityNegotiation was sent but no complete response arrived on fe02.")
            }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .pincode:
            log("\nTimed out during the GetPincode exchange (\(Int(timeout))s).")
            if !linkParamsSent { log("Never sent LinkParams — connection or discovery stalled.") }
            else if !secNegSent { log("Stalled before SecurityNegotiation.") }
            else if !pinSent { log("SecurityNegotiation sent but no response, so GetPincode never started.") }
            else { log("GetPincode was sent but no complete response arrived on fe02.") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .pair:
            if postAuthConfirmed {
                log("\nWindow elapsed (\(Int(timeout))s) with the authenticated channel held open.")
                log("The watch had full encrypted traffic and the connection never dropped — if it")
                log("showed \"paired\"/\"connected\", you're bonded. Verify with `watchd reconnect \"WATCH D\"`.")
                exit(0)
            }
            if postAuthSent {
                log("\nThe PAKE completed and an encrypted command was sent, but no authenticated")
                log("reply arrived before the window closed (\(Int(timeout))s). The watch may still have")
                log("committed — check it, then verify with `watchd reconnect \"WATCH D\"`.")
                exit(0)
            }
            log("\nTimed out during HiChain pairing (\(Int(timeout))s).")
            if hichain == nil { log("Stalled before the PAKE started (preamble incomplete).") }
            else { log("The PAKE was in progress — did you confirm/accept the pairing on the watch in time?") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .reconnect:
            if postAuthSent {
                log("\nop2 completed and an encrypted command was sent, but no authenticated reply")
                log("arrived (\(Int(timeout))s). The stored key likely still matches; try again.")
                exit(0)
            }
            log("\nTimed out during silent reconnect (\(Int(timeout))s).")
            if hichain == nil { log("Stalled before HiChain op2 started (preamble incomplete).") }
            else { log("op2 was in progress but didn't complete.") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .battery:
            if postAuthSent {
                log("\nAuthenticated OK and the battery request was sent, but no reply arrived")
                log("before the window closed (\(Int(timeout))s). Try again.")
                exit(2)
            }
            log("\nTimed out before reading the battery (\(Int(timeout))s).")
            if hichain == nil { log("Stalled before HiChain op2 started (preamble incomplete).") }
            else { log("op2 was in progress but didn't complete.") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        }
    }

    // MARK: - Matching

    private func matches(_ peripheral: CBPeripheral, advName: String?, _ target: String) -> Bool {
        if peripheral.identifier.uuidString.caseInsensitiveCompare(target) == .orderedSame { return true }
        let names = [peripheral.name, advName].compactMap { $0?.lowercased() }
        return names.contains { $0.contains(target.lowercased()) }
    }
}

// MARK: - CBCentralManagerDelegate

extension BLEScanner: CBCentralManagerDelegate {
    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        diag("state callback fired: state=\(central.state.rawValue)")
        switch central.state {
        case .poweredOn:
            if let target = targetString {
                // Fast path: if target is a known peripheral UUID, retrieve it directly.
                if let uuid = UUID(uuidString: target),
                   let p = central.retrievePeripherals(withIdentifiers: [uuid]).first {
                    log("Found known peripheral \(p.identifier). Connecting …")
                    connect(p)
                    return
                }
                // Silent reconnect: a bonded peripheral won't advertise a scannable name,
                // so retrieve it directly — by the id saved at pairing, or as an already-
                // connected Huawei (0xFE86) peripheral — instead of scanning.
                if silentAuth {
                    let fe86 = CBUUID(string: "FE86")
                    var candidates: [CBPeripheral] = []
                    if let saved = Identity.loadPeripheralId() {
                        candidates += central.retrievePeripherals(withIdentifiers: [saved])
                    }
                    candidates += central.retrieveConnectedPeripherals(withServices: [fe86])
                    if let p = candidates.first {
                        log("Retrieved bonded peripheral \(p.name ?? p.identifier.uuidString) directly (no scan). Connecting …")
                        connect(p)
                        return
                    }
                    log("No saved/connected peripheral to retrieve; falling back to scanning for \"\(target)\" …\n")
                }
                log("Bluetooth on. Scanning for a peripheral matching \"\(target)\" …\n")
            } else {
                log("Bluetooth on. Scanning for \(timeout.formatted())s …\n")
            }
            // allowDuplicates lets us keep updating RSSI while scanning.
            central.scanForPeripherals(withServices: nil,
                                       options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
        case .poweredOff:
            log("Bluetooth is powered off. Turn it on and retry."); exit(3)
        case .unauthorized:
            log("Not authorized to use Bluetooth. Grant your terminal app access in");
            log("System Settings → Privacy & Security → Bluetooth, then retry."); exit(4)
        case .unsupported:
            log("This machine reports no Bluetooth LE support."); exit(5)
        default:
            log("Bluetooth state: \(central.state.rawValue) (waiting) …")
        }
    }

    func centralManager(_ central: CBCentralManager,
                        didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any],
                        rssi RSSI: NSNumber) {
        let advName = advertisementData[CBAdvertisementDataLocalNameKey] as? String
        let serviceUUIDs = advertisementData[CBAdvertisementDataServiceUUIDsKey] as? [CBUUID] ?? []

        if let target = targetString {
            // On reconnect the watch no longer advertises its pairing name, so also
            // accept any peripheral advertising the Huawei sync service (0xFE86).
            var accept = matches(peripheral, advName: advName, target)
            if !accept, silentAuth {
                accept = serviceUUIDs.contains { $0.sixteenBit == 0xFE86 }
            }
            guard accept else { return }
            central.stopScan()
            log("Matched \(describe(peripheral, advName: advName)). Connecting …")
            connect(peripheral)
            return
        }

        if case .scan(let showAll) = mode {
            let relevant = Huawei.looksRelevant(name: peripheral.name ?? advName, serviceUUIDs: serviceUUIDs)
            guard showAll || relevant else { return }
            guard !seen.contains(peripheral.identifier) else { return }
            seen.insert(peripheral.identifier)
            printAdvertisement(peripheral, advName: advName, adv: advertisementData,
                               services: serviceUUIDs, rssi: RSSI, relevant: relevant)
        }
    }

    private func connect(_ peripheral: CBPeripheral) {
        connecting = peripheral
        peripheral.delegate = self
        central.connect(peripheral, options: nil)
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        log("Connected to \(peripheral.name ?? peripheral.identifier.uuidString). Discovering services …\n")
        // Remember the CoreBluetooth identifier so a later silent reconnect can retrieve
        // the bonded peripheral directly (it won't be advertising a scannable name).
        switch mode {
        case .pair, .reconnect, .battery: Identity.savePeripheralId(peripheral.identifier)
        default: break
        }
        peripheral.discoverServices(nil)
    }

    func centralManager(_ central: CBCentralManager,
                        didFailToConnect peripheral: CBPeripheral, error: Error?) {
        log("Failed to connect: \(error?.localizedDescription ?? "unknown error")"); exit(6)
    }

    func centralManager(_ central: CBCentralManager,
                        didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        log("Disconnected: \(error?.localizedDescription ?? "clean")")
    }
}

// MARK: - CBPeripheralDelegate (connect mode: dump GATT)

extension BLEScanner: CBPeripheralDelegate {
    func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        if let error { log("Service discovery error: \(error.localizedDescription)"); exit(7) }
        let services = peripheral.services ?? []
        pendingServices = services.count
        if services.isEmpty { log("No services found."); exit(0) }
        for service in services {
            log("Service \(fmt(service.uuid))")
            peripheral.discoverCharacteristics(nil, for: service)
        }
    }

    func peripheral(_ peripheral: CBPeripheral,
                    didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        if let error { log("  (characteristic error on \(fmt(service.uuid)): \(error.localizedDescription))") }
        for c in service.characteristics ?? [] {
            if case .connect = mode {
                log("    char \(fmt(c.uuid))  [\(props(c.properties))]")
            }
            if c.uuid == kSyncWriteUUID,
               c.properties.contains(.writeWithoutResponse) || c.properties.contains(.write) {
                writeChar = c
            }
            if c.uuid == kSyncNotifyUUID, c.properties.contains(.notify) {
                notifyChar = c
            }
            if disNames[c.uuid] != nil { disChars.append(c) }
        }
        pendingServices -= 1
        guard pendingServices <= 0 else { return }

        switch mode {
        case .scan:
            break // not reachable in peripheral delegate
        case .connect:
            log("\nGATT dump complete. Look for a service in the 0xFExx range with a")
            log("write-without-response + notify characteristic pair — that's the sync channel.")
            exit(0)
        case .linkParams, .secneg, .pincode, .pair, .reconnect, .battery:
            beginLinkParams(peripheral)
        }
    }
}

// MARK: - LinkParams handshake (clear-text preamble, no auth)

extension BLEScanner {
    private func beginLinkParams(_ peripheral: CBPeripheral) {
        guard let notifyChar else {
            log("Could not find the fe02 notify characteristic. Aborting."); exit(8)
        }
        guard writeChar != nil else {
            log("Could not find the fe01 write characteristic. Aborting."); exit(8)
        }

        // Validate the framing layer against the known-good LinkParams frame
        // BEFORE sending anything to the watch.
        let frame = HuaweiFrame.linkParamsRequest()
        let known = "5A 00 0B 00 01 01 01 00 02 00 03 00 04 00 F1 3B"
        let ok = frame.hexString == known
        log("LinkParams request frame: \(frame.hexString)")
        log("Framing self-test vs known-good frame: \(ok ? "PASS ✓" : "FAIL ✗ (expected \(known))")\n")

        // Device-info strings need no auth — a quick round-trip sanity check.
        for c in disChars { peripheral.readValue(for: c) }

        log("Subscribing to fe02 (notify) …")
        peripheral.setNotifyValue(true, for: notifyChar)
    }

    func peripheral(_ peripheral: CBPeripheral,
                    didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        guard characteristic.uuid == kSyncNotifyUUID else { return }
        if let error { log("Failed to subscribe to fe02: \(error.localizedDescription)"); exit(9) }
        guard characteristic.isNotifying, !linkParamsSent, let writeChar else { return }
        linkParamsSent = true
        let frame = HuaweiFrame.linkParamsRequest()
        let type: CBCharacteristicWriteType =
            writeChar.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
        log("Sending LinkParams request on fe01 (\(type == .withoutResponse ? "no response" : "with response")) …")
        peripheral.writeValue(Data(frame), for: writeChar, type: type)
    }

    func peripheral(_ peripheral: CBPeripheral,
                    didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        if let error {
            log("Value error on \(fmt(characteristic.uuid)): \(error.localizedDescription)"); return
        }
        guard let data = characteristic.value else { return }

        if let name = disNames[characteristic.uuid] {
            let s = String(data: data, encoding: .utf8) ?? data.hex
            log("  device-info \(name): \(s)")
            return
        }

        if characteristic.uuid == kSyncNotifyUUID {
            log("fe02 notify (\(data.count) bytes): \(data.hex)")
            rxBuffer.append(contentsOf: [UInt8](data))
            // Parse physical packets and reassemble sliced ones (slice 1=first/2=mid/3=last)
            // into a logical frame before dispatching.
            while let (pkt, consumed) = HuaweiFrame.parsePacket(rxBuffer) {
                rxBuffer.removeFirst(consumed)
                if !pkt.crcOK { log("  (dropping a packet with a bad CRC)"); continue }
                switch pkt.slice {
                case 0:
                    if let frame = HuaweiFrame.frameFromReassembled(pkt.body, crcOK: true) { handle(frame) }
                case 1:
                    sliceAccum = pkt.body
                case 2:
                    sliceAccum.append(contentsOf: pkt.body)
                case 3:
                    sliceAccum.append(contentsOf: pkt.body)
                    if let frame = HuaweiFrame.frameFromReassembled(sliceAccum, crcOK: true) { handle(frame) }
                    sliceAccum = []
                default:
                    break
                }
            }
        }
    }

    private func handle(_ frameIn: HuaweiFrame.Frame) {
        var frame = frameIn
        // Post-auth: if this frame is an AES-GCM envelope (tag 0x7E) and we hold a
        // session key, decrypt it in place so the real inner TLVs are dispatched.
        // service/command stay in the clear header, so they're already correct.
        if !sessionKey.isEmpty, frame.tlvs.contains(where: { $0.tag == HuaweiFrame.tagCryptoCipherText }) {
            do {
                if let inner = try HuaweiFrame.decryptInner(frame, key: sessionKey) {
                    frame = HuaweiFrame.Frame(sliceFlag: frame.sliceFlag, service: frame.service,
                                              command: frame.command, tlvs: inner, crcOK: frame.crcOK)
                    log("\n── Response frame (decrypted) ──")
                    log("  service \(hx(frame.service))  command \(hx(frame.command))  slice \(hx(frame.sliceFlag))  crc \(frame.crcOK ? "OK" : "BAD")")
                    for t in frame.tlvs { log("  tag \(t.tag) (len \(t.value.count)): \(t.value.hexString)") }
                    dispatch(frame)
                    return
                }
            } catch {
                log("\n  (could not decrypt an encrypted frame with the session key: \(error))")
                return
            }
        }
        log("\n── Response frame ──")
        log("  service \(hx(frame.service))  command \(hx(frame.command))  slice \(hx(frame.sliceFlag))  crc \(frame.crcOK ? "OK" : "BAD")")
        for t in frame.tlvs {
            log("  tag \(t.tag) (len \(t.value.count)): \(t.value.hexString)")
        }
        dispatch(frame)
    }

    private func dispatch(_ frame: HuaweiFrame.Frame) {
        // LinkParams response.
        if frame.service == HuaweiFrame.serviceDeviceConfig, frame.command == HuaweiFrame.cmdLinkParams {
            // Capture fields later steps need.
            if let v = frame.tlvs.first(where: { $0.tag == 0x05 })?.value, v.count >= 2 { authVersion = Int(v[1]) }
            encryptMethod = frame.tlvs.first { $0.tag == 0x0C }?.value.first ?? 0
            if let v = frame.tlvs.first(where: { $0.tag == 0x02 })?.value, v.count >= 2 {
                sliceSize = (Int(v[0]) << 8) | Int(v[1])
            }
            interpretLinkParams(frame)
            switch mode {
            case .secneg, .pincode, .pair, .reconnect, .battery:
                sendSecurityNegotiation(fromLinkParams: frame)
                return // wait for the SecurityNegotiation reply; don't exit
            default:
                // linkParams mode: done. Exit shortly so in-flight device-info reads print first.
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { exit(0) }
                return
            }
        }

        // SecurityNegotiation response.
        if frame.service == HuaweiFrame.serviceDeviceConfig, frame.command == HuaweiFrame.cmdSecurityNegotiation {
            interpretSecurityNegotiation(frame)
            switch mode {
            case .pincode, .pair:
                sendPinCodeRequest()
                return // wait for the PinCode reply; don't exit
            case .reconnect, .battery:
                startReconnect()
                return // silent modes skip GetPincode; go straight to HiChain op2
            default:
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { exit(0) }
                return
            }
        }

        // PinCode response.
        if frame.service == HuaweiFrame.serviceDeviceConfig, frame.command == HuaweiFrame.cmdPinCode {
            let pin = interpretPinCode(frame)
            if case .pair = mode {
                guard let pin, !pin.isEmpty else {
                    log("Cannot start HiChain without a PIN. Aborting."); exit(5)
                }
                startHiChain(pin: pin)
                return
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { exit(0) }
            return
        }

        // HiChain PAKE responses.
        if frame.service == HuaweiFrame.serviceDeviceConfig, frame.command == HuaweiFrame.cmdHiChain {
            driveHiChain(frame)
            return
        }

        // Any post-auth DeviceConfig frame (a reply to a queued command, or something
        // the watch sends on its own) drives the first-pair init sequence.
        if !sessionKey.isEmpty, frame.service == HuaweiFrame.serviceDeviceConfig {
            onPostAuthDeviceConfig(frame)
            return
        }

        // Undocumented HarmonyOS "configManager" exchange (service 0x37): the watch
        // asks the companion for a device-feature config and waits. Best-effort reply.
        if !sessionKey.isEmpty, frame.service == 0x37, frame.command == 0x01 {
            respondToConfigManager(frame)
            return
        }
    }

    private func startHiChain(pin: [UInt8]) {
        let engine = HiChainEngine(androidIdString: Identity.androidIdString(), pin: pin, sliceSize: sliceSize)
        engine.log = { log("  \($0)") }
        hichain = engine
        log("\n── HiChain PAKE ──")
        log("  ⚠️  Watch the device: accept/confirm the pairing prompt when it appears (≈30s window).")
        apply(engine.start())
    }

    private func startReconnect() {
        guard let key = Identity.loadSecretKey(), !key.isEmpty else {
            log("\nNo stored key at ~/.watchd/secretkey — run `watchd pair` first."); exit(5)
        }
        let engine = HiChainEngine(androidIdString: Identity.androidIdString(), pin: [], sliceSize: sliceSize)
        engine.log = { log("  \($0)") }
        hichain = engine
        log("\n── HiChain reconnect (op2, no PIN) ──")
        log("  using stored key: \(key.hexString)")
        apply(engine.startReconnect(storedKey: key))
    }

    private func driveHiChain(_ frame: HuaweiFrame.Frame) {
        guard let engine = hichain else { return }
        apply(engine.handle(frame))
    }

    /// Begin the post-auth phase. A first-time pairing only commits once the watch's
    /// "configure" sequence is driven over the authenticated channel (ProductInfo →
    /// SetTime → GetSupportedServices → the device-status steps the watch waits for).
    /// Reconnect just needs the channel proven, so it runs ProductInfo alone.
    private func beginPostAuth() {
        guard connecting != nil, writeChar != nil else {
            log("Lost the peripheral/write characteristic before the post-auth exchange. Aborting."); exit(8)
        }
        log("\n── Post-auth channel (AES-GCM) — driving the first-pair init ──")
        log("  ⚠️  Leave the watch alone — do NOT disconnect it. Watch for a \"paired\" confirmation.")

        func b(_ hex: String) -> [UInt8] {
            var out: [UInt8] = []; var it = hex.startIndex
            while let j = hex.index(it, offsetBy: 2, limitedBy: hex.endIndex) {
                if let v = UInt8(hex[it..<j], radix: 16) { out.append(v) }
                it = j
            }
            return out
        }
        // Static replay captured at Stage 1: raw decrypted inner payloads = { label: (service, cmd, inner-closure) }.
        func rep(_ s: UInt8, _ c: UInt8, _ label: String, _ hex: String) -> InitStep {
            InitStep(service: s, cmd: c, inner: { b(hex) }, label: label)
        }
        func dyn(_ s: UInt8, _ c: UInt8, _ label: String, _ make: @escaping () -> [UInt8]) -> InitStep {
            InitStep(service: s, cmd: c, inner: make, label: label)
        }

        if case .reconnect = mode {
            initQueue = [rep(0x01, 0x07, "GetProductInformation", "010002000500070012001b0009001d00")]
        } else if case .battery = mode {
            // The channel is already proven by op2; one GetBatteryLevel is all we need.
            initQueue = [rep(0x01, 0x08, "GetBatteryLevel", "0100")]
        } else {
            // Stage 1: replay the official-app first-pair init (DeviceConfig + 0x1a/0x27
            // handshakes), in the captured order, with the captured payloads. SetTime /
            // SetTimeZone are built live. Drops the bogus SetUpDeviceStatus/WearStatus
            // requests the app never sends.
            initQueue = [
                rep(0x01, 0x07, "GetProductInformation",  "010002000500070012001b0009001d00"),
                dyn(0x01, 0x05, "SetTime") { HuaweiFrame.serializeTLVs(HuaweiFrame.timeRequestTLVs()) },
                rep(0x01, 0x02, "GetSupportedServices",   "012b0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272a323334"),
                rep(0x01, 0x03, "GetCapabilities(03)",    "81820d0201010318040708090a0d0e10111213141a1b1d2123243031323335370201020307010405080a0b0c020103030101020104030101020107031701050608090a0e101315161718191b1c1d1e21222324250201080304010203040201090304010b0c0e02010a030401090a0c02010b0302010302010c03010102010f03090105060708090a0b0c0201160303010307020117030d010406070b0c0e0f10111215160201180305010204050702011903010102011a03010502011d030901020304050607080902011f03030102030201200301090201220301010201230305010b0c0d0e020126030401020304020127030901020304050607080902012a03020106020133030101020134030101"),
                rep(0x01, 0x31, "Query(31)",              "010002000300040005000600"),
                rep(0x01, 0x37, "GetExpandCapability",    "0100"),
                dyn(0x01, 0x32, "SetTimeZone") { HuaweiFrame.serializeTLVs(HuaweiFrame.setTimeZoneTLVs()) },
                rep(0x1a, 0x05, "svc1a/05",               "0100"),
                rep(0x01, 0x08, "GetBatteryLevel",        "0100"),
                rep(0x01, 0x12, "Query(12)",              "0100"),
                rep(0x01, 0x04, "Capabilities(04)",       "8106020102030101"),
                rep(0x01, 0x35, "GetConnectStatus",       "010101"),
                rep(0x27, 0x02, "svc27/02",               "8100060103"),
                rep(0x27, 0x01, "svc27/01",               "01000200030004000500130101"),
                rep(0x01, 0x09, "Config(09)",             "010101"),
                rep(0x01, 0x21, "Query(21)",              "0100"),
            ]
        }
        postAuthSent = true
        initIndex = 0
        sendCurrentInitStep()
    }

    /// Fire the init pipelined (short fixed gap, not waiting for each reply — the way
    /// the official app does it). Replies and watch-initiated requests are handled
    /// out-of-band in dispatch as they arrive.
    private func sendCurrentInitStep() {
        guard initIndex < initQueue.count else {
            if case .reconnect = mode {
                log("\n  GetProductInformation sent; awaiting the watch's reply to confirm the stored key …")
                return
            }
            if case .battery = mode {
                log("\n  GetBatteryLevel sent; awaiting the watch's reply …")
                return
            }
            log("\n  Init replay sent. Keeping the connection OPEN so the watch can finalize.")
            log("  Watch the device for a \"paired\"/\"connected\" confirmation; leave it connected,")
            log("  then press Ctrl-C once it confirms (or let it run to the timeout).")
            return
        }
        let step = initQueue[initIndex]
        sendEncryptedRaw(service: step.service, command: step.cmd, inner: step.inner(), label: step.label)
        initIndex += 1
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
            self?.sendCurrentInitStep()
        }
    }

    /// Handle a post-auth DeviceConfig frame: if it's the reply to the step we're
    /// waiting on, log/parse it and advance; anything else the watch sends on its own
    /// is logged but does not advance the queue (so a stray poll can't derail us).
    private func onPostAuthDeviceConfig(_ frame: HuaweiFrame.Frame) {
        // Battery mode: the reply to GetBatteryLevel (01/08) carries the percentage in
        // tag 1 as a single byte. Print it and exit.
        if case .battery = mode, frame.command == HuaweiFrame.cmdBatteryLevel {
            if let level = frame.tlvs.first(where: { $0.tag == 0x01 })?.value.first {
                log("\n🔋 Battery: \(level)%")
            } else {
                log("\n🔋 Battery reply received but no level in tag 1 — see raw TLVs above.")
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { exit(0) }
            return
        }

        if frame.command == HuaweiFrame.cmdProductInfo, !postAuthConfirmed {
            postAuthConfirmed = true
            func str(_ t: UInt8) -> String? {
                guard let v = frame.tlvs.first(where: { $0.tag == t })?.value else { return nil }
                return String(bytes: v, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            log("\n✓ Authenticated channel confirmed — the watch answered GetProductInformation.")
            if let m = str(0x0A) { log("   model:    \(m)") }
            if let s = str(0x07) { log("   firmware: \(s)") }
            if case .reconnect = mode {
                log("\n✅ RECONNECTED (silent, no PIN). The stored key still authenticates — the bond persisted.")
                DispatchQueue.main.asyncAfter(deadline: .now() + 1) { exit(0) }
                return
            }
            log("   Long-term key saved to ~/.watchd/secretkey.")
        }

        // Device-INITIATED PhoneInfo: the watch asks the phone for its info and loops
        // until answered. Reply with the version data (unless it's just a success ack).
        if frame.command == HuaweiFrame.cmdPhoneInfo {
            let isAck = frame.tlvs.count == 1 && frame.tlvs.first?.tag == HuaweiFrame.resultTag
            if isAck {
                log("  ← PhoneInfo ack from watch; nothing to answer.")
            } else {
                let requested = frame.tlvs.map { $0.tag }
                log("  ← watch asked PhoneInfo (tags \(requested.map { String($0, radix: 16) }.joined(separator: ","))); answering …")
                sendEncrypted(command: HuaweiFrame.cmdPhoneInfo,
                              innerTLVs: HuaweiFrame.phoneInfoResponseTLVs(requestedTags: requested),
                              label: "PhoneInfo response")
            }
            return
        }

        if let r = frame.tlvs.first(where: { $0.tag == HuaweiFrame.resultTag })?.value {
            let ok = r == HuaweiFrame.successCode
            log("  ↩ reply 0x\(String(frame.command, radix: 16)) → \(r.hexString)\(ok ? " (ok)" : "")")
        } else {
            log("  ↩ reply/event 0x\(String(frame.command, radix: 16)) "
                + "(\(frame.tlvs.prefix(6).map { "t\($0.tag)=\($0.value.hexString)" }.joined(separator: " ")))")
        }
    }

    /// Reply to the watch's service-0x37 "configManager" request. Matched to the
    /// official-app capture: swap the src/dst module names, echo the correlation id
    /// (nested tag5), tag6 = 0x02, and tag7 = ASCII "01" (the app's short status — NOT
    /// the echoed config JSON). nested: tag0x83 → tag0x84 → [tag5 id, tag6 type, tag7].
    private func respondToConfigManager(_ frame: HuaweiFrame.Frame) {
        let inTag1: [UInt8] = frame.tlvs.first(where: { $0.tag == 0x01 })?.value ?? Array("featureManager".utf8)
        let inTag2: [UInt8] = frame.tlvs.first(where: { $0.tag == 0x02 })?.value ?? Array("hw.unitedevice.configManager".utf8)
        var id: [UInt8] = []
        if let w = frame.tlvs.first(where: { $0.tag == 0x83 })?.value {
            let outer = HuaweiFrame.parseTLVs(w, from: 0)
            if let inner = outer.first(where: { $0.tag == 0x84 })?.value {
                let fields = HuaweiFrame.parseTLVs(inner, from: 0)
                id = fields.first { $0.tag == 0x05 }?.value ?? []
            }
        }
        log("\n  ← service 0x37 configManager request (id \(id.hexString)); replying with status \"01\" …")

        let innerBytes = HuaweiFrame.serializeTLVs([
            HuaweiFrame.TLV(tag: 0x05, value: id),
            HuaweiFrame.TLV(tag: 0x06, value: [0x02]),
            HuaweiFrame.TLV(tag: 0x07, value: Array("01".utf8)),
        ])
        let wrapper = HuaweiFrame.serializeTLVs([HuaweiFrame.TLV(tag: 0x84, value: innerBytes)])
        let tlvs = [
            HuaweiFrame.TLV(tag: 0x01, value: inTag2),   // swap: dst ← the watch's module
            HuaweiFrame.TLV(tag: 0x02, value: inTag1),   // src ← us
            HuaweiFrame.TLV(tag: 0x83, value: wrapper),
        ]
        sendEncrypted(service: 0x37, command: 0x01, innerTLVs: tlvs, label: "configManager reply")
    }

    /// Send one encrypted command over the authenticated channel (DeviceConfig by default).
    private func sendEncrypted(service: UInt8 = HuaweiFrame.serviceDeviceConfig,
                               command: UInt8, innerTLVs: [HuaweiFrame.TLV], label: String) {
        guard let peripheral = connecting, let writeChar, !sessionKey.isEmpty else { return }
        do {
            let frames = try HuaweiFrame.buildEncrypted(
                service: service, command: command,
                innerTLVs: innerTLVs, key: sessionKey, sliceSize: sliceSize)
            let type: CBCharacteristicWriteType =
                writeChar.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
            for f in frames { peripheral.writeValue(Data(f), for: writeChar, type: type) }
            log("  → sent encrypted \(label) (\(frames.count) packet(s)).")
        } catch {
            log("  ✗ failed to build encrypted \(label): \(error)")
        }
    }

    /// Seal and send already-serialized inner bytes (replay of a captured payload).
    private func sendEncryptedRaw(service: UInt8, command: UInt8, inner: [UInt8], label: String) {
        guard let peripheral = connecting, let writeChar, !sessionKey.isEmpty else { return }
        do {
            let frames = try HuaweiFrame.buildEncryptedRaw(
                service: service, command: command, inner: inner, key: sessionKey, sliceSize: sliceSize)
            let type: CBCharacteristicWriteType =
                writeChar.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
            for f in frames { peripheral.writeValue(Data(f), for: writeChar, type: type) }
            log("  → \(label) [svc 0x\(String(service, radix: 16))/0x\(String(command, radix: 16)), \(frames.count) pkt]")
        } catch {
            log("  ✗ failed to build \(label): \(error)")
        }
    }

    private func apply(_ action: HiChainEngine.Action) {
        switch action {
        case .ignore:
            break
        case .send(let frames):
            guard let peripheral = connecting, let writeChar else {
                log("Lost the peripheral/write characteristic during HiChain. Aborting."); exit(8)
            }
            let type: CBCharacteristicWriteType =
                writeChar.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
            for f in frames { peripheral.writeValue(Data(f), for: writeChar, type: type) }
        case .done(let persistentKey, let sessionKey):
            // Persist the STABLE long-term key (the op1 authToken on a first pairing,
            // or the unchanged stored key on reconnect) — this is what seeds op2 next
            // time. The returnKey is per-session and only encrypts this connection.
            Identity.saveSecretKey(persistentKey)
            self.sessionKey = sessionKey
            log("\n── HiChain math complete ──")
            log("  long-term key (persisted): \(persistentKey.hexString)")
            log("  session key (this connection): \(sessionKey.hexString)")
            // The watch does NOT commit the bond on the PAKE alone — it waits for
            // valid encrypted traffic. Send one now and KEEP the link open.
            beginPostAuth()
        case .error(let msg):
            log("\n❌ HiChain failed: \(msg)")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { exit(6) }
        }
    }

    private func sendPinCodeRequest() {
        guard let peripheral = connecting, let writeChar else {
            log("Lost the peripheral/write characteristic before GetPincode. Aborting."); exit(8)
        }
        let frameBytes = HuaweiFrame.pinCodeRequest()
        log("\n── GetPincode request ──")
        log("  frame: \(frameBytes.hexString)")
        pinSent = true
        let type: CBCharacteristicWriteType =
            writeChar.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
        peripheral.writeValue(Data(frameBytes), for: writeChar, type: type)
        log("  sent on fe01 (\(type == .withoutResponse ? "no response" : "with response")) …")
    }

    @discardableResult
    private func interpretPinCode(_ frame: HuaweiFrame.Frame) -> [UInt8]? {
        log("\n── GetPincode interpretation ──")
        guard let message = frame.tlvs.first(where: { $0.tag == 0x01 })?.value,
              let iv = frame.tlvs.first(where: { $0.tag == 0x02 })?.value else {
            log("  Missing tag1 (ciphertext) or tag2 (IV) — can't decrypt. See raw TLVs above.")
            return nil
        }
        log("  ciphertext (tag1, \(message.count)B): \(message.hexString)")
        log("  iv (tag2, \(iv.count)B):          \(iv.hexString)")
        log("  decrypting AES-128-CBC with DIGEST_SECRET_v\(authVersion) (encryptMethod=\(encryptMethod))…")
        do {
            let pin = try HuaweiCrypto.decryptPinCode(message: message, iv: iv, authVersion: authVersion)
            // Only render ASCII when every byte is printable/graphic (0x20..0x7E),
            // so a control/NUL byte never ends up in stdout or a tee'd log file.
            let printable = !pin.isEmpty && pin.allSatisfy { (0x20...0x7E).contains($0) }
            let ascii = printable ? " (\"\(String(bytes: pin, encoding: .ascii)!)\")" : ""
            log("  ✓ PIN (\(pin.count)B): \(pin.hexString)\(ascii)")
            log("  hex(pin) that seeds the PSK = \"\(pin.map { String(format: "%02x", $0) }.joined())\"")
            log("  This PIN seeds the HiChain PSK: psk = HMAC-SHA256(SHA256(hex(pin)), seed).")
            return pin
        } catch {
            log("  ✗ decrypt failed: \(error). The static secret or encryptMethod may be wrong,")
            log("    or the watch gated the PIN behind an on-watch confirm.")
            return nil
        }
    }

    /// Derive authMode from the LinkParams deviceSupportType (tag 7) and send the
    /// SecurityNegotiation request on fe01.
    private func sendSecurityNegotiation(fromLinkParams frame: HuaweiFrame.Frame) {
        let deviceSupportType = frame.tlvs.first { $0.tag == 0x07 }?.value.first ?? 0x00
        let encryptMethod = frame.tlvs.first { $0.tag == 0x0C }?.value.first ?? 0x00
        // Gadgetbridge: deviceSupportType 4 → authMode 4 (HiChain3); 1/2/3/8 → authMode 2; else 0.
        let authMode: UInt8
        switch deviceSupportType {
        case 0x04: authMode = 0x04
        case 0x00: authMode = 0x00
        default:   authMode = 0x02
        }

        guard let peripheral = connecting, let writeChar else {
            log("Lost the peripheral/write characteristic before SecurityNegotiation. Aborting."); exit(8)
        }
        let deviceId = Identity.androidId()
        let frameBytes = HuaweiFrame.securityNegotiationRequest(
            authMode: authMode, deviceId: deviceId, phoneModel: kPhoneModel, encryptMethod: encryptMethod)

        log("\n── SecurityNegotiation request ──")
        log("  deviceSupportType=0x\(String(deviceSupportType, radix: 16)) → authMode=0x\(String(authMode, radix: 16))")
        log("  client id (androidId): \(Identity.androidIdString())")
        log("  phone model: \(kPhoneModel)")
        log("  frame: \(frameBytes.hexString)")

        secNegSent = true
        let type: CBCharacteristicWriteType =
            writeChar.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
        peripheral.writeValue(Data(frameBytes), for: writeChar, type: type)
        log("  sent on fe01 (\(type == .withoutResponse ? "no response" : "with response")) …")
    }

    private func interpretSecurityNegotiation(_ frame: HuaweiFrame.Frame) {
        func tlv(_ tag: UInt8) -> [UInt8]? { frame.tlvs.first { $0.tag == tag }?.value }
        // Gadgetbridge DeviceConfig.SecurityNegotiation.Response.parseTlv:
        //   tag1==1 → authType 0x0186A0; tag1==4 → pw=4
        //   tag2 present → authType = tag2 byte, XOR pw if pw set
        //   tag0x7F present → authType = tag0x7F byte (overrides)
        var authType = -1
        var pw = -1
        if let v = tlv(0x01), let b = v.first {
            if b == 0x01 { authType = 0x0186A0 }
            if b == 0x04 { pw = 4 }
        }
        if let v = tlv(0x02), let b = v.first {
            authType = Int(b)
            if pw != -1 { authType ^= pw }
        }
        if let v = tlv(0x7F), let b = v.first { authType = Int(b) }

        log("\n── SecurityNegotiation interpretation ──")
        log("  authType = 0x\(String(authType, radix: 16)) (\(authType))")
        // HiChain3 if authType ∈ {0x0186A0, 5, 6}; HiChainLite if ∈ {1, 2}.
        let verdict: String
        switch authType {
        case 0x0186A0, 5, 6:
            verdict = "HiChain3 CONFIRMED — proceed with GetPincode + the 4-step ISO PAKE (PIN-based, no account)."
        case 1, 2:
            verdict = "HiChainLite — PIN-based HMAC digest + bonding (no account). Simpler than HiChain3."
        case -1:
            verdict = "no authType tag found — inspect the raw TLVs above."
        default:
            verdict = "unrecognized authType — inspect the raw TLVs above."
        }
        log("  ⇒ \(verdict)")
    }

    private func interpretLinkParams(_ frame: HuaweiFrame.Frame) {
        func tlv(_ tag: UInt8) -> [UInt8]? { frame.tlvs.first { $0.tag == tag }?.value }
        log("\n── LinkParams interpretation ──")
        if let v = tlv(1) { log("  protocol version (tag1): \(v.hexString)") }
        if let v = tlv(2), v.count >= 2 { log("  slice size (tag2):       \((Int(v[0]) << 8) | Int(v[1]))") }
        if let v = tlv(3), v.count >= 2 { log("  mtu (tag3):              \((Int(v[0]) << 8) | Int(v[1]))") }

        // Gadgetbridge reads authVersion as the SECOND byte of tag 5, then the
        // following 16 bytes are the server nonce.
        if let v = tlv(5), v.count >= 2 {
            log("  auth version (tag5[1]):  \(Int(v[1]))   (selects which static digest secret)")
            log("  server nonce (tag5[2..]): \(Array(v.dropFirst(2)).hexString)")
        } else {
            log("  tag5 (auth version / server nonce) absent — see raw TLVs above.")
        }

        // tag 7 = deviceSupportType — THE byte that decides the handshake family.
        if let v = tlv(7), let dst = v.first {
            let path: String
            switch dst {
            case 0x00: path = "Normal mode — static-secret HMAC digest, no PIN/account (easiest)"
            case 0x01, 0x03: path = "HiChain (full)"
            case 0x02, 0x08: path = "HiChainLite — PIN-based HMAC digest, no account"
            case 0x04: path = "HiChain3 — PIN-based ISO PAKE (JSON), on-watch confirm, NO Huawei account"
            default: path = "unrecognized deviceSupportType — inspect raw bytes above"
            }
            log("  ⇒ deviceSupportType (tag7) = 0x\(String(dst, radix: 16, uppercase: true)) → \(path)")
        } else {
            log("  deviceSupportType (tag7) absent → Normal mode (static-secret digest)")
        }
        if let v = tlv(8), let a = v.first { log("  authAlgo (tag8):         0x\(String(a, radix: 16))") }
        if let v = tlv(9), let b = v.first { log("  bondState (tag9):        0x\(String(b, radix: 16))") }
        if let v = tlv(0x0C), let e = v.first {
            log("  encryptMethod (tag0C):   0x\(String(e, radix: 16))  (\(e == 1 ? "AES-GCM" : "AES-CBC"))")
        } else {
            log("  encryptMethod (tag0C):   absent → AES-CBC")
        }
    }
}

// MARK: - Formatting

private extension BLEScanner {
    func printAdvertisement(_ p: CBPeripheral, advName: String?, adv: [String: Any],
                            services: [CBUUID], rssi: NSNumber, relevant: Bool) {
        let marker = relevant ? "★" : " "
        log("\(marker) \(p.name ?? advName ?? "(no name)")  rssi \(rssi)")
        log("    id:        \(p.identifier.uuidString)   ← CoreBluetooth handle (not the MAC)")
        if let advName, advName != p.name { log("    local name: \(advName)") }
        if !services.isEmpty {
            log("    services:  \(services.map { fmt($0) }.joined(separator: ", "))")
        }
        if let md = adv[CBAdvertisementDataManufacturerDataKey] as? Data, md.count >= 2 {
            let company = UInt16(md[md.startIndex]) | (UInt16(md[md.startIndex + 1]) << 8)
            let tag = company == Huawei.companyIdentifier ? " (Huawei)" : ""
            log("    mfr data:  company 0x\(String(format: "%04X", company))\(tag)  bytes: \(md.hex)")
        }
        if let sd = adv[CBAdvertisementDataServiceDataKey] as? [CBUUID: Data] {
            for (u, d) in sd { log("    svc data:  \(fmt(u)) = \(d.hex)") }
        }
        log("")
    }

    func describe(_ p: CBPeripheral, advName: String?) -> String {
        p.name ?? advName ?? p.identifier.uuidString
    }

    func fmt(_ uuid: CBUUID) -> String {
        if let note = Huawei.annotate(uuid) { return "\(uuid.uuidString)  — \(note)" }
        return uuid.uuidString
    }

    func props(_ p: CBCharacteristicProperties) -> String {
        var out: [String] = []
        if p.contains(.read) { out.append("read") }
        if p.contains(.write) { out.append("write") }
        if p.contains(.writeWithoutResponse) { out.append("writeNoResp") }
        if p.contains(.notify) { out.append("notify") }
        if p.contains(.indicate) { out.append("indicate") }
        return out.joined(separator: ",")
    }
}

func log(_ s: String) {
    print(s)
    fflush(stdout)
}

func hx(_ b: UInt8) -> String { String(format: "0x%02X", b) }

private extension TimeInterval {
    func formatted() -> String { String(Int(self)) }
}
