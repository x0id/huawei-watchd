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
    case hr(target: String)            // silent re-auth, enable real-time HR, print the first reading
    case bp(target: String)            // silent re-auth, fetch recorded blood pressure (P2P DataDictionarySync)
    case hrv(target: String)           // silent re-auth, download rrisqi_data.bin over service 0x2c, compute HRV (RMSSD) from its per-reading HRV features
    case spo2(target: String)          // silent re-auth, fetch recorded SpO2 (FitnessData samples, bitmap2 bit 0x01)
    case skintemp(target: String)      // silent re-auth, fetch recorded skin temperature (P2P DataDictionarySync class 400012)
    case steps(target: String)         // silent re-auth, read today's step/calorie/distance totals (FitnessData 0x07/0x03)
    case sleep(target: String)         // silent re-auth, download sleep_state.bin over service 0x2c, report sleep periods
    case stress(target: String)        // silent re-auth, download rrisqi_data.bin over service 0x2c, report stress readings
    case monitor(target: String)       // silent re-auth, run the connect-time init, then idle and log every inbound frame (to see if the watch pushes new measurements)
    case settime(target: String)       // silent re-auth, push the Mac's clock + timezone to the watch (SetTime 0x01/0x05 + SetTimeZone 0x01/0x32)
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
    private let incremental: Bool   // --incremental: resume from the stored cursor, then advance it
    private let resetCursor: Bool   // --reset-cursor: forget this metric's cursor before pulling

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
    private var hrReadings = 0 // HR readings decoded (hr mode)
    private var hrExpectedFrames = 0 // sample-frame count reported by the watch (hr mode)
    private var hrFrameCursor = -1   // current sample-frame index being fetched (hr/spo2 mode)
    private var spo2Readings: [(ts: UInt32, value: UInt8)] = [] // collected SpO2 samples (spo2 mode)
    private var spo2Reported = false // SpO2 results printed / scan finished
    // bp/hrv modes (P2P DataDictionarySync class history).
    private var dictSeq: UInt16 = 1  // our P2P sequence counter
    private var dictRequests = 0     // continuation requests sent (loop guard)
    private var dictReported = false // results printed / sync finished
    private var dictRecords: [(ts: UInt32, values: [UInt32: Double])] = []
    private var dictMaxMillisSeen: UInt64 = 0 // newest record ts (ms) across the dict walk (for the cursor)
    private var stepsReported = false // FitnessTotals printed (steps mode)
    // sleep mode (file download of sleep_state.bin over service 0x2c).
    private var fileId: UInt8 = 0       // the watch's handle for the file being downloaded
    private var fileSize = 0            // total bytes, from the Init response
    private var fileMaxBlock = 0        // max bytes per RequestBlock, from the FileInfo response
    private var fileBuf: [UInt8] = []   // reassembled file bytes
    private var fileReqOffset = 0       // offset of the current RequestBlock
    private var fileReqSize = 0         // size of the current RequestBlock
    private var sleepReported = false   // results printed / download finished (sleep)
    private var stressReported = false  // results printed / download finished (stress)
    private var hrvReported = false     // results printed / download finished (hrv, from the stress/RRI file)
    private var pushCandidateCount = 0  // monitor mode: watch-initiated frames seen with no request from us
    // settime mode (push the Mac clock + timezone to the watch).
    private var settimeWhen: Date?      // the instant we sent to the watch (for reporting)
    private var settimeAckSet = false   // SetTime (0x05) acked OK
    private var settimeAckZone = false  // SetTimeZone (0x32) acked OK
    private var settimeReported = false

    /// The target id/name for any mode that connects to one peripheral.
    private var targetString: String? {
        switch mode {
        case .scan: return nil
        case .connect(let t), .linkParams(let t), .secneg(let t), .pincode(let t),
             .pair(let t), .reconnect(let t), .battery(let t), .hr(let t), .bp(let t), .hrv(let t),
             .spo2(let t), .skintemp(let t), .steps(let t), .sleep(let t), .stress(let t),
             .monitor(let t), .settime(let t): return t
        }
    }

    /// True for the modes that re-authenticate silently with the stored key (HiChain
    /// op2, no PIN, no on-watch confirm): reconnect, battery and hr. They share the
    /// bonded-peripheral retrieval path and skip GetPincode.
    private var silentAuth: Bool {
        switch mode {
        case .reconnect, .battery, .hr, .bp, .hrv, .spo2, .skintemp, .steps, .sleep, .stress, .monitor, .settime: return true
        default: return false
        }
    }

    init(mode: Mode, timeout: TimeInterval, incremental: Bool = false, resetCursor: Bool = false) {
        self.mode = mode
        self.timeout = timeout
        self.incremental = incremental
        self.resetCursor = resetCursor
        super.init()
    }

    /// The per-metric cursor key for modes that support incremental (start-time) pulls.
    /// nil for modes with no start-time control (steps snapshot, file downloads, auth, …).
    private var cursorMetric: String? {
        switch mode {
        case .hr:       return "hr"
        case .spo2:     return "spo2"
        case .bp:       return "bp"
        case .skintemp: return "skintemp"
        default:        return nil
        }
    }

    /// Effective start timestamp (Unix seconds) for a pull: the stored cursor + 1s when
    /// `--incremental` is set and a cursor exists, otherwise `fallback` (the mode's usual
    /// window). Overlap at the boundary is fine — downstream writes are timestamp-idempotent.
    private func incrementalStart(default fallback: UInt32) -> UInt32 {
        guard incremental, let metric = cursorMetric else { return fallback }
        if let c = Identity.loadCursor(metric) {
            log("  (incremental: resuming \(metric) from cursor \(c), \(Date(timeIntervalSince1970: TimeInterval(c))))")
            return c >= UInt32.max ? c : c + 1
        }
        log("  (incremental: no \(metric) cursor yet — full window this run, a cursor will be set after)")
        return fallback
    }

    /// Persist the newest timestamp pulled, so the next `--incremental` run resumes past it.
    private func advanceCursor(toNewest ts: UInt32) {
        guard incremental, let metric = cursorMetric else { return }
        Identity.saveCursor(metric, ts)
        log("  (cursor \(metric) → \(ts))")
    }

    func start() {
        if resetCursor, let metric = cursorMetric {
            Identity.clearCursor(metric)
            log("Cursor for \(metric) cleared — this run falls back to the default window.")
        }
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
        case .hr:
            if hrReadings > 0 { exit(0) }
            if postAuthSent {
                log("\nThe fitness-history request was sent but no complete reply arrived (\(Int(timeout))s).")
                log("The raw frames above show what the watch returned.")
                exit(2)
            }
            log("\nTimed out before requesting HR history (\(Int(timeout))s).")
            if hichain == nil { log("Stalled before HiChain op2 started (preamble incomplete).") }
            else { log("op2 was in progress but didn't complete.") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .spo2:
            if spo2Reported { exit(0) }
            if postAuthSent {
                log("\nThe fitness-history request was sent but the SpO2 scan didn't finish (\(Int(timeout))s).")
                log("The raw frames above show what the watch returned.")
                exit(2)
            }
            log("\nTimed out before requesting SpO2 history (\(Int(timeout))s).")
            if hichain == nil { log("Stalled before HiChain op2 started (preamble incomplete).") }
            else { log("op2 was in progress but didn't complete.") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .bp, .skintemp:
            if dictReported { exit(0) }
            if postAuthSent {
                log("\nThe \(dictLabel) sync request was sent but no complete reply arrived (\(Int(timeout))s).")
                log("The raw frames above show what the watch returned. If the watch never answered on")
                log("service 0x34, the P2P channel may need more of the init sequence than reconnect sends.")
                exit(2)
            }
            log("\nTimed out before requesting \(dictLabel) (\(Int(timeout))s).")
            if hichain == nil { log("Stalled before HiChain op2 started (preamble incomplete).") }
            else { log("op2 was in progress but didn't complete.") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .steps:
            if stepsReported { exit(0) }
            if postAuthSent {
                log("\nThe activity-totals request was sent but no complete reply arrived (\(Int(timeout))s).")
                log("The raw frames above show what the watch returned.")
                exit(2)
            }
            log("\nTimed out before requesting activity totals (\(Int(timeout))s).")
            if hichain == nil { log("Stalled before HiChain op2 started (preamble incomplete).") }
            else { log("op2 was in progress but didn't complete.") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .sleep:
            if sleepReported { exit(0) }
            if postAuthSent {
                log("\nThe sleep download started but didn't finish (\(Int(timeout))s).")
                log("Got \(fileBuf.count)/\(fileSize) bytes. The raw frames above show what the watch returned.")
                exit(2)
            }
            log("\nTimed out before starting the sleep download (\(Int(timeout))s).")
            if hichain == nil { log("Stalled before HiChain op2 started (preamble incomplete).") }
            else { log("op2 was in progress but didn't complete.") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .hrv:
            if hrvReported { exit(0) }
            if postAuthSent {
                log("\nThe HRV download started but didn't finish (\(Int(timeout))s).")
                log("Got \(fileBuf.count)/\(fileSize) bytes. The raw frames above show what the watch returned.")
                exit(2)
            }
            log("\nTimed out before starting the HRV download (\(Int(timeout))s).")
            if hichain == nil { log("Stalled before HiChain op2 started (preamble incomplete).") }
            else { log("op2 was in progress but didn't complete.") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .stress:
            if stressReported { exit(0) }
            if postAuthSent {
                log("\nThe stress download started but didn't finish (\(Int(timeout))s).")
                log("Got \(fileBuf.count)/\(fileSize) bytes. The raw frames above show what the watch returned.")
                exit(2)
            }
            log("\nTimed out before starting the stress download (\(Int(timeout))s).")
            if hichain == nil { log("Stalled before HiChain op2 started (preamble incomplete).") }
            else { log("op2 was in progress but didn't complete.") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .settime:
            if settimeReported { exit(0) }
            if postAuthSent {
                log("\nSetTime/SetTimeZone were sent but no success ack arrived before the window closed (\(Int(timeout))s).")
                log("  Partial: SetTime \(settimeAckSet ? "ok" : "—"), SetTimeZone \(settimeAckZone ? "ok" : "—"). The watch may still have applied the clock — check it.")
                exit(settimeAckSet ? 0 : 2)
            }
            log("\nTimed out before syncing the clock (\(Int(timeout))s).")
            if hichain == nil { log("Stalled before HiChain op2 started (preamble incomplete).") }
            else { log("op2 was in progress but didn't complete.") }
            if !rxBuffer.isEmpty { log("Partial bytes buffered: \(rxBuffer.hexString)") }
            exit(2)
        case .monitor:
            if postAuthSent {
                log("\n── Monitor window elapsed (\(Int(timeout))s) ──")
                log("  Saw \(pushCandidateCount) candidate push frame(s) (⚡️ above): watch-initiated, no request from us.")
                if pushCandidateCount == 0 {
                    log("  None arrived. Either the watch doesn't push to us, or a push needs a registration")
                    log("  step we didn't perform. A poll-based sync (the recommended design) is unaffected.")
                } else {
                    log("  → the watch DOES push new frames to a connected companion. Push-based sync is viable.")
                }
                exit(0)
            }
            log("\nTimed out before the monitor channel was authenticated (\(Int(timeout))s).")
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
        case .pair, .reconnect, .battery, .hr, .bp, .hrv, .spo2, .skintemp, .steps, .sleep, .stress, .monitor, .settime: Identity.savePeripheralId(peripheral.identifier)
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
        case .linkParams, .secneg, .pincode, .pair, .reconnect, .battery, .hr, .bp, .hrv, .spo2, .skintemp,
             .steps, .sleep, .stress, .monitor, .settime:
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
        // File-download block (service 0x2c / command 0x05): the decrypted body is a RAW
        // record (fileId ‖ offset ‖ unknown ‖ data), not TLVs — decrypt to raw bytes and
        // hand it straight to the file reader, bypassing the TLV path below.
        if !sessionKey.isEmpty, frame.service == 0x2C, frame.command == 0x05,
           frame.tlvs.contains(where: { $0.tag == HuaweiFrame.tagCryptoCipherText }) {
            if let raw = try? HuaweiFrame.decryptInnerRaw(frame, key: sessionKey) {
                onFileBlock(raw); return
            }
        }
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
            case .secneg, .pincode, .pair, .reconnect, .battery, .hr, .bp, .hrv, .spo2, .skintemp,
                 .steps, .sleep, .stress, .monitor, .settime:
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
            case .reconnect, .battery, .hr, .bp, .hrv, .spo2, .skintemp, .steps, .sleep, .stress, .monitor, .settime:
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

        // monitor mode: once authenticated and the init has gone quiet, any non-config
        // frame the watch sends is something we did NOT request — a candidate push. Flag
        // it loudly (it's already fully logged by handle()). 0x37 still gets answered below.
        if case .monitor = mode, !sessionKey.isEmpty,
           frame.service != HuaweiFrame.serviceDeviceConfig, frame.service != 0x37 {
            pushCandidateCount += 1
            log("  ⚡️ MONITOR: watch sent service \(hx(frame.service)) / command \(hx(frame.command)) with NO request from us — candidate push (#\(pushCandidateCount))")
        }

        // bp/hrv modes: the data arrives over the P2P transport (service 0x34) as a
        // DataDictionarySync data push for the requested class.
        if !sessionKey.isEmpty, frame.service == 0x34 {
            switch mode {
            case .bp, .skintemp: onP2PDictSync(frame); return
            default: break
            }
        }

        // sleep/stress/hrv modes: the file-download handshake (Init/FileInfo/Complete) rides
        // service 0x2c. Block data (0x2c/0x05) was already handled raw in handle() above.
        // (hrv reuses the stress/RRI file: same download, different fields reported.)
        if !sessionKey.isEmpty, frame.service == 0x2C {
            switch mode {
            case .sleep, .stress, .hrv: onFileDownload(frame); return
            default: break
            }
        }

        // hr mode: the real-time HR push arrives on a non-DeviceConfig service (likely
        // FitnessData 0x07 or HeartRate 0x19) once we've enabled it. Inspect every such
        // frame for a reading. (DeviceConfig frames went to onPostAuthDeviceConfig above,
        // which also routes to the HR handler in hr mode.)
        if !sessionKey.isEmpty {
            switch mode {
            case .hr, .spo2: onSampleHistory(frame); return
            case .steps:     onFitnessTotals(frame); return
            default: break
            }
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

        // hr/spo2 read recorded FitnessData samples reactively (count → frames).
        switch mode {
        case .hr:
            postAuthSent = true
            log("\n── Reading recorded heart rate (FitnessData history) ──")
            sendSampleCount()
            return
        case .spo2:
            postAuthSent = true
            log("\n── Reading recorded blood oxygen (FitnessData history) ──")
            sendSampleCount()
            return
        case .steps:
            postAuthSent = true
            log("\n── Reading today's activity totals (FitnessData) ──")
            sendFitnessTotals()
            return
        case .sleep:
            postAuthSent = true
            log("\n── Downloading sleep summary (sleep_state.bin over service 0x2c) ──")
            startFileDownload()
            return
        case .stress:
            postAuthSent = true
            log("\n── Downloading stress data (rrisqi_data.bin over service 0x2c) ──")
            startFileDownload()
            return
        case .hrv:
            postAuthSent = true
            log("\n── Downloading HRV data (rrisqi_data.bin over service 0x2c) ──")
            startFileDownload()
            return
        default: break
        }

        // bp/skintemp fetch recorded class history over the P2P DataDictionarySync channel.
        switch mode {
        case .bp, .skintemp:
            postAuthSent = true
            log("\n── Reading \(dictLabel) (P2P DataDictionarySync) ──")
            // BP is logged sparsely, so walk the full stored history (start=0).
            // Skin temperature is sampled every minute — bound it to a recent window
            // so we don't pull (and print) days of per-minute data.
            // --incremental overrides either default with the stored cursor.
            var fallbackSec: UInt32 = 0           // bp: full history
            if case .skintemp = mode {
                fallbackSec = UInt32(max(0, Date().timeIntervalSince1970 - 6 * 3600))
            }
            let startMillis = UInt64(incrementalStart(default: fallbackSec)) * 1000
            sendDictRequest(startMillis: startMillis)
            return
        default: break
        }

        if case .monitor = mode {
            log("\n── Monitor: running the connect-time init, then idling to watch for pushes ──")
            log("  Once the init settles (≈15s), TAKE A BP READING ON THE WATCH. Any frame flagged")
            log("  ⚡️ below is watch-initiated with no request from us — that's a push.")
        } else if case .settime = mode {
            log("\n── Syncing the watch clock (SetTime + SetTimeZone) ──")
        } else {
            log("\n── Post-auth channel (AES-GCM) — driving the first-pair init ──")
            log("  ⚠️  Leave the watch alone — do NOT disconnect it. Watch for a \"paired\" confirmation.")
        }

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
        } else if case .settime = mode {
            // Channel proven by op2; push our clock + timezone, nothing else. Capture the
            // instant once so both frames and the report agree on it.
            let when = Date(); let zone = TimeZone.current
            settimeWhen = when
            initQueue = [
                dyn(0x01, 0x05, "SetTime") { HuaweiFrame.serializeTLVs(HuaweiFrame.timeRequestTLVs(now: when, timeZone: zone)) },
                dyn(0x01, 0x32, "SetTimeZone") { HuaweiFrame.serializeTLVs(HuaweiFrame.setTimeZoneTLVs(now: when, timeZone: zone)) },
            ]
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
        // hr/spo2: should the watch ever push a sample on the DeviceConfig service, route
        // it to the sample handler too (the usual replies are on 0x07, handled in dispatch).
        switch mode {
        case .hr, .spo2: onSampleHistory(frame); return
        case .steps:     onFitnessTotals(frame); return
        default: break
        }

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

        // settime mode: SetTime (0x05) and SetTimeZone (0x32) each ack with a result code.
        // Record each, and report once both have come back (the watch sends them in order).
        if case .settime = mode, frame.command == HuaweiFrame.cmdTime || frame.command == 0x32 {
            let ok = frame.tlvs.first(where: { $0.tag == HuaweiFrame.resultTag })?.value == HuaweiFrame.successCode
            if frame.command == HuaweiFrame.cmdTime {
                settimeAckSet = ok
                log(ok ? "  ✓ SetTime accepted" : "  ⚠️  SetTime was not accepted (see raw TLVs above)")
            } else {
                settimeAckZone = ok
                log(ok ? "  ✓ SetTimeZone accepted" : "  ⚠️  SetTimeZone was not accepted (see raw TLVs above)")
            }
            if settimeAckSet && settimeAckZone { reportSetTime() }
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

    /// Report the result of `settime` once both SetTime and SetTimeZone have acked, then exit.
    private func reportSetTime() {
        guard !settimeReported else { return }
        settimeReported = true
        let when = settimeWhen ?? Date()
        let zone = TimeZone.current
        let fmt = DateFormatter()
        fmt.dateFormat = "yyyy-MM-dd HH:mm:ss"
        fmt.timeZone = zone
        let offMin = zone.secondsFromGMT(for: when) / 60
        let sign = offMin < 0 ? "-" : "+"
        let offStr = String(format: "%@%02d:%02d", sign, abs(offMin) / 60, abs(offMin) % 60)
        log("\n🕐 Watch clock synced to \(fmt.string(from: when)) (\(zone.identifier), UTC\(offStr)).")
        scheduleExit(0)
    }

    /// Window (seconds back from now) that `hr`/`spo2` query for recorded samples.
    private static let hrWindowSeconds: UInt32 = 6 * 3600

    private static func be4(_ v: UInt32) -> [UInt8] {
        [UInt8((v >> 24) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
    }
    private static func be2(_ v: Int) -> [UInt8] { [UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)] }

    /// FitnessData "sample frame count" request (0x07/0x0a): empty 0x81, then the
    /// [start,end] epoch window in tags 0x03/0x04 (byte-for-byte as the official app).
    private func sendSampleCount() {
        let now = UInt32(Date().timeIntervalSince1970)
        let start = incrementalStart(default: now &- BLEScanner.hrWindowSeconds)
        let inner = HuaweiFrame.serializeTLVs([
            HuaweiFrame.TLV(tag: 0x81, value: []),
            HuaweiFrame.TLV(tag: 0x03, value: BLEScanner.be4(start)),
            HuaweiFrame.TLV(tag: 0x04, value: BLEScanner.be4(now)),
        ])
        log("  → GetSampleFrameCount window=[\(start)..\(now)]")
        sendEncryptedRaw(service: 0x07, command: 0x0A, inner: inner, label: "GetSampleFrameCount")
    }

    /// FitnessData "sample frame" request (0x07/0x0b): 0x81 container holding 0x02 = frame number.
    private func sendSampleFrame(_ number: Int) {
        let inner = HuaweiFrame.serializeTLVs([
            HuaweiFrame.TLV(tag: 0x81, value: HuaweiFrame.serializeTLVs([
                HuaweiFrame.TLV(tag: 0x02, value: BLEScanner.be2(number)),
            ])),
        ])
        log("  → GetSampleFrame #\(number)")
        sendEncryptedRaw(service: 0x07, command: 0x0B, inner: inner, label: "GetSampleFrame#\(number)")
    }

    private var sampleMetric: String { if case .spo2 = mode { return "SpO2" } else { return "HR" } }

    /// Drive the FitnessData history read behind `hr` and `spo2`. The watch records
    /// per-minute activity "sample frames"; we fetch the count, then the frames. `hr`
    /// stops at the newest frame that carries a heart rate; `spo2` scans every frame
    /// (SpO2 samples are sparse) and collects them all.
    private func onSampleHistory(_ frame: HuaweiFrame.Frame) {
        func container(_ tlvs: [HuaweiFrame.TLV], _ tag: UInt8) -> [HuaweiFrame.TLV]? {
            guard let v = tlvs.first(where: { $0.tag == tag })?.value else { return nil }
            return HuaweiFrame.parseTLVs(v, from: 0)
        }
        if frame.command == 0x0A {   // sample-frame count
            guard let c = container(frame.tlvs, 0x81),
                  let cntBytes = c.first(where: { $0.tag == 0x02 })?.value else {
                log("  (no count tag in 0x0a reply — see raw TLVs above)"); scheduleExit(2); return
            }
            let count = cntBytes.reduce(0) { ($0 << 8) | Int($1) }
            log("\n  Recorded sample frames in window: \(count)")
            if count == 0 {
                log("  No \(sampleMetric) samples recorded in the last \(BLEScanner.hrWindowSeconds/3600)h. Wear the watch a while, then retry.")
                scheduleExit(0); return
            }
            hrExpectedFrames = count
            // Frames are 0-indexed (0..count-1); walk newest→oldest.
            hrFrameCursor = count - 1
            fetchNextSampleFrame()
            return
        }
        if frame.command == 0x0B {   // sample-frame data (or an error for this index)
            parseSampleFrame(frame)
            return
        }
        // Any other 0x07 reply (acks to our requests, etc.) — already logged raw above.
    }

    /// Request the frame at `hrFrameCursor`, or finish if we've walked past the oldest.
    private func fetchNextSampleFrame() {
        if hrFrameCursor < 0 {
            if case .spo2 = mode { reportSpO2(); return }
            log("\n  No HR field found in any sample frame in the window.")
            scheduleExit(hrReadings > 0 ? 0 : 2)
            return
        }
        sendSampleFrame(hrFrameCursor)
    }

    /// Decode a 0x07/0x0b sample frame: 0x81 → 0x03 base timestamp + repeated 0x84
    /// sub-records { 0x05 minute-offset, 0x06 bitmap-encoded data }.
    private func parseSampleFrame(_ frame: HuaweiFrame.Frame) {
        // An error for this index (e.g. 0x7f result) or a frame with no container: step to
        // the next-older frame rather than giving up.
        guard let outerV = frame.tlvs.first(where: { $0.tag == 0x81 })?.value else {
            if let r = frame.tlvs.first(where: { $0.tag == HuaweiFrame.resultTag })?.value {
                log("  (frame #\(hrFrameCursor): watch returned \(r.hexString), not data)")
            } else {
                log("  (frame #\(hrFrameCursor): no 0x81 container — see raw TLVs above)")
            }
            hrFrameCursor -= 1
            fetchNextSampleFrame()
            return
        }
        let outer = HuaweiFrame.parseTLVs(outerV, from: 0)
        let base = outer.first { $0.tag == 0x03 }?.value.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) } ?? 0
        let subs = outer.filter { $0.tag == 0x84 }
        log("\n  Sample frame: base ts \(base), \(subs.count) sub-record(s)")
        var latestHR: (ts: UInt32, hr: UInt8)? = nil
        for s in subs {
            let f = HuaweiFrame.parseTLVs(s.value, from: 0)
            let offset = Int(f.first { $0.tag == 0x05 }?.value.first ?? 0)
            let data = f.first { $0.tag == 0x06 }?.value ?? []
            let ts = base &+ UInt32(offset) &* 60
            let (hr, spo2) = decodeSample(data)
            if let hr, hr > 0, ts >= (latestHR?.ts ?? 0) { latestHR = (ts, hr) }
            if let spo2, spo2 > 0 { spo2Readings.append((ts: ts, value: spo2)) }
        }

        if case .spo2 = mode {
            // SpO2 is sparse — scan every frame, then report at the end.
            hrFrameCursor -= 1
            fetchNextSampleFrame()
            return
        }
        // hr mode: stop at the newest frame that carried a heart rate.
        if let l = latestHR {
            let date = Date(timeIntervalSince1970: TimeInterval(l.ts))
            let fmt = DateFormatter(); fmt.dateFormat = "yyyy-MM-dd HH:mm"
            log("\n❤️  Heart rate: \(l.hr) bpm   (recorded \(fmt.string(from: date)))")
            hrReadings += 1
            advanceCursor(toNewest: l.ts)
            scheduleExit(0)
        } else {
            hrFrameCursor -= 1
            fetchNextSampleFrame()
        }
    }

    /// Print all SpO2 readings collected while scanning the sample frames, then exit.
    private func reportSpO2() {
        guard !spo2Reported else { return }
        spo2Reported = true
        if spo2Readings.isEmpty {
            log("\n🫁 No SpO2 (blood-oxygen) readings in the last \(BLEScanner.hrWindowSeconds/3600)h.")
            log("   SpO2 is recorded during a manual measurement or automatic monitoring — measure, then retry.")
            scheduleExit(0); return
        }
        // De-duplicate by timestamp, newest last.
        var byTs: [UInt32: UInt8] = [:]
        for r in spo2Readings { byTs[r.ts] = r.value }
        let sorted = byTs.sorted { $0.key < $1.key }
        let fmt = DateFormatter(); fmt.dateFormat = "yyyy-MM-dd HH:mm"
        log("\n🫁 Blood oxygen (SpO₂) — \(sorted.count) reading(s):")
        for (ts, v) in sorted {
            log("   \(v)%   (\(fmt.string(from: Date(timeIntervalSince1970: TimeInterval(ts)))))")
        }
        if let l = sorted.last {
            log("\n🫁 Latest: \(l.value)% SpO₂ (\(fmt.string(from: Date(timeIntervalSince1970: TimeInterval(l.key)))))")
            advanceCursor(toNewest: l.key)
        }
        scheduleExit(0)
    }

    // MARK: - Activity totals (steps) — FitnessData 0x07/0x03

    /// FitnessTotals request (0x07/0x03): a single tag 0x01 (empty). The watch replies
    /// with today's cumulative steps / calories / distance.
    private func sendFitnessTotals() {
        let inner = HuaweiFrame.serializeTLVs([HuaweiFrame.TLV(tag: 0x01, value: [])])
        log("  → GetFitnessTotals (today's steps/calories/distance)")
        sendEncryptedRaw(service: 0x07, command: 0x03, inner: inner, label: "GetFitnessTotals")
    }

    /// Parse the FitnessTotals reply: 0x81 → repeated 0x83 { 0x05 steps(4B), 0x06 calories(2B),
    /// 0x07 distance(4B, metres) }, summed across the per-activity-type containers.
    private func onFitnessTotals(_ frame: HuaweiFrame.Frame) {
        guard frame.command == 0x03 else { return } // ignore any unrelated 0x07 push
        guard !stepsReported else { return }
        guard let outerV = frame.tlvs.first(where: { $0.tag == 0x81 })?.value else {
            log("  (no 0x81 container in FitnessTotals reply — see raw TLVs above)")
            scheduleExit(2); return
        }
        let outer = HuaweiFrame.parseTLVs(outerV, from: 0)
        var steps = 0, calories = 0, distance = 0
        for c in outer where c.tag == 0x83 {
            let sub = HuaweiFrame.parseTLVs(c.value, from: 0)
            func u(_ tag: UInt8) -> Int { sub.first { $0.tag == tag }?.value.reduce(0) { ($0 << 8) | Int($1) } ?? 0 }
            steps += u(0x05); calories += u(0x06); distance += u(0x07)
        }
        stepsReported = true
        log("\n👟 Steps today: \(steps)")
        let km = Double(distance) / 1000.0
        if distance >= 1000 {
            log("   Distance:  \(String(format: "%.2f", km)) km")
        } else {
            log("   Distance:  \(distance) m")
        }
        log("   Calories:  \(calories) kcal")
        scheduleExit(0)
    }

    // MARK: - Sleep reader — file download of sleep_state.bin over service 0x2c
    //
    // The computed sleep summary the watch displays is NOT in the FitnessData activity
    // frames (those only carry per-minute motion markers). It is a small on-watch file,
    // sleep_state.bin, pulled over Huawei's file-download service (0x2c). The flow the
    // official app uses (verified from a capture) is:
    //   TX 0x01 FileDownloadInit(name, fileType, window) → RX fileSize + fileId
    //   TX 0x03 FileInfo(fileId)                         → RX maxBlockSize
    //   TX 0x04 RequestBlock(fileId, offset, size)       → RX 0x05 BlockResponse(s)
    //   … repeat 0x04 until the whole file is in …
    //   TX 0x06 FileDownloadComplete(fileId, status)
    // Each 0x05 block is GCM-sealed with the session key (handled in handle()); its
    // decrypted body is raw: fileId(1) ‖ offset(4 BE) ‖ unknown(1) ‖ data.
    // sleep_state.bin is a list of 16-byte little-endian records: startTime(4), endTime(4),
    // then 8 bytes we don't decode. Each record is one sleep period; total = Σ(end−start).

    private static let fileTypeSleepState: UInt8 = 0x0e  // FileDownloadService2C.FileType.SLEEP_STATE
    private static let fileTypeRri: UInt8        = 0x10  // FileDownloadService2C.FileType.RRI (stress)

    /// The file to fetch, its FileType byte, and how far back to ask, per download mode.
    private var downloadFile: (name: String, type: UInt8, window: UInt32)? {
        switch mode {
        case .sleep:  return ("sleep_state.bin", BLEScanner.fileTypeSleepState, 7 * 24 * 3600)
        case .stress: return ("rrisqi_data.bin", BLEScanner.fileTypeRri, 24 * 3600)
        case .hrv:    return ("rrisqi_data.bin", BLEScanner.fileTypeRri, 24 * 3600)
        default:      return nil
        }
    }

    /// Begin a file download: send FileDownloadInit (0x2c/0x01) for the current mode's file.
    private func startFileDownload() {
        guard let f = downloadFile else { return }
        let now = UInt32(Date().timeIntervalSince1970)
        let start = now &- f.window
        let inner = HuaweiFrame.serializeTLVs([
            HuaweiFrame.TLV(tag: 0x01, value: Array(f.name.utf8)),
            HuaweiFrame.TLV(tag: 0x02, value: [f.type]),
            HuaweiFrame.TLV(tag: 0x04, value: [0, 0, 0, 0]),
            HuaweiFrame.TLV(tag: 0x05, value: BLEScanner.be4(start)),
            HuaweiFrame.TLV(tag: 0x06, value: BLEScanner.be4(now)),
        ])
        log("  → FileDownloadInit \(f.name) window=last \(f.window / 3600)h")
        sendEncryptedRaw(service: 0x2C, command: 0x01, inner: inner, label: "FileDownloadInit")
    }

    /// Parse the completed download and print results, routed by mode.
    private func finishFileDownload() {
        switch mode {
        case .sleep:  parseAndReportSleep()
        case .stress: parseAndReportStress()
        case .hrv:    parseAndReportHRV()
        default:      break
        }
    }

    /// Handle the non-block file-download replies (Init 0x01, FileInfo 0x03, Complete 0x06).
    private func onFileDownload(_ frame: HuaweiFrame.Frame) {
        func u(_ tag: UInt8) -> Int { frame.tlvs.first { $0.tag == tag }?.value.reduce(0) { ($0 << 8) | Int($1) } ?? 0 }
        switch frame.command {
        case 0x01: // Init response: fileId (0x03), fileSize (0x04)
            fileId = UInt8(truncatingIfNeeded: u(0x03))
            fileSize = u(0x04)
            log("\n  \(downloadFile?.name ?? "file"): fileId 0x\(String(format: "%02x", fileId)), \(fileSize) bytes")
            if fileSize == 0 { finishFileDownload(); return }
            // FileInfo request: fileId + the four empty/zero fields the app sends.
            let inner = HuaweiFrame.serializeTLVs([
                HuaweiFrame.TLV(tag: 0x01, value: [fileId]),
                HuaweiFrame.TLV(tag: 0x02, value: [0]),
                HuaweiFrame.TLV(tag: 0x03, value: [0, 0]),
                HuaweiFrame.TLV(tag: 0x04, value: [0, 0, 0, 0]),
                HuaweiFrame.TLV(tag: 0x05, value: [0]),
            ])
            sendEncryptedRaw(service: 0x2C, command: 0x03, inner: inner, label: "FileInfo")
        case 0x03: // FileInfo response: maxBlockSize (0x04)
            fileMaxBlock = u(0x04)
            if fileMaxBlock <= 0 { fileMaxBlock = fileSize }
            log("  max block size \(fileMaxBlock)")
            requestNextFileChunk()
        case 0x06: // Complete ack — the file is already in; report.
            finishFileDownload()
        default:
            break
        }
    }

    /// Request the next slice of the file, or send Complete if we have it all.
    private func requestNextFileChunk() {
        if fileBuf.count >= fileSize { sendFileComplete(); return }
        fileReqOffset = fileBuf.count
        fileReqSize = min(fileMaxBlock, fileSize - fileReqOffset)
        let inner = HuaweiFrame.serializeTLVs([
            HuaweiFrame.TLV(tag: 0x01, value: [fileId]),
            HuaweiFrame.TLV(tag: 0x02, value: BLEScanner.be4(UInt32(fileReqOffset))),
            HuaweiFrame.TLV(tag: 0x03, value: BLEScanner.be4(UInt32(fileReqSize))),
        ])
        log("  → RequestBlock offset \(fileReqOffset) size \(fileReqSize)")
        sendEncryptedRaw(service: 0x2C, command: 0x04, inner: inner, label: "RequestBlock")
    }

    /// A decrypted 0x2c/0x05 block: fileId(1) ‖ offset(4 BE) ‖ unknown(1) ‖ data.
    private func onFileBlock(_ raw: [UInt8]) {
        guard raw.count >= 6 else { return }
        let offset = (Int(raw[1]) << 24) | (Int(raw[2]) << 16) | (Int(raw[3]) << 8) | Int(raw[4])
        let data = Array(raw[6...])
        // Blocks arrive in order; append when the offset lines up, else pad/ignore.
        if offset == fileBuf.count {
            fileBuf.append(contentsOf: data)
        } else if offset < fileBuf.count {
            return // duplicate / overlap — ignore
        } else {
            return // gap — shouldn't happen for in-order transfer
        }
        if fileBuf.count >= fileSize {
            sendFileComplete()
        } else if fileBuf.count >= fileReqOffset + fileReqSize {
            requestNextFileChunk() // finished this slice; ask for the next
        }
    }

    private func sendFileComplete() {
        let inner = HuaweiFrame.serializeTLVs([
            HuaweiFrame.TLV(tag: 0x01, value: [fileId]),
            HuaweiFrame.TLV(tag: 0x02, value: [0x01]), // status = OK
        ])
        log("  → FileDownloadComplete (\(fileBuf.count) bytes received)")
        sendEncryptedRaw(service: 0x2C, command: 0x06, inner: inner, label: "FileDownloadComplete")
        // Don't wait for the ack — the bytes are all here; report now.
        finishFileDownload()
    }

    /// Parse sleep_state.bin (16-byte little-endian records) and print the sleep periods.
    private func parseAndReportSleep() {
        guard !sleepReported else { return }
        var periods: [(start: UInt32, end: UInt32)] = []
        var i = 0
        func le32(_ o: Int) -> UInt32 {
            UInt32(fileBuf[o]) | (UInt32(fileBuf[o+1]) << 8) | (UInt32(fileBuf[o+2]) << 16) | (UInt32(fileBuf[o+3]) << 24)
        }
        while i + 16 <= fileBuf.count {
            let start = le32(i), end = le32(i + 4)
            if end > start { periods.append((start, end)) }
            i += 16
        }
        reportSleep(periods)
    }

    private func reportSleep(_ periods: [(start: UInt32, end: UInt32)] = []) {
        guard !sleepReported else { return }
        sleepReported = true
        if periods.isEmpty {
            log("\n😴 No sleep recorded in the last \((downloadFile?.window ?? 0)/86400) days.")
            log("   Sleep is tracked automatically — wear the watch overnight, then retry.")
            scheduleExit(0); return
        }
        let sorted = periods.sorted { $0.start < $1.start }

        // Group the raw periods into sleep sessions: a gap of more than 3 hours between
        // one period's end and the next's start starts a new session (so a night's blocks
        // fold into one total, and a daytime nap stands on its own).
        let sessionGap: UInt32 = 3 * 3600
        var sessions: [[(start: UInt32, end: UInt32)]] = []
        for p in sorted {
            if var last = sessions.last, let prevEnd = last.last?.end, p.start <= prevEnd &+ sessionGap {
                last.append(p); sessions[sessions.count - 1] = last
            } else {
                sessions.append([p])
            }
        }

        let fmt = DateFormatter(); fmt.dateFormat = "yyyy-MM-dd HH:mm"
        let hm = DateFormatter(); hm.dateFormat = "HH:mm"
        func fmtDur(_ s: Int) -> String { "\(s / 3600)h\(String(format: "%02d", (s % 3600) / 60))m" }
        func asleep(_ s: [(start: UInt32, end: UInt32)]) -> Int { s.reduce(0) { $0 + Int($1.end - $1.start) } }

        log("\n😴 Sleep — \(sessions.count) session(s) over the last \((downloadFile?.window ?? 0)/86400) days:")
        for sess in sessions {
            guard let first = sess.first, let last = sess.last else { continue }
            let slept = asleep(sess)
            let s = Date(timeIntervalSince1970: TimeInterval(first.start))
            let e = Date(timeIntervalSince1970: TimeInterval(last.end))
            let tag = slept < 3600 ? "   (nap)" : ""
            log("   \(fmt.string(from: s)) → \(hm.string(from: e))   \(fmtDur(slept))\(tag)")
        }
        if let night = sessions.last, let first = night.first, let last = night.last {
            let s = Date(timeIntervalSince1970: TimeInterval(first.start))
            let e = Date(timeIntervalSince1970: TimeInterval(last.end))
            log("\n💤 Most recent: \(fmtDur(asleep(night))) asleep (\(fmt.string(from: s)) → \(hm.string(from: e)))")
        }
        scheduleExit(0)
    }

    // MARK: - Stress reader — rrisqi_data.bin (fileType 0x10) over service 0x2c
    //
    // The stress file is big-endian: an 8-byte fileSize, 2-byte bitmap, 2-byte version,
    // reserved up to offset 48, then 66-byte entries (only version 3 is understood):
    //   startTime(4 s), endTime(4 s), algorithm(4), score(1, 0–99), level(1, 1–4),
    //   cFlag(1), type(1), accFlag(1), ppgFlag(1), then 12 floats (ignored).
    // Huawei stress bands: 1 relaxed, 2 normal, 3 medium, 4 high.

    private func stressLevelName(_ level: UInt8) -> String {
        switch level {
        case 1: return "relaxed"
        case 2: return "normal"
        case 3: return "medium"
        case 4: return "high"
        default: return "?"
        }
    }

    private func parseAndReportStress() {
        guard !stressReported else { return }
        var readings: [(ts: UInt32, score: UInt8, level: UInt8)] = []
        func be32(_ o: Int) -> UInt32 {
            (UInt32(fileBuf[o]) << 24) | (UInt32(fileBuf[o+1]) << 16) | (UInt32(fileBuf[o+2]) << 8) | UInt32(fileBuf[o+3])
        }
        if fileBuf.count >= 12 {
            let version = (Int(fileBuf[10]) << 8) | Int(fileBuf[11])
            if version != 3 {
                log("  (stress file version \(version) — only version 3 is understood; not parsing)")
            }
        }
        var i = 48
        while i + 66 <= fileBuf.count {
            let start = be32(i), end = be32(i + 4)
            let score = fileBuf[i + 12], level = fileBuf[i + 13]
            i += 66
            if start == 0 || end == 0 { continue }
            readings.append((ts: end, score: score, level: level))
        }
        reportStress(readings)
    }

    private func reportStress(_ readings: [(ts: UInt32, score: UInt8, level: UInt8)]) {
        guard !stressReported else { return }
        stressReported = true
        if readings.isEmpty {
            log("\n🧠 No stress readings recorded in the last 24h.")
            log("   Automatic stress tracking (and a one-time calibration) must be enabled on the watch.")
            scheduleExit(0); return
        }
        let sorted = readings.sorted { $0.ts < $1.ts }
        let fmt = DateFormatter(); fmt.dateFormat = "yyyy-MM-dd HH:mm"
        log("\n🧠 Stress — \(sorted.count) reading(s) over the last 24h:")
        for r in sorted {
            log("   \(fmt.string(from: Date(timeIntervalSince1970: TimeInterval(r.ts))))   \(String(format: "%3d", Int(r.score)))   \(stressLevelName(r.level))")
        }
        let scores = sorted.map { Int($0.score) }
        let avg = scores.reduce(0, +) / scores.count
        log("\n   Range \(scores.min()!)–\(scores.max()!), average \(avg)")
        if let l = sorted.last {
            log("🧠 Latest: \(l.score) (\(stressLevelName(l.level))) at \(fmt.string(from: Date(timeIntervalSince1970: TimeInterval(l.ts))))")
        }
        scheduleExit(0)
    }

    // MARK: - HRV (heart-rate variability) from the RRI file
    //
    // HRV rides the SAME file as stress (rrisqi_data.bin, fileType 0x10): each 66-byte
    // entry stores, after the stress fields, 12 big-endian floats — the HRV features the
    // watch computes from that window's R-R intervals. Order (re-derived from Gadgetbridge's
    // HuaweiStressHRVCalculation.calculateHRV, which packs them identically):
    //   [0] medianNNICount  [1] sdHR     [2] rangeNNI   [3] %VLF    [4] RMSSD (ms)
    //   [5] medianNNI (ms)  [6] normVar  [7] HF power   [8] LF power [9] %LF   [10][11] 0
    // RMSSD is the standard short-term HRV metric; mean HR follows from the median NN interval.

    /// Read one big-endian IEEE-754 float from fileBuf at absolute offset `o`.
    private func beFloat(_ o: Int) -> Float {
        let bits = (UInt32(fileBuf[o]) << 24) | (UInt32(fileBuf[o+1]) << 16) | (UInt32(fileBuf[o+2]) << 8) | UInt32(fileBuf[o+3])
        return Float(bitPattern: bits)
    }

    private func parseAndReportHRV() {
        guard !hrvReported else { return }
        var readings: [(ts: UInt32, rmssd: Double, meanHR: Int?)] = []
        func be32(_ o: Int) -> UInt32 {
            (UInt32(fileBuf[o]) << 24) | (UInt32(fileBuf[o+1]) << 16) | (UInt32(fileBuf[o+2]) << 8) | UInt32(fileBuf[o+3])
        }
        if fileBuf.count >= 12 {
            let version = (Int(fileBuf[10]) << 8) | Int(fileBuf[11])
            if version != 3 {
                log("  (RRI file version \(version) — only version 3 is understood; not parsing)")
            }
        }
        var i = 48
        while i + 66 <= fileBuf.count {
            let start = be32(i), end = be32(i + 4)
            let rmssd = beFloat(i + 34)       // feature[4]
            let medianNNI = beFloat(i + 38)   // feature[5], ms
            i += 66
            if start == 0 || end == 0 { continue }
            // Keep only sane, finite RMSSD values (a few ms up to a few hundred ms).
            guard rmssd.isFinite, rmssd > 0, rmssd < 1000 else { continue }
            var hr: Int? = nil
            if medianNNI.isFinite, medianNNI > 200, medianNNI < 3000 { hr = Int((60000.0 / Double(medianNNI)).rounded()) }
            readings.append((ts: end, rmssd: Double(rmssd), meanHR: hr))
        }
        reportHRV(readings)
    }

    private func reportHRV(_ readings: [(ts: UInt32, rmssd: Double, meanHR: Int?)]) {
        guard !hrvReported else { return }
        hrvReported = true
        if readings.isEmpty {
            log("\n💓 No HRV readings in the last 24h.")
            log("   HRV is derived from the watch's R-R intervals, recorded during rest/sleep with")
            log("   automatic stress tracking enabled — wear the watch overnight, then retry.")
            scheduleExit(0); return
        }
        let sorted = readings.sorted { $0.ts < $1.ts }
        let fmt = DateFormatter(); fmt.dateFormat = "yyyy-MM-dd HH:mm"
        log("\n💓 Heart-rate variability (RMSSD) — \(sorted.count) reading(s) over the last 24h:")
        for r in sorted {
            let hr = r.meanHR.map { "   (~HR \($0) bpm)" } ?? ""
            log("   \(fmt.string(from: Date(timeIntervalSince1970: TimeInterval(r.ts))))   \(String(format: "%5.1f", r.rmssd)) ms\(hr)")
        }
        let vals = sorted.map { $0.rmssd }
        let avg = vals.reduce(0, +) / Double(vals.count)
        log("\n   Range \(String(format: "%.1f", vals.min()!))–\(String(format: "%.1f", vals.max()!)) ms, average \(String(format: "%.1f", avg)) ms")
        if let l = sorted.last {
            let hr = l.meanHR.map { ", ~HR \($0) bpm" } ?? ""
            log("💓 Latest: RMSSD \(String(format: "%.1f", l.rmssd)) ms\(hr) at \(fmt.string(from: Date(timeIntervalSince1970: TimeInterval(l.ts))))")
        }
        scheduleExit(0)
    }

    /// Decode a FitnessData sample's bitmap-packed data into its fields.
    /// Layout (re-derived from Gadgetbridge, verified against the watch's own bytes):
    ///   byte0 = bitmap1. If bit 0x80 is set, byte1 = bitmap2 and the values start at byte2;
    ///   otherwise the values start at byte1. bitmap1 fields follow in ascending bit order —
    ///   bits 0x20 and 0x40 are 1 byte each, every other bit is 2 bytes big-endian
    ///   (0x02 steps, 0x04 calories, 0x08 distance, 0x40 heart rate). Then the bitmap2
    ///   fields, 1 byte each (0x01 SpO2, 0x02 resting HR). e.g. C0 02 34 00 → HR 0x34 = 52;
    ///   C0 03 37 5F 00 → HR 0x37 = 55, SpO2 0x5F = 95.
    private func decodeSample(_ data: [UInt8]) -> (hr: UInt8?, spo2: UInt8?) {
        guard !data.isEmpty else { return (nil, nil) }
        let bmp1 = data[0]
        var i = 1
        var bmp2: UInt8? = nil
        if bmp1 & 0x80 != 0 {                 // bitmap2 present
            guard data.count >= 2 else { return (nil, nil) }
            bmp2 = data[1]; i = 2
        }
        func take(_ n: Int) -> [UInt8] {
            guard i + n <= data.count else { i = data.count; return [] }
            let r = Array(data[i..<i + n]); i += n; return r
        }
        var hr: UInt8? = nil
        for bit: UInt8 in [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40] {
            guard bmp1 & bit != 0 else { continue }
            let width = (bit == 0x20 || bit == 0x40) ? 1 : 2
            let v = take(width)
            if bit == 0x40 { hr = v.first }
        }
        var spo2: UInt8? = nil
        if let bmp2 {                         // bitmap2 fields are 1 byte each, after bitmap1's
            for bit: UInt8 in [0x01, 0x02, 0x04, 0x08] {
                guard bmp2 & bit != 0 else { continue }
                let v = take(1)
                if bit == 0x01 { spo2 = v.first }
            }
        }
        return (hr, spo2)
    }

    private func scheduleExit(_ code: Int32) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { exit(code) }
    }

    // MARK: - DataDictionarySync reader (P2P class-based history: BP, HRV, …)

    // The DataDictionarySync P2P module: the app addresses it by these exact names.
    private static let ddModule  = "hw.unitedevice.datadictionarysync"
    private static let ddPackage = "hw.watch.health.filesync"
    private static let ddSrcFp   = "UniteDeviceManagement"
    private static let ddDstFp   = "SystemApp"
    // Data classes, sent as 3-byte big-endian values (as the app does).
    private static let bpClass:   [UInt8] = [0x00, 0x27, 0x12]  // 10002  blood pressure
    private static let tempClass: [UInt8] = [0x06, 0x1A, 0x8C]  // 400012 skin temperature
    // Sub-record metric ids (tag 0x09); values are 8-byte big-endian IEEE-754 doubles.
    private static let midSystolic:  UInt32 = 0x0000_07D6      // 2006
    private static let midDiastolic: UInt32 = 0x0000_07D7      // 2007
    private static let midPulse:     UInt32 = 0x0098_A069      // 10002537
    private static let midSkinTemp:  UInt32 = 0x17D7_B48E      // 400012430 (skin temp, °C)

    private static func be8(_ v: UInt64) -> [UInt8] {
        (0..<8).reversed().map { UInt8((v >> UInt64($0 * 8)) & 0xFF) }
    }
    private static func u64be(_ b: [UInt8]) -> UInt64 { b.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) } }
    private static func u32be(_ b: [UInt8]) -> UInt32 { b.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) } }

    /// The data class and human label for the current class-history mode.
    private var dictClassBytes: [UInt8] {
        switch mode {
        case .bp:       return BLEScanner.bpClass
        case .skintemp: return BLEScanner.tempClass
        default:        return []
        }
    }
    private var dictLabel: String {
        switch mode {
        case .bp:       return "blood pressure"
        case .skintemp: return "skin temperature"
        default:        return "data"
        }
    }

    /// Send one DataDictionarySync request for the current mode's class over the P2P
    /// transport (service 0x34 / command 0x01, GCM-sealed). `startMillis` is the history
    /// cursor; the watch returns records after it, and we walk forward until none remain.
    private func sendDictRequest(startMillis: UInt64) {
        dictRequests += 1
        let endMillis = UInt64(Date().timeIntervalSince1970 * 1000) + 24 * 3600 * 1000
        let dict = HuaweiFrame.serializeTLVs([
            HuaweiFrame.TLV(tag: 0x01, value: [0x01]),                       // operation = 1
            HuaweiFrame.TLV(tag: 0x02, value: dictClassBytes),               // data class
            HuaweiFrame.TLV(tag: 0x05, value: BLEScanner.be8(startMillis)),  // start (ms)
            HuaweiFrame.TLV(tag: 0x06, value: BLEScanner.be8(endMillis)),    // end (ms)
        ])
        var payload: [UInt8] = [0x01]           // DataDictionarySync frame type byte
        payload.append(contentsOf: dict)

        let seq = dictSeq; dictSeq &+= 1
        let p2p = HuaweiFrame.serializeTLVs([
            HuaweiFrame.TLV(tag: 0x01, value: [0x02]),                              // cmdId = data
            HuaweiFrame.TLV(tag: 0x02, value: [UInt8(seq >> 8), UInt8(seq & 0xFF)]),// sequence
            HuaweiFrame.TLV(tag: 0x03, value: Array(BLEScanner.ddModule.utf8)),     // src
            HuaweiFrame.TLV(tag: 0x04, value: Array(BLEScanner.ddPackage.utf8)),    // dst
            HuaweiFrame.TLV(tag: 0x05, value: Array(BLEScanner.ddSrcFp.utf8)),      // src fingerprint
            HuaweiFrame.TLV(tag: 0x06, value: Array(BLEScanner.ddDstFp.utf8)),      // dst fingerprint
            HuaweiFrame.TLV(tag: 0x07, value: payload),                            // data
        ])
        log("  → \(dictLabel) sync request (class 0x\(dictClassBytes.map { String(format: "%02x", $0) }.joined()), start=\(startMillis)ms, seq=\(seq))")
        sendEncryptedRaw(service: 0x34, command: 0x01, inner: p2p, label: "P2P \(dictLabel) sync")
    }

    /// Handle an incoming P2P (0x34) DataDictionarySync frame. We only act on the watch's
    /// data push (cmdId 2); its request-ack (cmdId 3) needs no reply. The data payload is a
    /// block: type byte 0x01, then TLVs with the records under container 0x83 → 0x84.
    private func onP2PDictSync(_ frame: HuaweiFrame.Frame) {
        let cmdId = frame.tlvs.first { $0.tag == 0x01 }?.value.first ?? 0
        guard cmdId == 0x02 else { return }   // 0x03 = ack of our request; ignore
        guard let data = frame.tlvs.first(where: { $0.tag == 0x07 })?.value,
              data.first == 0x01 else { return }

        let dd = HuaweiFrame.parseTLVs(Array(data.dropFirst()), from: 0)
        let records = (dd.first { $0.tag == 0x83 }?.value).map {
            HuaweiFrame.parseTLVs($0, from: 0).filter { $0.tag == 0x84 }
        } ?? []

        if records.isEmpty {                  // no more data → done
            reportDict()
            return
        }

        var maxMillis: UInt64 = 0
        for rec in records {
            let fields = HuaweiFrame.parseTLVs(rec.value, from: 0)
            let tsMillis = fields.first { $0.tag == 0x05 }.map { BLEScanner.u64be($0.value) } ?? 0
            // Advance the cursor past the newest of start/end/modify in this record.
            for t: UInt8 in [0x05, 0x06, 0x0C] {
                if let v = fields.first(where: { $0.tag == t })?.value { maxMillis = max(maxMillis, BLEScanner.u64be(v)) }
            }
            guard let items = fields.first(where: { $0.tag == 0x87 })?.value else { continue }
            var values: [UInt32: Double] = [:]
            for sub in HuaweiFrame.parseTLVs(items, from: 0) where sub.tag == 0x88 {
                let f = HuaweiFrame.parseTLVs(sub.value, from: 0)
                guard let midB = f.first(where: { $0.tag == 0x09 })?.value,
                      let valB = f.first(where: { $0.tag == 0x0A })?.value, valB.count == 8 else { continue }
                values[BLEScanner.u32be(midB)] = Double(bitPattern: BLEScanner.u64be(valB))
            }
            if !values.isEmpty { dictRecords.append((ts: UInt32(tsMillis / 1000), values: values)) }
        }

        dictMaxMillisSeen = max(dictMaxMillisSeen, maxMillis)
        // Continue from just past the newest record. Stop if the cursor can't advance
        // (watch returned only older/equal records) or after a sane request cap.
        if maxMillis == 0 || dictRequests >= 50 {
            reportDict()
        } else {
            sendDictRequest(startMillis: maxMillis + 1000)
        }
    }

    /// Print the collected class-history readings for the current mode, then exit.
    private func reportDict() {
        guard !dictReported else { return }
        dictReported = true
        let sorted = dictRecords.sorted { $0.ts < $1.ts }
        let fmt = DateFormatter(); fmt.dateFormat = "yyyy-MM-dd HH:mm"
        func when(_ ts: UInt32) -> String { fmt.string(from: Date(timeIntervalSince1970: TimeInterval(ts))) }

        switch mode {
        case .bp:
            let rows = sorted.filter { $0.values[BLEScanner.midSystolic] != nil }
            if rows.isEmpty {
                log("\n🩸 No blood-pressure readings recorded on the watch (nothing to sync).")
                scheduleExit(0); return
            }
            log("\n🩸 Blood pressure — \(rows.count) reading(s):")
            for r in rows {
                let sys = Int((r.values[BLEScanner.midSystolic] ?? 0).rounded())
                let dia = Int((r.values[BLEScanner.midDiastolic] ?? 0).rounded())
                let pulse = Int((r.values[BLEScanner.midPulse] ?? 0).rounded())
                log("   \(sys)/\(dia) mmHg   pulse \(pulse) bpm   (\(when(r.ts)))")
            }
            if let l = rows.last {
                let sys = Int((l.values[BLEScanner.midSystolic] ?? 0).rounded())
                let dia = Int((l.values[BLEScanner.midDiastolic] ?? 0).rounded())
                let pulse = Int((l.values[BLEScanner.midPulse] ?? 0).rounded())
                log("\n❤️  Latest: \(sys)/\(dia) mmHg, pulse \(pulse) bpm (\(when(l.ts)))")
            }
        case .skintemp:
            let rows = sorted.filter { $0.values[BLEScanner.midSkinTemp] != nil }
            if rows.isEmpty {
                log("\n🌡️  No skin-temperature readings recorded on the watch (nothing to sync).")
                log("   Skin temperature is sampled during continuous wear — wear the watch, then retry.")
                scheduleExit(0); return
            }
            log("\n🌡️  Skin temperature — \(rows.count) reading(s):")
            for r in rows {
                let t = r.values[BLEScanner.midSkinTemp] ?? 0
                log("   \(String(format: "%.1f", t)) °C   (\(when(r.ts)))")
            }
            if let l = rows.last {
                let t = l.values[BLEScanner.midSkinTemp] ?? 0
                log("\n🌡️  Latest: \(String(format: "%.1f", t)) °C (\(when(l.ts)))")
            }
        default:
            break
        }
        if dictMaxMillisSeen > 0 { advanceCursor(toNewest: UInt32(dictMaxMillisSeen / 1000)) }
        scheduleExit(0)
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
