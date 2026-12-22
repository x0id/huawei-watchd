import Foundation
import CoreBluetooth

// Make stdout unbuffered so lines appear immediately even through a pipe.
setbuf(stdout, nil)

// Unbuffered startup diagnostics to stderr: these print even if CoreBluetooth
// never calls back, so "no output" becomes diagnosable.
func diag(_ s: String) {
    FileHandle.standardError.write(("watchd: " + s + "\n").data(using: .utf8)!)
}

diag("starting (pid \(getpid()))")
if #available(macOS 10.15, *) {
    diag("Bluetooth authorization = \(authName(CBCentralManager.authorization))")
}

func authName(_ a: CBManagerAuthorization) -> String {
    switch a {
    case .notDetermined: return "notDetermined (a prompt should appear on first use)"
    case .restricted:    return "restricted"
    case .denied:        return "denied (enable your terminal in System Settings → Privacy & Security → Bluetooth)"
    case .allowedAlways: return "allowedAlways"
    @unknown default:    return "unknown(\(a.rawValue))"
    }
}

// watchd — step 1 tool: explore the Huawei Watch D over BLE.
//
//   watchd scan                 scan and list likely-Huawei peripherals
//   watchd scan --all           list every BLE peripheral seen
//   watchd connect <id|name>    connect to a peripheral and dump its GATT tree
//   [--timeout <seconds>]       how long to run (default: scan 15s, connect 25s)

func usage() -> Never {
    log("""
    watchd — BLE explorer for the Huawei Watch D

    USAGE:
      watchd scan [--all] [--timeout <s>]
      watchd connect <uuid|name-substring> [--timeout <s>]
      watchd linkparams <uuid|name-substring> [--timeout <s>]
      watchd secneg <uuid|name-substring> [--timeout <s>]
      watchd pincode <uuid|name-substring> [--timeout <s>]
      watchd pair <uuid|name-substring> [--timeout <s>]
      watchd reconnect <uuid|name-substring> [--timeout <s>]
      watchd battery <uuid|name-substring> [--timeout <s>]
      watchd hr <uuid|name-substring> [--timeout <s>]
      watchd bp <uuid|name-substring> [--timeout <s>]
      watchd hrv <uuid|name-substring> [--timeout <s>]
      watchd spo2 <uuid|name-substring> [--timeout <s>]
      watchd skintemp <uuid|name-substring> [--timeout <s>]
      watchd steps <uuid|name-substring> [--timeout <s>]
      watchd sleep <uuid|name-substring> [--timeout <s>]
      watchd stress <uuid|name-substring> [--timeout <s>]
      watchd monitor <uuid|name-substring> [--timeout <s>]
      watchd settime <uuid|name-substring> [--timeout <s>]

    EXAMPLES:
      watchd scan                       # show likely Huawei devices (★)
      watchd scan --all                 # show everything advertising nearby
      watchd connect "WATCH D"          # connect + dump the GATT tree
      watchd linkparams "WATCH D"       # run the clear-text LinkParams handshake
      watchd secneg "WATCH D"           # LinkParams, then SecurityNegotiation
      watchd pincode "WATCH D"          # … then fetch + decrypt the HiChain PIN
      watchd pair "WATCH D"             # full HiChain3 pairing (confirm on the watch!)
      watchd reconnect "WATCH D"        # silent re-auth with the stored key (no PIN)
      watchd battery "WATCH D"          # silent re-auth, then print the battery level
      watchd hr "WATCH D"               # silent re-auth, read the latest recorded heart rate
      watchd bp "WATCH D"               # silent re-auth, read recorded blood-pressure history
      watchd hrv "WATCH D"              # silent re-auth, compute HRV (RMSSD) from the watch's R-R interval file
      watchd spo2 "WATCH D"             # silent re-auth, read recorded blood-oxygen (SpO2) history
      watchd skintemp "WATCH D"         # silent re-auth, read recorded skin-temperature history
      watchd steps "WATCH D"            # silent re-auth, read today's steps / calories / distance
      watchd sleep "WATCH D"            # silent re-auth, download & report last night's sleep
      watchd stress "WATCH D"           # silent re-auth, download & report recorded stress readings
      watchd monitor "WATCH D"          # silent re-auth, then idle & log inbound frames (take a reading to test for pushes)
      watchd settime "WATCH D"          # silent re-auth, then push the Mac's clock + timezone to the watch
      watchd connect 1A2B3C4D-...-...   # match by CoreBluetooth id from scan

    INCREMENTAL PULL (hr, spo2, bp, skintemp):
      • --incremental     resume from the per-metric cursor in ~/.watchd/cursors.json,
                          then advance it to the newest sample pulled. First run (no
                          cursor) falls back to the default window and sets the cursor.
      • --reset-cursor    forget this metric's cursor first (fall back to the default).
        Timestamp-idempotent downstream, so a small boundary overlap is harmless.
        steps (a daily snapshot) and the file reads (sleep/stress/hrv) don't support it.

    NOTES:
      • The watch must be awake and NOT currently connected to a phone, or it
        won't advertise. Toggle Bluetooth off on the paired phone first.
      • Grant Bluetooth to your terminal: System Settings → Privacy & Security
        → Bluetooth.
    """)
    exit(64) // EX_USAGE
}

/// Offline validation of the post-auth AES-GCM envelope: build an encrypted
/// ProductInfo request, parse it back off the wire, and decrypt the inner TLVs.
func runSelfTest() -> Never {
    var pass = true
    func check(_ name: String, _ ok: Bool) { log("  [\(ok ? "PASS" : "FAIL")] \(name)"); pass = pass && ok }

    let key = (0..<32).map { _ in UInt8.random(in: 0...255) }
    let inner = HuaweiFrame.productInfoRequestTLVs()
    log("Post-auth envelope self-test (GCM, 16-byte IV, no AAD):")
    do {
        let frames = try HuaweiFrame.buildEncrypted(
            service: HuaweiFrame.serviceDeviceConfig, command: HuaweiFrame.cmdProductInfo,
            innerTLVs: inner, key: key, sliceSize: 0xF4)
        check("builds a single packet (small request)", frames.count == 1)
        guard let (pkt, consumed) = HuaweiFrame.parsePacket(frames[0]) else {
            check("parsePacket succeeds", false); exit(1)
        }
        check("parsePacket consumes the whole frame", consumed == frames[0].count)
        check("CRC verifies", pkt.crcOK)
        check("slice flag is 0 (unsliced)", pkt.slice == 0)
        guard let frame = HuaweiFrame.frameFromReassembled(pkt.body, crcOK: pkt.crcOK) else {
            check("frameFromReassembled succeeds", false); exit(1)
        }
        check("service/command in the clear header", frame.service == 0x01 && frame.command == 0x07)
        check("envelope has tags 0x7C/0x7D/0x7E",
              frame.tlvs.contains { $0.tag == 0x7C } &&
              frame.tlvs.contains { $0.tag == 0x7D } &&
              frame.tlvs.contains { $0.tag == 0x7E })
        check("IV is 16 bytes", frame.tlvs.first { $0.tag == 0x7D }?.value.count == 16)
        let decrypted = try HuaweiFrame.decryptInner(frame, key: key)
        check("decryptInner returns inner TLVs", decrypted != nil)
        let tags = decrypted?.map { $0.tag } ?? []
        check("inner tags round-trip exactly", tags == inner.map { $0.tag })
        check("inner values are all empty", (decrypted ?? []).allSatisfy { $0.value.isEmpty })
        // Wrong key must fail authentication.
        let badKey = key.map { $0 ^ 0xFF }
        let rejected = (try? HuaweiFrame.decryptInner(frame, key: badKey)) == nil
        check("a wrong key is rejected (GCM tag)", rejected)
    } catch {
        check("no exception thrown (\(error))", false)
    }
    log(pass ? "\nAll envelope self-tests PASSED ✓" : "\nSome self-tests FAILED ✗")
    exit(pass ? 0 : 1)
}

var args = Array(CommandLine.arguments.dropFirst())

func takeTimeout(default def: TimeInterval) -> TimeInterval {
    if let i = args.firstIndex(of: "--timeout"), i + 1 < args.count,
       let v = TimeInterval(args[i + 1]) {
        args.removeSubrange(i...(i + 1))
        return v
    }
    return def
}

guard let command = args.first else { usage() }
args.removeFirst()

// Incremental-pull flags (apply only to the start-time transports: hr, spo2, bp, skintemp).
let incremental = args.contains("--incremental")
let resetCursor = args.contains("--reset-cursor")
args.removeAll { $0 == "--incremental" || $0 == "--reset-cursor" }
let incrementalCommands: Set<String> = ["hr", "spo2", "bp", "skintemp"]
if (incremental || resetCursor) && !incrementalCommands.contains(command) {
    log("note: --incremental/--reset-cursor apply only to \(incrementalCommands.sorted().joined(separator: ", ")); ignoring for \(command).")
}

// The scanner MUST be held at top-level scope. If it were a local inside the
// switch, it would be deallocated the instant the switch finished — releasing the
// CBCentralManager, which checks out of bluetoothd before any state callback can
// arrive. (That was the original hang: manager created, then immediately torn
// down, and RunLoop.main.run() blocking forever on a dead manager.)
let scanner: BLEScanner
switch command {
case "scan":
    let showAll = args.contains("--all")
    args.removeAll { $0 == "--all" }
    let timeout = takeTimeout(default: 15)
    scanner = BLEScanner(mode: .scan(showAll: showAll), timeout: timeout)

case "connect":
    let timeout = takeTimeout(default: 25)
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("connect needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .connect(target: target), timeout: timeout)

case "linkparams":
    let timeout = takeTimeout(default: 25)
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("linkparams needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .linkParams(target: target), timeout: timeout)

case "secneg":
    let timeout = takeTimeout(default: 25)
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("secneg needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .secneg(target: target), timeout: timeout)

case "pincode":
    let timeout = takeTimeout(default: 25)
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("pincode needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .pincode(target: target), timeout: timeout)

case "pair":
    let timeout = takeTimeout(default: 90) // first pairing waits for an on-watch confirm, then a post-auth exchange
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("pair needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .pair(target: target), timeout: timeout)

case "reconnect":
    let timeout = takeTimeout(default: 25) // no on-watch confirm, so the short default is fine
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("reconnect needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .reconnect(target: target), timeout: timeout)

case "battery":
    let timeout = takeTimeout(default: 25) // silent re-auth + one read; the short default is fine
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("battery needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .battery(target: target), timeout: timeout)

case "hr":
    let timeout = takeTimeout(default: 30) // silent re-auth + a two-step history fetch
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("hr needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .hr(target: target), timeout: timeout, incremental: incremental, resetCursor: resetCursor)

case "bp":
    let timeout = takeTimeout(default: 30) // silent re-auth + a P2P DataDictionarySync walk
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("bp needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .bp(target: target), timeout: timeout, incremental: incremental, resetCursor: resetCursor)

case "hrv":
    let timeout = takeTimeout(default: 40) // silent re-auth + a file download (RRI file, shared with stress)
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("hrv needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .hrv(target: target), timeout: timeout)

case "spo2":
    let timeout = takeTimeout(default: 35) // silent re-auth + scanning all sample frames
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("spo2 needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .spo2(target: target), timeout: timeout, incremental: incremental, resetCursor: resetCursor)

case "skintemp":
    let timeout = takeTimeout(default: 30) // silent re-auth + a P2P DataDictionarySync walk
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("skintemp needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .skintemp(target: target), timeout: timeout, incremental: incremental, resetCursor: resetCursor)

case "steps":
    let timeout = takeTimeout(default: 25) // silent re-auth + one FitnessTotals round-trip
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("steps needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .steps(target: target), timeout: timeout)

case "sleep":
    let timeout = takeTimeout(default: 40) // silent re-auth + a small file download
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("sleep needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .sleep(target: target), timeout: timeout)

case "stress":
    let timeout = takeTimeout(default: 40) // silent re-auth + a file download
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("stress needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .stress(target: target), timeout: timeout)

case "monitor":
    let timeout = takeTimeout(default: 180) // silent re-auth + connect-time init, then idle long enough to take a reading
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("monitor needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .monitor(target: target), timeout: timeout)

case "settime":
    let timeout = takeTimeout(default: 25) // silent re-auth + two quick SetTime/SetTimeZone round-trips
    guard let target = args.first(where: { !$0.hasPrefix("--") }) else {
        log("settime needs a peripheral id or name substring.\n"); usage()
    }
    scanner = BLEScanner(mode: .settime(target: target), timeout: timeout)

case "selftest":
    runSelfTest() // exits

case "-h", "--help", "help":
    usage()

default:
    log("Unknown command: \(command)\n")
    usage()
}

scanner.start()

// Pump the main run loop so CoreBluetooth's bluetoothd connection completes and
// delegate callbacks fire. The process exits via exit() from a delegate callback
// or the background watchdog.
RunLoop.main.run()
