# watchd

Direct macOS ↔ **Huawei Watch D** client — a from-scratch effort to pair with and
read data from the watch without the Huawei Health app, in the spirit of
[Gadgetbridge](https://gadgetbridge.org).

It began as a BLE explorer and now goes the whole way: it walks the Huawei Link
Protocol handshake, completes HiChain3 pairing, reconnects silently with the
stored key, and reads nine kinds of health data off the watch — heart rate,
blood oxygen, blood pressure, HRV, skin temperature, steps, sleep, stress, and
battery — all without the Huawei Health app or a Huawei account.

## Transport and auth (confirmed against the device)

The Watch D speaks the Huawei Link Protocol over a **BLE GATT** sync channel:
service `0xFE86`, write `0xFE01` (write-without-response), notify `0xFE02`.
`LinkParams` (clear text, pre-bond) reports **`deviceSupportType = 0x04`**, which
in Gadgetbridge's scheme means **HiChain3** — a **PIN-based ISO PAKE** that,
importantly, needs **no Huawei account and no cloud**. Its key material is the
on-watch PIN plus a locally generated client id and a static group constant, so
macOS hiding the Bluetooth MAC does not block us. First pairing requires a
physical confirm on the watch; reconnects reuse a stored key.
See project memory for the full protocol landscape and plan.

## Build

```sh
swift build
```

Requires the Swift toolchain (Command Line Tools is enough). No external
dependencies, so it builds offline.

## Use

> **Run it from a real Terminal/iTerm window, not a headless/automation context.**
> The first run triggers a macOS Bluetooth permission prompt (TCC), attributed to
> your terminal app. Allow it (or pre-enable your terminal under **System Settings
> → Privacy & Security → Bluetooth**), then re-run.
>
> The binary embeds an `Info.plist` with `NSBluetoothAlwaysUsageDescription`
> (see `Info.plist` + the linker flags in `Package.swift`). CoreBluetooth
> **requires** that string: without it macOS blocks Bluetooth and the central
> manager hangs silently in the `.unknown` state with no prompt and no output.
> Because the build is ad-hoc signed, a rebuild can change the signature and make
> macOS prompt again — that's expected.

```sh
# List nearby peripherals that look like Huawei devices (marked ★):
.build/debug/watchd scan

# List everything advertising nearby:
.build/debug/watchd scan --all

# Connect to the watch and dump its full GATT service/characteristic tree:
.build/debug/watchd connect "WATCH D"              # match by advertised name
.build/debug/watchd connect <id-from-scan>         # match by CoreBluetooth id

# Run the clear-text LinkParams handshake (no auth): reveals deviceSupportType
# (the auth path), auth version, server nonce, and reads device-info strings:
.build/debug/watchd linkparams "WATCH D"

# Run LinkParams then SecurityNegotiation: confirms the negotiated authType
# (HiChain3 vs HiChainLite) before the real pairing handshake:
.build/debug/watchd secneg "WATCH D"

# Fetch + decrypt the HiChain PIN (reuses a static secret, no session key):
.build/debug/watchd pincode "WATCH D"

# Full HiChain3 pairing. CONFIRM/ACCEPT the prompt on the watch when it appears.
# On success the long-term key is saved to ~/.watchd/secretkey:
.build/debug/watchd pair "WATCH D"

# Each mode self-terminates after a timeout (scan 15s, connect 25s, pair 90s):
.build/debug/watchd scan --timeout 30
```

### Reading data

Once paired, every data command silently reconnects with the stored key (HiChain
operationCode 2 — no PIN, no on-watch confirm), reads one kind of data, prints
it, and exits. They all take a peripheral id or advertised-name substring, and an
optional `--timeout <s>`:

```sh
.build/debug/watchd battery  "WATCH D"   # battery level
.build/debug/watchd hr       "WATCH D"   # latest recorded heart rate
.build/debug/watchd spo2     "WATCH D"   # recorded blood-oxygen (SpO2) history
.build/debug/watchd bp       "WATCH D"   # recorded blood-pressure history
.build/debug/watchd skintemp "WATCH D"   # recorded skin-temperature history
.build/debug/watchd steps    "WATCH D"   # today's steps / calories / distance
.build/debug/watchd sleep    "WATCH D"   # last night's sleep sessions
.build/debug/watchd stress   "WATCH D"   # recorded stress readings (score + level)
.build/debug/watchd hrv      "WATCH D"   # heart-rate variability (RMSSD + resting HR)
```

These ride three transports, all over the authenticated AES-GCM envelope:

- **FitnessData (service `0x07`)** — battery, heart rate, SpO2, and step/calorie/
  distance totals, read back from the watch's recorded samples.
- **P2P DataDictionarySync (service `0x34`)** — blood pressure and skin
  temperature, pulled as class-based history records.
- **File download (service `0x2c`)** — sleep (`sleep_state.bin`), and stress +
  HRV (both from `rrisqi_data.bin`, the R-R-interval file).

> **Note on the bond:** opening the official Huawei Health app re-pairs the watch
> and evicts watchd's stored key, so the next data command fails to reconnect.
> Re-run `watchd pair` to recover, and keep the paired phone's Bluetooth off while
> using watchd.

### Getting the watch to advertise

A Huawei watch that is actively connected to a phone generally will **not**
advertise a connectable sync service. Before scanning: turn Bluetooth off on the
paired phone (or forget the watch there), and wake the watch screen.

## What to look for in the output

- A service UUID in the **`0xFE00`–`0xFEFF`** range.
- Within it, a **write-without-response** characteristic and a **notify**
  characteristic (the `fe01`/`fe02` style pair). That's the sync channel the
  pairing handshake runs over.
- The advertised **manufacturer data** (company id `0x027D` = Huawei).

Note: CoreBluetooth reports a per-Mac **random UUID**, not the watch's Bluetooth
MAC — but HiChain3 does not use the MAC, so this does not block pairing. Our
stable client id is generated once and stored at `~/.watchd/androidid`.

## Project layout

```
Sources/watchd/
  main.swift          CLI entry + argument parsing
  BLEScanner.swift    CoreBluetooth central: scan, GATT dump, and the handshake chain
  HuaweiFrame.swift   Link Protocol framing (0x5A/len/TLV/CRC-16), VarInt, slicing
  HuaweiCrypto.swift  AES-CBC (CommonCrypto) + SHA256/HMAC/HKDF/AES-GCM (CryptoKit)
  HiChain.swift       HiChain3 PAKE engine (two chained 4-step ISO operations, JSON)
  Identity.swift      persistent client androidId + long-term key (~/.watchd/)
  HuaweiUUIDs.swift   known/suspected Huawei UUIDs, used only to annotate output
```

## Status / next steps

- [x] BLE scanner + GATT dump (this tool)
- [x] Confirm Watch D transport is BLE and locate the sync service/characteristics
      (service `0xFE86`, write `0xFE01`, notify `0xFE02`)
- [x] Framing layer: `0x5A` magic / length / TLV / CRC-16/XMODEM (`HuaweiFrame.swift`)
- [x] LinkParams exchange (`watchd linkparams`) — `deviceSupportType = 0x04` → HiChain3
- [x] SecurityNegotiation (`watchd secneg`) — confirms the negotiated `authType`
- [x] GetPincode (`watchd pincode`) — PIN arrives AES-CBC-encrypted under a static
      secret (`DIGEST_SECRET_v1`); decrypted locally (`HuaweiCrypto.swift`)
- [x] HiChain3 PAKE (`watchd pair`) — two chained 4-step ISO operations, JSON payloads,
      HMAC-SHA256 / HKDF-SHA256 / AES-GCM, packet slicing (`HiChain.swift`).
      Offline-verified end to end; needs a live watch + on-watch confirm to complete.
- [x] Persist the long-term key to `~/.watchd/secretkey`
- [x] Silent reconnect (`watchd reconnect`) — HiChain operationCode 2 with the stored
      key, no PIN, no on-watch confirm. Ratchets: the key is re-derived and re-saved
      each time (both sides stay in sync).
- [x] Post-auth: encrypted-payload envelope (`0x7C/0x7D/0x7E`) over the proven channel
- [x] Data reads — all verified live against the watch:
  - [x] `battery`, `hr`, `spo2` — FitnessData (`0x07`) recorded samples
  - [x] `steps` — FitnessData activity totals (steps / calories / distance)
  - [x] `bp`, `skintemp` — P2P DataDictionarySync (`0x34`) class history
  - [x] `sleep` — `sleep_state.bin` file download (service `0x2c`)
  - [x] `stress`, `hrv` — `rrisqi_data.bin` (RRI) file download (service `0x2c`)

Not implemented — no data on this unit: **ECG** (region-locked off; absent from the
watch menu) and **workouts** (device-measured, but only when you start a session;
none recorded). Both would reuse the existing `0x2c` download path if data existed.

## License

Licensed under the **Apache License, Version 2.0** — see [`LICENSE`](LICENSE).
Copyright 2026 Dmitriy Kargapolov.

## Acknowledgments & clean-room note

The Huawei Link Protocol facts used here — framing, TLV tags, the HiChain3
algorithm and the firmware-shipped digest constants — were learned from
[Gadgetbridge](https://gadgetbridge.org)'s public reverse-engineering and from a
capture of the official pairing. Gadgetbridge is **AGPL-3.0**, and translating its
code would make this a derivative work; this project therefore **re-derives the
protocol facts and writes its own implementation — no Gadgetbridge code is copied.**
Facts and interfaces are not themselves copyrightable, so this clean-room
reimplementation is distributed under Apache-2.0 rather than AGPL. Thanks to the
Gadgetbridge community for documenting the protocol.
