# Out-of-bounds write in WowWee CHiP robot dog BLE firmware (V03)

**Vendor**: WowWee Group Limited (Hong Kong)
**Product**: CHiP — smart robot dog
**Component**: on-device MCU firmware image `app_fw.bin`, distributed inside the
official Android companion app `com.wowwee.chip` (v1.0.23, last public release;
the app and the vendor support portal `support.wowwee.com` are discontinued)
**Firmware SHA-256**: `dac5539cb85b5c757b2b597b470b9112a7903034c50c206f2fbb3412c22eb161`
**Class**: CWE-787 / CWE-120 — Out-of-bounds write (memory corruption)
**Attack vector**: Bluetooth Low Energy, adjacent (~10–30 m), unauthenticated
**CVSS 3.1**: `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 8.1 (High)
**Status**: vendor notified (press@wowwee.com, 2026-12-15 — no product security
contact is published); CVE requested via VulDB CNA — pending
**Reporter**: [XueDugu](https://github.com/XueDugu)

## Vulnerability

In the DFU/OTA data-reassembly path of the BLE GATT handler (`sub_2EA04`),
the copy length for the reassembly sink is computed as an unsigned 32-bit
subtraction:

```
copy_len = (uint32)(chunk_len - 4 - 1028)      /* chunk_len: uint16 from the queued chunk */
```

`chunk_len` values 0–3 wrap this to ≈ 4.29 GB. No bound check exists on this
path; the subsequent copy (`sub_1C1A0`, sink at 0x2EE4C) writes the attacker
chunk bytes sequentially from the 1024-byte ring buffer at 0x200054A8 across
the **entire 512 KB SRAM** — overwriting all device state, including the
stack region — until the copy wraps/faults.

Confirmed against the production firmware image (tagged release 2024.2
lineage, `flapper`-independent build): for all four trigger chunk lengths
(0, 1, 2, 3) the sink is invoked with copy lengths
`0xFFFFFBFC–0xFFFFFBFF` (~4.29 GB) and out-of-bounds writes were reproduced
across the SRAM range **0x20003188–0x20040000**, including the stack region
(SP = 0x20040000) and the ring-buffer control structures at 0x200031CC.

An attacker within Bluetooth range (no pairing required) sends a crafted
DFU chunk with `chunk_len` ∈ {0,1,2,3}: the expected on-device behavior is
immediate, complete corruption of all SRAM state with attacker-controlled
bytes — deterministic denial of service until the next power cycle (flash
content is not modified).

## Entry point

The chunk arrives as a BLE write handled by the DFU reassembly service
(queue slot opcode 0x0301). The characteristic UUID/handle mapping was not
extracted; reachability over BLE is supported by data-flow analysis from the
GATT write dispatcher to the reassembly path.

## Proof of concept sketch

1. Connect to the device over BLE (no pairing).
2. Feed the DFU reassembly service a chunk whose 16-bit length field is 0–3.
3. The underflowed ~4.29 GB copy of attacker bytes sweeps the entire SRAM;
   the device fails immediately (HardFault/watchdog) and does not respond
   until power-cycled.

## Timeline

| Date | Event |
|---|---|
| 2026-12-15 | Vendor notified (press@wowwee.com — the only published address; support portal discontinued) |
| 2026-12-15 | Public advisory; CVE requested via VulDB CNA — ID pending |

No firmware update was ever published for this product after the companion
app was delisted (2021-03).

## Note
Published for user-safety awareness (decommission guidance) and research
record for a discontinued consumer product. No firmware images are released.
