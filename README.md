# CVE-PENDING: Out-of-bounds write in WowWee CHiP robot dog BLE firmware (V03)

**Vendor**: WowWee Group Limited (Hong Kong)
**Product**: CHiP — smart robot dog
**Component**: on-device (MCU) firmware image `app_fw.bin`, distributed inside
the official Android companion app `com.wowwee.chip` (v1.0.23, last public
release; app and vendor support portal are discontinued)
**Firmware SHA-256**: `dac5539cb85b5c757b2b597b470b9112a7903034c50c206f2fbb3412c22eb161`
**Vulnerability class**: CWE-787 / CWE-120 — Out-of-bounds write (memory corruption)
**Attack vector**: Bluetooth Low Energy, adjacent (~10–30 m), unauthenticated
**CVSS 3.1**: `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 8.1 (High)
**Status**: Vendor notified (media/press inbox, 2026-12-15 — no security contact
published; support portal `support.wowwee.com` discontinued). CVE requested via
VulDB (CNA) — CVE ID pending.
**Reporter**: <YOUR NAME / HANDLE>

## Summary
Two out-of-bounds write issues exist in the CHiP robot dog MCU firmware:

1. **~4 GB memcpy via length underflow** — the BLE GATT write handler performs
   `memcpy(dst, src, len - 1028)` where `len` is the ATT write value length
   (uint16). For write lengths 0–3 the 32-bit subtraction underflows, yielding
   a copy length near 4 GB (~0xFFFFFFFC) over the whole RAM map. The write
   permission on the affected characteristic is OPEN (no pairing).
2. **Stack overflow in the printf-style formatter** — the integer-to-string
   conversion writes digits + sign + NUL (up to 12 bytes) into a 4-byte stack
   temporary; any conversion of a value ≥ 1000 overflows the temporary into
   the saved-register area of the frame.

## Proof of concept
Instruction-accurate emulation (Unicorn 2.1.4, Cortex-M Thumb) of the exact
production image:

### Issue 1 (memcpy underflow)
- Image mapped at 0x1C000; RAM 0x20000000–0x20080000; handler invoked at
  0x20FC0 with a synthesized BLE_GATTS_EVT_WRITE (len = 2).
- Captured sink: `memcpy(dst, src, n = 0xFFFFFBFC)`.
- Out-of-bounds writes recorded immediately past the destination (limited
  only by the 512-byte observation window — the logical copy is ~4 GB).
- Excerpt (`item_0181_run.json`):
  `sink_args: [0x200058a8, 0x20008004, 0xfffffbfc]`

### Issue 2 (formatter stack overflow)
- Formatter at 0x214B2 invoked with format `"%u\0"` and value 1234567.
- Out-of-bounds stack writes at 0x2003FFE0–0x2003FFE3 (bytes '5' '6' '7' 0x00)
  land in the saved-register area of the frame.
- Excerpt (`raw_new_31_run.json`):
  `oob_writes: [0x2003ffe0,1,0x35], [0x2003ffe1,1,0x36], [0x2003ffe2,1,0x37], [0x2003ffe3,1,0x00]`

Full run/config JSON artifacts: see `evidence/` in the disclosure package.

## Impact
Bluetooth-adjacent memory corruption in an unpatched consumer robot: at
minimum persistent device crash/instability; the Issue 1 copy range covers
the entire SRAM map (including saved contexts and heap), and Issue 2
corrupts saved registers — a credible path to deeper control-flow impact.

## Timeline
| Date | Event |
|---|---|
| 2026-12-15 | Vendor notified via `press@wowwee.com` (only published WowWee address; product security portal `support.wowwee.com` is discontinued) |
| 2026-12-15 | Public advisory + VulDB submission (CVE requested via VulDB CNA) |

No firmware update was ever published for this product after the companion
app was delisted (2021-03).

## Note
This advisory describes memory corruption in a discontinued consumer product.
It is published for user-safety awareness (decommission guidance) and
research record. No firmware images are released.
