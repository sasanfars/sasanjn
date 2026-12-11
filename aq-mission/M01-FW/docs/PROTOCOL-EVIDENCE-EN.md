# TD-8817 V7/V7.1 — USB Networking Protocol Evidence

Mission: **AQ-INFRA-USB-FIRMWARE-M01**
Scope: static, offline, read-only analysis. No firmware was flashed, patched or
executed; no host security setting was changed. Originals in `google_drive/`
are byte-identical to the Drive copies.

All addresses below are **reproducible from the original ZIPs** using the tools
in `tools/`. "Verified" means an instruction or byte range in the image shows
it. "Unresolved" means it does not.

---

## 1. Verdict

The modem speaks **standard Microsoft RNDIS over CDC-ACM**, implemented in
firmware at the message level — not ECM/NCM, not a proprietary protocol.

The verdict does **not** rest on strings or USB descriptors. It rests on live
code that:

1. byte-swaps the RNDIS header from the wire (LE) into MIPS (BE) and dispatches
   on `MESSAGE_TYPE`;
2. answers INITIALIZE with a 52-byte `INITIALIZE_CMPLT` whose only non-trivial
   parameter is `0x4000` (§5);
3. advertises a 22-entry supported-OID list that is a superset of the OIDs a
   Windows RNDIS host must have; and
4. implements SET for `CURRENT_PACKET_FILTER`, `MULTICAST_LIST` and `0x0001021B`.

There is **one significant deviation** and it matters operationally (§6).

---

## 2. Container and image map

All three archives are monolithic MIPS32 big-endian `ras` containers: no
filesystem, no Linux, no bootloader. Sections are `SIG\x04` framed with the
`LZMA` stream at `hdr+0x33`.

| section | 110826 | 120509 | 130217 |
|---|---|---|---|
| `HTTP_TC V 0.05` | 66 696 | 66 696 | 66 696 |
| `FDATA` | 209 072 | 219 616 | 237 312 |
| `ADSL ATU-R` | 3 896 084 | 4 073 728 | 4 121 356 |

RNDIS lives in the **ADSL ATU-R** image. Link base `0x80020000`, i.e.
`vaddr = file_offset + 0x80020000`.

Every build sets `$gp` in its entry prologue at **file offset `0x40`**
(`lui $gp,hi` / `addiu $gp,$gp,lo`):

| build | `$gp` | OID array | array's `$gp` displacement |
|---|---|---|---|
| 110826 | `0x803D9640` | `0x803D7124` | `-0x251c` |
| 120509 | `0x804036F0` | `0x80402710` | `-0xfe0` |
| 130217 | `0x8040F050` | `0x8040E11C` | `-0xf34` |

> This was the single biggest methodological trap. The image is compiled `-G`,
> so most RNDIS data is `$gp`-relative (`addiu $t9,$gp,-0xf34`,
> `lw $v1,-0x1b60($gp)`, `sw $v1,0x4908($gp)`). A `lui`+`addiu`-only cross
> reference scanner cannot see those accesses and reports **zero** references
> for the OID array, the OID name table and the message templates. It is also
> wrong to assume the displacement `-0xf34` carries across versions — it does
> not. `tools/gp_xref.py` derives `$gp` per build and resolves correctly.

---

## 3. USB descriptors — byte-identical in all three builds

Recovered by sequential walk from the device descriptor
(`tools/cross_version.py`), and independently corroborated by the R4 host
snapshot.

**Device descriptor** (130217 @ file `0x3ED3B0`):

| field | value |
|---|---|
| `bcdUSB` | `0x0200` |
| `bDeviceClass/SubClass/Protocol` | `0x02` / `0x00` / `0x00` (CDC) |
| `bMaxPacketSize0` | 64 |
| `idVendor` / `idProduct` | **`0x12A7` / `0x3160`** |
| `bcdDevice` | `0x0220` |

**Configuration** @ `0x3ED3DC`: `wTotalLength 67`, 2 interfaces,
`bConfigurationValue 1`, `bmAttributes 0xC0`, **`bMaxPower` 100 mA**.

**Interface 0** @ `0x3ED3E5`: class `0x02` comm, subclass `0x02` ACM,
**protocol `0xFF` (vendor)**.

| CDC functional descriptor | bytes | meaning |
|---|---|---|
| Header (subtype `0x00`) | `05 24 00 10 01` | `bcdCDC = 0x0110` |
| Call Management (`0x01`) | `05 24 01 00 00` | no data interface, no call mgmt |
| ACM (`0x02`) | `04 24 02 00` | `bmCapabilities = 0` |
| Union (`0x06`) | `05 24 06 00 01` | master IF0 → slave IF1 |

**Interface 1** @ `0x3ED408`: class `0x0A` (CDC-Data), 2 endpoints.

| endpoint | direction | type | `wMaxPacketSize` | interval |
|---|---|---|---|---|
| `0x83` | IN | interrupt (`0x03`) | 16 | 9 |
| `0x81` | IN | bulk (`0x02`) | 512 | — |
| `0x02` | OUT | bulk (`0x02`) | 512 | — |

This is the canonical Microsoft RNDIS-over-CDC-ACM layout.

**Host corroboration (R4 evidence, not inference).** The R4
`host-readonly.json` captured on the real machine:

```
USB\VID_12A7&PID_3160&REV_0220
USB\Class_02&SubClass_02&Prot_FF
```

Those IDs are exactly the four values above. Whatever else was uncertain, the
device the host enumerated **is** this descriptor set.

---

## 4. RNDIS message dispatch — verified from code

`standardCDCRequest` @ `0x80239660` null-checks `DeviceRequest_p` and
`usbAdaptr_p`, then branches on `req[0] & 7`:

- `0` → CDC request path (SEND_ENCAPSULATED_COMMAND etc.)
- `1` → RNDIS message path ↓
- `2` → third path

The message dispatcher is at `0x8023a038` (130217). It calls the byte-swap
helper `0x80239354`, which reassembles a 32-bit **little-endian** wire value
into a register from bytes at `sp+4..sp+7` — i.e. the firmware treats the
`MESSAGE_TYPE` field as little-endian, as RNDIS specifies.

The dispatch is a subtract chain, not a jump table:

```
t = msg_type
t -= 1                  ; sltiu t,5  guard
  t == 0 -> HALT
  t -= 2
  t == 0 -> QUERY
  t == 0 -> SET          ; (via second compare)
  t == 6 -> RESET
  t -= 0xf7
  t == 0 -> ETHOUSB (vendor)
  else   -> "Unknown RNDIS MSG Value"
```

Resolving that arithmetic gives these **wire values**:

| type | RNDIS message | handler |
|---|---|---|
| `0x02` | INITIALIZE | `0x802648c0` |
| `0x03` | HALT | `0x80264b58` |
| `0x04` | QUERY | `0x80264c00` |
| `0x05` | SET | `0x8026592c` |
| `0x06` | RESET | `0x80265e60` |
| `0x08` | KEEPALIVE | `0x80266014` |
| `0xFF` | **ETHOUSB (vendor)** | `0x80266a40` |

These match the handler log strings (`>>RNDIS NDIS_INITIALIZE MSG`,
`>>RNDIS NDIS_HALT MSG`, `>>RNDIS NDIS_QUERY MSG`, `>>RNDIS NDIS_SET MSG`,
`>>RNDIS RESET MSG`, `>>RNDIS KEEPALIVE MSG`, `RNDIS ETHOUSB MSG`) and the
RNDIS specification's numbering.

> An earlier reading in this mission recorded the dispatch as "types 1..9".
> That was an arithmetic slip on the subtract chain. The values above are the
> ones the code actually compares, and they coincide with the spec.

**Cross-version:** the 52-instruction dispatcher is **structurally identical**
in all three builds once `$gp` displacements and string addresses are
normalised. There is no version-dependent dispatch behaviour.

---

## 5. INITIALIZE reply — verified length and one `0x4000` constant

The INITIALIZE handler `0x802648c0` stages an 11-word body on the stack, then
copies it to the static reply buffer at `$gp+0x4904`. Every staged word is
written and then immediately byte-swapped in place through the helper at
`0x80239398`, which is how the firmware converts its big-endian internal values
to the little-endian wire order RNDIS requires.

Verified writes, in memory order (base `sp+0x0C`, 11 words = 44 bytes):

| stack offset | value | stage site |
|---|---|---|
| `sp+0x0C` | request id (from request) | `0x24494C` |
| `sp+0x10` | `0` | `0x244968` |
| `sp+0x14` | `1` | `0x244978` |
| `sp+0x18` | `0` | `0x244998` |
| `sp+0x1C` | `1` | `0x2449A8` |
| `sp+0x20` | `0` | `0x2449C8` |
| `sp+0x24` | `1` | `0x2449D8` |
| `sp+0x28` | **`0x4000`** | `0x2449F0` |
| `sp+0x2C` | `0` | `0x244A08` |
| `sp+0x30` | `0` | `0x244A20` |
| `sp+0x34` | `0` | `0x244A40` |

The reply header is staged separately: `0x80000002` (`INITIALIZE_CMPLT`) is
written to `$gp+0x4904` and the length **`0x34` = 52** to `$gp+0x4908`
(`0x244A54`, `0x244A64`). 8 bytes of header + 44 bytes of body = 52, so the
copy and the declared length agree.

**What is certain here:** the completion is `INITIALIZE_CMPLT`, its
`MESSAGE_LENGTH` is 52, and the body is mostly zeros with exactly one `0x4000`
constant.

**What is not certain:** the precise RNDIS field name for each of the eleven
words. Mapping the body as
`Status, MajorVersion, MinorVersion, DeviceMaxConnection, Medium,
MaxPacketsPerMessage, MaxTransferSize, PacketAlignmentFactor, AFListOffset,
AFListSize` gives `0, 1, 0, 1, 0, 1, 0x4000, 0, 0, 0` — which puts `0x4000` at
`MaxTransferSize` and reads the version as 1.0, but it also yields
`DeviceMaxConnection = 1` and `MaxPacketsPerMessage = 1`, and that attribution
is **not** independently confirmed. It is recorded as unresolved rather than
presented as fact.

The operationally useful conclusion does not depend on that mapping: the device
declares a **52-byte** `INITIALIZE_CMPLT` carrying `0x4000` as its only
non-trivial parameter, and a host that sizes its transfer limit from `0x4000`
will be right.

## 6. Supported OIDs — 22 entries, identical in all three builds

Array at `0x8040E11C` (130217), NUL-terminated. The QUERY handler iterates it
with `sltiu $s1,0x16` — **0x16 = 22**, so the count is confirmed in code as
well as by the terminator.

| # | OID | name | R5 baseline |
|---|---|---|---|
| 0 | `0x00010101` | GEN_SUPPORTED_LIST | yes |
| 1 | `0x00010102` | GEN_HARDWARE_STATUS | yes |
| 2 | `0x00010103` | GEN_MEDIA_SUPPORTED | yes |
| 3 | `0x00010104` | GEN_MEDIA_IN_USE | yes |
| 4 | `0x00010106` | GEN_MAXIMUM_FRAME_SIZE | yes |
| 5 | `0x00010107` | GEN_LINK_SPEED | yes |
| 6 | `0x0001010A` | GEN_TRANSMIT_BLOCK_SIZE | **no** |
| 7 | `0x0001010B` | GEN_RECEIVE_BLOCK_SIZE | **no** |
| 8 | `0x0001010D` | GEN_VENDOR_DESCRIPTION | **no** |
| 9 | `0x0001010E` | GEN_CURRENT_PACKET_FILTER | yes |
| 10 | `0x00010114` | GEN_MEDIA_CONNECT_STATUS | yes |
| 11 | `0x00020103` | vendor / OEM | no |
| 12 | `0x00020104` | vendor / OEM | no |
| 13 | `0x00020105` | vendor / OEM | no |
| 14 | `0x01010101` | 802_3_PERMANENT_ADDRESS | yes |
| 15 | `0x01010102` | 802_3_CURRENT_ADDRESS | yes |
| 16 | `0x01010103` | 802_3_MULTICAST_LIST | yes |
| 17 | `0x01010104` | 802_3_MAXIMUM_LIST_SIZE | yes |
| 18 | `0x01020101` | vendor / OEM | no |
| 19 | `0x01020102` | vendor / OEM | no |
| 20 | `0x01020103` | vendor / OEM | no |
| 21 | `0x0001021B` | vendor / OEM | no |

### 6.1 Two naming corrections

The firmware carries 15 `RNDIS_OID_*` log strings. They resolve two values that
are commonly quoted differently:

- `0x0001010D` is **`OID_GEN_VENDOR_DESCRIPTION`**, not "transmit queue length".
- `0x01010103` is **`OID_802_3_MULTICAST_LIST`** and `0x01010104` is
  **`OID_802_3_MAXIMUM_LIST_SIZE`**.

The second pair is independently confirmed by the SET handler arithmetic (§7):
having subtracted `0x0001010E`, the code adds `0x10D` and lands on a branch that
copies caller data into a list — a settable list, not a scalar maximum.

### 6.2 The seven vendor OIDs are list-only

`0x00020103`, `0x00020104`, `0x00020105`, `0x01020101`, `0x01020102`,
`0x01020103`, `0x0001021B` appear **only inside the supported-list array**.

There is no `$gp` reference to any of them, no comparison chain in QUERY or SET,
and no backing data structure. Searching the whole image finds each value at
exactly one or two data offsets — the array entry, plus one unrelated table in a
different section.

**Operationally:** a host that walks `OID_GEN_SUPPORTED_LIST` and then queries
these seven OIDs will not get a "not supported" failure. They fall through the
QUERY dispatch chain to the default path at `0x80265754`, which builds a
`QUERY_CMPLT` (`0x80000004`) with a 4-byte zero payload reporting **SUCCESS**.
A host must therefore not treat "success" on a vendor OID as meaningful data —
and must not depend on these OIDs for anything.

---

## 7. SET handler

`0x8026592c`. Dispatch chain:

```
t = oid - 0x0001010E
  t == 0     -> CURRENT_PACKET_FILTER
  t -= 0x0000010D
  t == 0     -> 0x01010103 = 802_3_MULTICAST_LIST
  t -= 0x00FFFEE8
  t == 0     -> 0x0001021B
  else       -> default
```

`0x00FFFEE8` is the two's-complement gap `0x01010103 → 0x0001021B`, which is
how the compiler folds a sparse OID range. The `0x0001021B` handler at
`0x80265b28` first reads and byte-swaps the request's offsets, then copies a
4-word region out of the request buffer — i.e. it consumes a caller-supplied
pointer/length structure.

Only three OIDs are settable. Everything else is query-only or unsupported.

---

## 8. Vendor control requests

`standardCDCRequest` routes on `req[0] & 7`. Type `2` is a third path distinct
from the CDC request path and the RNDIS message path; its concrete use is
**unresolved** — the trace strings in that region are `Adsl2OvhdOther.c`
diagnostics, not RNDIS control requests. This is recorded as unresolved rather
than guessed.

The CDC class requests that *are* reachable are named by strings:
`SEND_ENCAPSULATED_COMMAND`, `Set Feature`, `Interface Recipient`, and the
standard ACM set-line-coding / set-control-line-state family implied by the
ACM functional descriptor. Their exact `bRequest` numbering was not pinned
instruction-by-instruction and is left unresolved.

---

## 9. Frame / packet layer

A prepared template buffer at `0x3ECE80` contains, in order:

- `88 63` — PPPoE **Discovery** ethertype
- `88 63 / 11 09` — PPPoE session-tag frame
- `08 06` — ARP request (`00:aa:bb:01:23:45` asking for the gateway)
- `08 00 45 …` — an IPv4/ICMP echo frame
- `aa aa 03 00 80 c2 …` — IEEE 802.3 **SNAP** encapsulation
- and at `0x3ECE9C`: `00 01 01 01` — an `OID_GEN_SUPPORTED_LIST` value

The presence of real PPPoE and SNAP frames alongside an RNDIS OID constant in
one template region is direct evidence that the RNDIS layer carries genuine
802.3 frames and that its medium is Ethernet, not a raw PPP stream.

A second OID-bearing structure at `0x3ED636` (`00 01 01 01 01 01 01 01 …`,
repeated `0x01` bytes) looks like a pre-built supported-list payload buffer.

---

## 10. Cross-version comparison

| property | 110826 | 120509 | 130217 |
|---|---|---|---|
| USB descriptors | identical | identical | identical |
| VID / PID / bcdDevice | `12A7`/`3160`/`0220` | same | same |
| endpoints | `0x83`, `0x81`, `0x02` | same | same |
| supported OIDs | 22, same order | 22, same order | 22, same order |
| dispatcher (52 insns) | identical shape | identical shape | identical shape |
| message types | 2,3,4,5,6,8,FF | same | same |
| `0x4000` constant in INITIALIZE reply | yes | yes | yes |
| INIT handler vaddr | `0x80247810` | `0x802619b4` | `0x802649ec` |
| INIT reply length `0x34` at | `+0x78` from above | `+0x78` | `+0x78` |
| `$gp` | `0x803D9640` | `0x804036F0` | `0x8040F050` |
| OID array displacement | `-0x251c` | `-0xfe0` | `-0xf34` |
| `RNDIS` string count | 41 | 41 | 41 |

The INIT handler sits at a different address in each build, but the offset
between its `0x4000` immediate and its `0x34` length immediate is `0x78` in all
three — the same instructions, relocated. Combined with the identical
descriptors and identical OID array, this is a rebuilt-but-unchanged protocol
implementation.

**No version-dependent protocol behaviour was found.** The only differences are
link addresses and data layout, which is what you get from recompiling the same
source with shifted section sizes. A host implementation validated against one
build is valid against all three.

---

## 11. Compatibility assessment against the R5 implementation

R5 (`aq-mission/M01-R5`, `rndis/protocol.py`) was built on a spec-derived
model. Against this firmware:

### Correct, confirmed by the image

- Message types: `INITIALIZE_MSG 2`, `HALT_MSG 3`, `QUERY_MSG 4`, `SET_MSG 5`,
  `RESET_MSG 6`, `KEEPALIVE_MSG 8`, `PACKET_MSG 1`. ✅
- Completion types `0x80000002/4/5/6/8`. ✅
- `INITIALIZE_CMPLT` `MESSAGE_LENGTH = 0x34` = 52. ✅  (The individual field
  *order* inside the body is **not** confirmed — see §5.)
- `encode_initialize` default `max_transfer_size = 0x4000` — **exactly** the
  `0x4000` constant the firmware places in its INITIALIZE reply. ✅
- `QUERY_CMPLT_MIN_LEN = 0x1C` (28) — the CMPLT header plus status plus one
  information word. ✅
- `HEADER_LEN = 0xC`, `PACKET_HDR_LEN = 0x30`. ✅
- Medium 802.3 = 0. ✅ (the firmware carries 802.3/PPPoE/SNAP frames in its
  own template buffer, §9)
- `encode_query`/`encode_set` `InformationBufferOffset` = `round_up(28,2)` = 28
  with an empty buffer. ✅

### Must be corrected

1. **`OID_802_3_MAXIMUM_LIST_SIZE` and `OID_802_3_MULTICAST_LIST` are swapped.**
   R5 has `MAXIMUM_LIST_SIZE = 0x01010103` and `MULTICAST_LIST = 0x01010104`.
   The firmware's own strings say `0x01010103` = **MULTICAST_LIST** and
   `0x01010104` = **MAXIMUM_LIST_SIZE**, and the SET chain independently
   confirms `0x01010103` is the settable list. Consequence: R5 would send the
   multicast MAC list to the scalar-maximum OID. Fix both constants.

2. **Do not require `OID_GEN_MAXIMUM_TOTAL_SIZE` (`0x00010111`).**
   It is absent from the supported list. The QUERY handler *does* have a branch
   for it, so it will answer, but a host that pre-validates the OID against
   `OID_GEN_SUPPORTED_LIST` will not find it. Treat it as optional. Same for
   `OID_GEN_MAC_OPTIONS` (`0x00010113`): a string exists but it is not in the
   supported array.

3. **`OID_GEN_PHYSICAL_MEDIUM` (`0x00010202`) is not advertised.** R5 lists it;
   the firmware neither lists it nor has a branch for it. Drop any dependency.

4. **The seven vendor OIDs return SUCCESS with a zero payload.** Do not read
   their contents as data, and do not use a non-zero status as a
   device-detection signal.

5. **`OID_GEN_CURRENT_PACKET_FILTER` is one of only three settable OIDs.**
   Confirm R5 only ever issues SET for `CURRENT_PACKET_FILTER`,
   `MULTICAST_LIST` and `0x0001021B`; SETs to anything else will silently
   fall through.

6. **Keepalive:** type `8` is handled. R5's `KEEPALIVE_CMPLT 0x80000008` is
   right. But the firmware's keepalive timer state is opaque from static
   analysis — R5 should tolerate keepalive timeouts rather than treat them as
   fatal, and should not assume a specific keepalive interval.

7. **Unknown message types return `$a0 = 1`,** not a status word in a
   completion. R5 should not wait for a completion on an unrecognised type.

### Unresolved, and left unresolved

- The exact `bRequest` values and `wValue`/`wIndex` encodings for the CDC
  vendor control requests.
- The semantics of the third `req[0] & 7 == 2` path.
- The `0x0001021B` payload structure (only its copy loop was recovered).
- Whether `0xFF` ETHOUSB requires host participation for normal data flow. It
  is dispatched, has a counter at `+0x14`, and only increments that counter when
  the inner message type equals `6` — but its role is not established.

---

## 12. Method notes and reproducibility

Tools (`tools/`):

| tool | role |
|---|---|
| `unpack_ras.py` | `ras` container → sections |
| `parse_usb_descriptors.py` | descriptor walk |
| `disasm_range.py` | capstone MIPS32-BE over a file range |
| `gp_xref.py` | **`$gp` derivation + OID array decode** |
| `mips_xref.py` | `%hi/%lo` resolver with correct carry |
| `find_string_xrefs.py` | older scanner — superseded by `gp_xref.py` |
| `cross_version.py` | all three builds → `evidence/cross-version.json` |

Two scanner bugs found and fixed in this mission, both of which had produced
false negatives:

1. **Missing relocation carry.** `hi` must be `(addr+0x8000)>>16`, not
   `addr>>16`. Half of all data addresses were unreachable.
2. **`$gp`-relative addressing ignored entirely.** See §2.

Also corrected: handler addresses are `vaddr - 0x80020000`, so
`0x80264c00` is file offset **`0x244c00`**, not `0x264c00`. An earlier
disassembly in this mission used the wrong offset and described the wrong code.

`extract/` is untracked by design (regenerated deterministically from the
original archives); `evidence/cross-version.json` holds the machine-readable
results.
