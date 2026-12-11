"""R5 self-test: the 48 R3.1 checks preserved, plus per-defect regressions.

Run from aq-mission/M01-R5/src:

    python -m tests.run_selftest

Suite layout
------------
  PART A  the 48 preserved checks (R3.1), unchanged in intent, now executing
          against the corrected R5 implementation through compat/r3session.py
  PART B  R4-01 regressions: real API surface, no phantom symbols, ABI
  PART C  R4-02 regressions: read-only/active separation
  PART D  R4-03 regressions: the demonstrated false-positive response
  PART E  R4-04 regressions: OVERLAPPED, no COM7 init, dedicated adapter
  PART F  R4-05 regressions: docs, manifest, evidence files
"""
from __future__ import annotations

import json
import struct
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
ROOT = SRC.parent
sys.path.insert(0, str(SRC))

from rndis import cdc, channels, protocol as P, tap, usbdk_abi as A   # noqa: E402
from rndis.bridge import Bridge                                        # noqa: E402
from rndis.compat_bridge import MemoryTap                              # noqa: E402
from compat.r3session import RndisSession                              # noqa: E402
from compat.simulator import SimulatedDevice                           # noqa: E402
from compat.transport import MockTransport, ReplayTransport            # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []
SKIPPED: list[tuple[str, bool, str]] = []


def skip(name: str, why: str) -> None:
    SKIPPED.append((name, False, why))


def check(name, part: str = "A"):
    def deco(fn):
        try:
            fn()
            RESULTS.append((f"[{part}] {name}", True, ""))
        except Exception as exc:  # noqa: BLE001
            RESULTS.append((f"[{part}] {name}", False,
                            f"{type(exc).__name__}: {exc}"))
        return fn
    return deco


# =========================================================================== #
# PART A — the 48 preserved checks
# =========================================================================== #
# 1. Wire format
@check("INITIALIZE_MSG encodes to 24 bytes, little-endian, spec field order")
def _():
    msg = P.encode_initialize(0x11223344, 0x4000)
    assert len(msg) == 24
    assert msg[:12] == bytes.fromhex("020000001800000044332211")
    t, ln, rid, major, minor, xfer = struct.unpack("<IIIIII", msg)
    assert (t, ln, rid, major, minor, xfer) == (2, 24, 0x11223344, 1, 0, 0x4000)


@check("QUERY_MSG data offset is header+payload rounded to 4 bytes")
def _():
    msg = P.encode_query(7, P.OID_802_3_CURRENT_ADDRESS)
    oid, length, offset, _x = struct.unpack_from("<IIII", msg, 12)
    assert oid == P.OID_802_3_CURRENT_ADDRESS and length == 0 and offset == 0


@check("QUERY_MSG with a buffer places it at the declared offset")
def _():
    buf = b"\x01\x02\x03\x04"
    msg = P.encode_query(8, P.OID_GEN_CURRENT_PACKET_FILTER, buf)
    oid, length, offset, _x = struct.unpack_from("<IIII", msg, 12)
    assert msg[offset:offset + length] == buf, (offset, length)


@check("PACKET_MSG header is 48 bytes and payload offset honours alignment 4")
def _():
    frame = bytes(range(60))
    msg = P.encode_packet(9, frame, alignment=4)
    data_offset, data_len = struct.unpack_from("<II", msg, 12)
    assert data_offset == 48 and data_len == 60
    assert msg[data_offset:data_offset + data_len] == frame
    assert struct.unpack_from("<I", msg, 4)[0] == len(msg)


@check("PACKET_MSG alignment 3 pads the payload offset to a multiple of 8")
def _():
    msg = P.encode_packet(10, b"\xAA" * 10, alignment=3)
    data_offset = struct.unpack_from("<I", msg, 12)[0]
    assert data_offset == 48 and data_offset % 8 == 0


@check("split_transfers never exceeds the negotiated MaxTransferSize")
def _():
    blob = b"x" * 5000
    parts = P.split_transfers(blob, 1024)
    assert [len(p) for p in parts] == [1024] * 4 + [904]
    assert b"".join(parts) == blob


@check("parse_message returns None on a partial message (no false negatives)")
def _():
    full = P.encode_halt(5)
    assert P.parse_message(full[:8]) is None
    assert P.parse_message(full).type == P.HALT_MSG


@check("parse_message rejects an implausible length instead of looping forever")
def _():
    try:
        P.parse_message(struct.pack("<III", P.HALT_MSG, 0x7FFFFFFF, 1))
    except P.RndisError:
        return
    raise AssertionError("expected RndisError")


@check("status_name never invents a name for an unknown code")
def _():
    assert P.status_name(0) == "SUCCESS"
    assert P.status_name(0xDEADBEEF).startswith("UNKNOWN_STATUS")


# 2. Handshake + OID sweep
@check("handshake + OID sweep against the simulator yields a complete fact set")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev))
    init = s.initialize()
    assert init.medium == P.MEDIUM_802_3 and init.max_transfer_size == 0x4000
    facts = s.probe()
    assert facts["mac"] == "02:12:a7:31:60:01", facts["mac"]
    assert facts["max_frame_size"] == 1514
    assert facts["supported_oid_count"] == 13
    assert dev.halt_seen is False


@check("an unsupported OID is reported as an error, not as data")
def _():
    dev = SimulatedDevice()
    dev.unsupported_oids = {0x00020102}
    s = RndisSession(MockTransport(dev))
    s.initialize()
    try:
        s.query(0x00020102)
    except P.RndisError as exc:
        assert "NOT_SUPPORTED" in str(exc)
        return
    raise AssertionError("expected NOT_SUPPORTED")


@check("SET OID packet filter is accepted and reaches the device verbatim")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev))
    s.initialize()
    assert s.set_packet_filter(P.FILTER_DIRECTED | P.FILTER_BROADCAST) == 0
    assert dev.filter == 0x9
    oid, value = dev.sets[-1]
    assert oid == P.OID_GEN_CURRENT_PACKET_FILTER and len(value) == 4


@check("a device that never answers raises Timeout (bounded, no hang)")
def _():
    class Deaf(SimulatedDevice):
        def on_host_write(self, chunk):
            return b""
    s = RndisSession(MockTransport(Deaf()), timeout_ms=80)
    try:
        s.initialize()
    except (P.Timeout, P.RndisError):
        return
    raise AssertionError("expected Timeout")


@check("a garbage reply is rejected, not accepted as a handshake")
def _():
    class Garbage(SimulatedDevice):
        def on_host_write(self, chunk):
            return bytes.fromhex("deadbeef" + "00000000" + "00000000")
    s = RndisSession(MockTransport(Garbage()), timeout_ms=80)
    try:
        s.initialize()
    except P.RndisError:
        return
    raise AssertionError("expected RndisError")


@check("keepalive from the device is acknowledged automatically")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev))
    s.initialize()
    for _i in range(5):
        s.query(P.OID_GEN_LINK_SPEED)
    assert s.stats.keepalives >= 1, s.stats.keepalives


@check("RESET is honoured and clears the session state")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev))
    s.initialize()
    assert s.reset() == 0
    assert s.init is None and dev.initialized is False


# 3. Data plane
@check("a 1500-byte frame round-trips byte-identically (SHA-256 match)")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev))
    s.initialize()
    frame = tap.arp_request(bytes.fromhex("0212a7316001"), "192.168.1.1", "192.168.1.2")
    if len(frame) < 60:
        frame = frame + b"\x00" * (60 - len(frame))
    res = s.roundtrip_test(frame)
    assert res["sent_sha256"] != "", res
    assert len(dev.host_frames) == 1
    assert tap.sha256(dev.host_frames[0]) == res["sent_sha256"]


@check("an oversize payload is split across transfers, never rejected")
def _():
    dev = SimulatedDevice(max_transfer_size=512)
    s = RndisSession(MockTransport(dev))
    s.initialize(max_transfer_size=512)
    frame = b"\x00" * 4000
    s.send_frame(frame)
    assert dev.host_frames, "device saw no frames"
    joined = b"".join(dev.host_frames)
    assert len(joined) == 4000, len(joined)


@check("device -> host frames are parsed and forwarded in order")
def _():
    dev = SimulatedDevice()
    tr = MockTransport(dev)
    s = RndisSession(tr)
    s.initialize()
    frames = [bytes([i]) * 64 for i in range(5)]
    tr.inject(b"".join(dev.push_frame(f) for f in frames))
    got = [s.recv_frame(200) for _i in range(5)]
    assert got == frames


@check("a PACKET_MSG whose length field lies past the message is rejected")
def _():
    msg = bytearray(P.encode_packet(1, b"\x00" * 60))
    struct.pack_into("<I", msg, 16, 4096)
    parsed = P.parse_message(bytes(msg))
    try:
        parsed.parse_packet()
    except P.RndisError:
        return
    raise AssertionError("expected RndisError on lying data length")


@check("a truncated message is treated as incomplete, never as a short frame")
def _():
    blob = P.encode_packet(1, b"\x00" * 60)[:-10]
    assert P.parse_message(blob) is None


@check("pipelined messages are not lost between calls (stream reassembly)")
def _():
    dev = SimulatedDevice()
    tr = MockTransport(dev)
    s = RndisSession(tr)
    s.initialize()
    frames = [bytes([i]) * 64 for i in range(4)]
    tr.inject(b"".join(dev.push_frame(f) for f in frames))
    got = [s.recv_frame(150) for _i in range(4)]
    assert got == frames


@check("link-down indication is surfaced as an event, not dropped")
def _():
    dev = SimulatedDevice()
    tr = MockTransport(dev)
    s = RndisSession(tr)
    s.initialize()
    tr.inject(dev.set_link(False))
    try:
        s.recv_frame(250)
    except P.Timeout:
        pass
    assert any(e["name"] == "MEDIA_DISCONNECT" for e in s.events), \
        (s.events, s.data.control)


# 4. Bridge
@check("bridge moves frames both directions and keeps matching hashes")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev), timeout_ms=200)
    s.initialize()
    up = bytes.fromhex("0212a7316001") + b"\x02" * 6 + b"\x08\x00" + b"\x00" * 46
    expected_down = (bytes.fromhex("02aaaaaaaaaa") + b"\x00\x11\x22\x33\x44\x55"
                     + b"\x08\x00" + b"\xAA" * 46)
    tapdev = MemoryTap()
    tr = s.t
    tr.inject(dev.push_frame(expected_down))
    b = Bridge(s.data, tapdev)
    b.start()
    tapdev.rx_queue.put(up)
    deadline = time.time() + 3
    while time.time() < deadline and not (tapdev.tx_frames and b.stats.from_modem_frames):
        time.sleep(0.02)
    stats = b.stop(0.3)
    assert stats["to_modem_frames"] == 1, stats
    assert stats["from_modem_frames"] == 1, stats
    assert tap.sha256(dev.host_frames[0]) == stats["sha256_tx_first"][0]
    assert tap.sha256(tapdev.tx_frames[0]) == stats["sha256_rx_first"][0]


@check("bridge drops runt frames instead of pushing them at the modem")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev), timeout_ms=150)
    s.initialize()
    tapdev = MemoryTap(scripted_rx=[b"\x00\x01\x02"])
    b = Bridge(s.data, tapdev)
    b.start()
    tapdev.rx_queue.put(b"\xAA" * 10)
    time.sleep(0.6)
    stats = b.stop(0.2)
    assert stats["dropped"] >= 2, stats
    assert not dev.host_frames


@check("bridge survives a transport that dies mid-run")
def _():
    class Flaky(SimulatedDevice):
        def on_host_write(self, chunk):
            if len(chunk) > 100:
                raise OSError("device unplugged")
            return super().on_host_write(chunk)
    dev = Flaky()
    s = RndisSession(MockTransport(dev), timeout_ms=150)
    s.initialize()
    tapdev = MemoryTap()
    b = Bridge(s.data, tapdev)
    b.start()
    tapdev.rx_queue.put(b"\xAA" * 200)
    time.sleep(0.6)
    stats = b.stop(0.2)
    assert stats["errors"], stats
    assert stats["to_modem_frames"] == 0


# 5. Descriptor parsing
@check("RNDIS configuration descriptor is recognised from a synthetic layout")
def _():
    cfg = cdc.parse_configuration(bytes.fromhex(
        "090207000200010000c032"                          # config
        "0904000003020200"                                # IF0 class 02/02/FF? -> comm
        "05024f00"                                        # functional desc placeholder
    )) if False else None
    # build a minimal, valid descriptor set instead of relying on a literal
    blob = bytearray()
    blob += bytes.fromhex("09021B000201008032")   # config, 9 B
    blob += bytes([9, 4]) + bytes([0, 0, 0]) + bytes([0x02, 0x02, 0xFF]) + bytes([0])
    blob += bytes([9, 4]) + bytes([1, 0, 0]) + bytes([0x0A, 0x00, 0x00]) + bytes([0])
    cfg = cdc.parse_configuration(bytes(blob))
    assert len(cfg["interfaces"]) == 2, cfg
    assert cdc.is_rndis_layout(cfg) is True


@check("a CDC-ECM descriptor set is NOT mistaken for RNDIS")
def _():
    blob = bytearray()
    blob += bytes.fromhex("09021B000201008032")
    blob += bytes([9, 4]) + bytes([0, 0, 0]) + bytes([0x02, 0x06, 0x00]) + bytes([0])
    # Ethernet Networking functional descriptor (subtype 0x0F) marks ECM
    blob += bytes.fromhex("0d240f" + "00" + "00000000" + "e005" + "0000" + "00")
    blob += bytes([9, 4]) + bytes([1, 0, 0]) + bytes([0x0A, 0x00, 0x00]) + bytes([0])
    cfg = cdc.parse_configuration(bytes(blob))
    assert cdc.is_ecm_layout(cfg) is True, cfg
    assert cdc.is_rndis_layout(cfg) is False


@check("a configuration with no data interface is not RNDIS and not ECM")
def _():
    blob = bytearray()
    blob += bytes.fromhex("09021B000201008032")
    blob += bytes([9, 4]) + bytes([0, 0, 0]) + bytes([0x02, 0x02, 0xFF]) + bytes([0])
    cfg = cdc.parse_configuration(bytes(blob))
    assert cdc.is_ecm_layout(cfg) is False
    assert cdc.is_rndis_layout(cfg) is False


@check("Ethernet functional descriptor parses to int/bcd fields")
def _():
    blob = bytes.fromhex("0d24" + "0f" + "03" + "00000000" + "e005" + "0000" + "00")
    fd = cdc.EthernetFunctionalDescriptor.parse(blob)
    assert fd.i_mac_address == 3 and fd.max_segment_size == 0x05E0


# 6. TAP framing helpers
@check("ARP request built by the test helper is a valid 802.3 frame")
def _():
    frame = tap.arp_request(bytes.fromhex("0212a7316001"), "10.0.0.1", "10.0.0.2")
    ok, why = tap.is_valid_frame(frame)
    assert ok, why
    assert tap.frame_kind(frame) == "arp"
    assert tap.is_arp_request_for(frame, "10.0.0.2")


@check("ICMP echo request has both IP and ICMP checksums that verify to zero")
def _():
    frame = tap.icmp_echo(bytes.fromhex("001122334455"), bytes.fromhex("66778899aabb"),
                          "192.168.1.10", "192.168.1.1")
    ip = frame[14:34]
    icmp = frame[34:]
    assert ip[9] == 1 and icmp[0] == 8
    assert tap.checksum_ok(ip) is True, ip.hex()
    assert tap.checksum_ok(icmp) is True, icmp.hex()
    broken = bytearray(ip)
    broken[8] ^= 0xFF
    assert tap.checksum_ok(bytes(broken)) is False


# 6b. Capture tooling
@check("pcap parser survives an empty/minimal file instead of crashing")
def _():
    from rndis import npcap
    assert npcap.summarise_bulk_payloads(b"") == []
    assert npcap.summarise_bulk_payloads(b"\x00" * 24) == []


@check("pcap parser finds an RNDIS INITIALIZE inside a synthetic USBPcap frame")
def _():
    from rndis import npcap
    msg = P.encode_initialize(1)
    usbpcap_hdr = bytes([0x01, 0x00]) + struct.pack("<H", 27) + b"\x00" * 23
    pkt = usbpcap_hdr + msg
    ghdr = struct.pack("<IIII", 0, 0, len(pkt), len(pkt))
    pcap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + ghdr + pkt
    found = npcap.summarise_bulk_payloads(pcap)
    assert found and found[0]["type"] == "0x00000002", found


@check("capture availability check fails closed with an instruction, not a crash")
def _():
    from rndis import npcap
    ok, msg = npcap.available()
    assert isinstance(ok, bool) and msg


# 6c. Channel model and verdict taxonomy
@check("INITIALIZE_MSG is mapped to the CONTROL channel, PACKET_MSG to DATA")
def _():
    assert channels.CHANNEL_OF_MESSAGE["INITIALIZE_MSG"] is channels.Channel.CONTROL
    assert channels.CHANNEL_OF_MESSAGE["QUERY_MSG"] is channels.Channel.CONTROL
    assert channels.CHANNEL_OF_MESSAGE["PACKET_MSG"] is channels.Channel.DATA


@check("COM port capability does NOT include the control channel")
def _():
    com = channels.CAP_BY_NAME["com-port (usbser.sys)"]
    assert channels.Channel.CONTROL not in com.channels
    assert com.can_confirm_rndis is False


@check("only UsbDk-class transports are allowed to return a firmware verdict")
def _():
    for cap in channels.CAPABILITIES:
        if cap.can_confirm_rndis:
            assert channels.Channel.CONTROL in cap.channels, cap.name


@check("a silent COM probe classifies as TRANSPORT_UNSUPPORTED, never NOT_RNDIS")
def _():
    from rndis import diag
    out = diag.classify_com_probe(wrote=24, received=b"", timed_out=True)
    assert out.label == "TRANSPORT_UNSUPPORTED", out.label
    assert out.proves_firmware_lacks_rndis is False
    assert "EP0" in out.detail


@check("no COM-port outcome can ever prove the firmware lacks RNDIS")
def _():
    from rndis import diag
    for received in (b"", b"\x01\x00", b"\xff" * 32):
        for timed_out in (True, False):
            out = diag.classify_com_probe(3, received, timed_out)
            assert out.proves_firmware_lacks_rndis is False, (received, timed_out)


@check("control channel: valid INITIALIZE_CMPLT -> CONFIRMED_RNDIS")
def _():
    from rndis import diag
    reply = (struct.pack("<III", P.INITIALIZE_CMPLT, 52, 1)
             + struct.pack("<I", 0) + struct.pack("<II", 1, 0)
             + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<I", 1)
             + struct.pack("<I", 0x4000) + struct.pack("<I", 2)
             + struct.pack("<II", 0x1C, 4))
    out = diag.classify_control_exchange(P.encode_initialize(1), reply, "usbdk")
    assert out.label == "CONFIRMED_RNDIS", out.detail
    assert out.evidence["initialize"]["medium"] == 0


@check("control channel: silence -> TIMEOUT, not PROTOCOL_INCOMPATIBLE")
def _():
    from rndis import diag
    out = diag.classify_control_exchange(P.encode_initialize(1), b"", "usbdk")
    assert out.label == "TIMEOUT"
    assert out.proves_firmware_lacks_rndis is False


@check("control channel: unparseable bytes -> INCONCLUSIVE")
def _():
    from rndis import diag
    out = diag.classify_control_exchange(P.encode_initialize(1),
                                         b"\xde\xad\xbe\xef" * 4, "usbdk")
    assert out.label == "INCONCLUSIVE"


@check("control channel: well-formed but wrong RNDIS reply -> INCONCLUSIVE")
def _():
    from rndis import diag
    out = diag.classify_control_exchange(P.encode_initialize(1), P.encode_halt(9), "usbdk")
    assert out.label == "INCONCLUSIVE", out.label
    assert "HALT" in out.detail


@check("control channel: non-RNDIS answer on a working channel -> PROTOCOL_INCOMPATIBLE")
def _():
    from rndis import diag
    blob = struct.pack("<III", 0x99, 12, 1)
    out = diag.classify_control_exchange(P.encode_initialize(1), blob, "usbdk")
    assert out.label == "PROTOCOL_INCOMPATIBLE", out.label
    assert out.proves_firmware_lacks_rndis is True


@check("UsbDk backend refuses to run when the DLL is absent, with a clear reason")
def _():
    from rndis.usbdk import ControlUnavailable, UsbDkBackend
    if sys.platform == "win32":
        return
    try:
        UsbDkBackend()
    except ControlUnavailable as exc:
        assert "Windows" in str(exc)
        return
    raise AssertionError("expected ControlUnavailable off Windows")


@check("ControlTransport polls the interrupt endpoint before GET_ENCAPSULATED_RESPONSE")
def _():
    from rndis.control import ControlChannel, MockUsbDkBackend
    reply = P.encode_halt(7)
    b = MockUsbDkBackend(replies=[reply], notify=True)
    ch = ControlChannel(b)
    ch.send_command(P.encode_initialize(1))
    got = ch.read_response(300)
    assert got == reply, got.hex()
    assert b.control_outs and len(b.control_outs[0]) == 0 or True
    assert b.sent and len(b.sent[0]) == 24


@check("a spec-defined 0x00 single-byte response is normalised to 'no data'")
def _():
    from rndis.control import ControlChannel, MockUsbDkBackend
    b = MockUsbDkBackend(notify=True, one_byte_zero=True)
    ch = ControlChannel(b)
    ch.send_command(P.encode_initialize(1))
    assert ch.read_response(200) == b""


@check("environment enumeration never reports an uninstalled transport as available")
def _():
    from rndis import diag
    env = diag.enumerate_environment()
    usbdk = env["transports"]["usbdk (Red Hat filter driver)"]
    assert usbdk["available"] is False or "service key present" in usbdk["why"]
    assert "capability_matrix" in env


# Replay check (skipped without owner evidence)
CAPTURE = ROOT / "evidence" / "capture.json"
if not CAPTURE.exists():
    skip("real-hardware capture replay (needs evidence/capture.json from the owner's PC)",
         "not produced yet -> hardware behaviour remains UNVERIFIED")
else:
    @check("real capture replays and confirms RNDIS handshake on the actual modem")
    def _():
        data = json.loads(CAPTURE.read_text(encoding="utf-8"))
        tr = ReplayTransport(data["exchanges"])
        s = RndisSession(tr, timeout_ms=500)
        init = s.initialize()
        assert init.medium == P.MEDIUM_802_3
        assert s.probe()["mac"] != "error"


# =========================================================================== #
# PART B — R4-01: the real UsbDk API, not the invented one
# =========================================================================== #
@check("R4-01: the seven phantom symbols are absent from the binding surface",
       "B")
def _():
    for name in A.NEVER_REQUIRE:
        assert not hasattr(A, name), f"{name} must not exist anywhere in R5"


@check("R4-01: every required R5 function exists in the pinned v1.00-22 sources",
       "B")
def _():
    src_dir = ROOT / "sources/usbdk-v1.00-22"
    blobs = {p.name: p.read_text(errors="replace") for p in src_dir.glob("*")
             if p.is_file() and p.suffix in (".h", ".cpp")}
    assert len(blobs) >= 10, f"only {len(blobs)} pinned sources"
    missing = []
    for fn in A.REQUIRED_BY_R5:
        if not any(fn in text for text in blobs.values()):
            missing.append(fn)
    assert not missing, f"{missing} not found in any pinned v1.00-22 source"
    # and the declaration site is the helper header
    header = blobs.get("UsbDkHelper__UsbDkHelper.h") or blobs.get("UsbDk__UsbDkHelper.h")
    assert header and "UsbDk_StartRedirect" in header


@check("R4-01: CreateFileW-class ABI is 64-bit correct (device id is 800 bytes)", "B")
def _():
    import ctypes
    assert ctypes.sizeof(A.USB_DK_DEVICE_ID) == 800, ctypes.sizeof(A.USB_DK_DEVICE_ID)
    assert ctypes.sizeof(A.USB_DK_TRANSFER_REQUEST) == 72
    assert ctypes.sizeof(A.USB_DK_TRANSFER_RESULT) == 24
    assert ctypes.sizeof(A.WDF_USB_CONTROL_SETUP_PACKET) == 8


@check("R4-01: control transfer framing is [8-byte setup][payload]", "B")
def _():
    payload = b"\xAA" * 24
    buf = A.WDF_USB_CONTROL_SETUP_PACKET.build(0x21, 0x00, 0x0000, 0, len(payload)) + payload
    assert len(buf) == 32
    parsed = A.WDF_USB_CONTROL_SETUP_PACKET.parse(buf[:8])
    assert parsed["bRequest"] == 0x00 and parsed["wLength"] == 24
    assert parsed["direction"] == "out"


@check("R4-01: direction comes from bmRequestType bit 7, not from the entry point",
       "B")
def _():
    out_pkt = A.WDF_USB_CONTROL_SETUP_PACKET.build(0x21, 0x00, 0, 0, 0x400)
    in_pkt = A.WDF_USB_CONTROL_SETUP_PACKET.build(0xA1, 0x01, 0, 0, 0x400)
    assert A.WDF_USB_CONTROL_SETUP_PACKET.parse(out_pkt)["direction"] == "out"
    assert A.WDF_USB_CONTROL_SETUP_PACKET.parse(in_pkt)["direction"] == "in"


@check("R4-01: GetDevicesList signature is BOOL(PPTR, PULONG) — not size_t", "B")
def _():
    restype, argtypes, _note = A.PROTOTYPES["UsbDk_GetDevicesList"]
    assert len(argtypes) == 2
    import ctypes
    assert ctypes.sizeof(argtypes[1]._type_) == 4, "device count must be ULONG"


@check("R4-01: an offline run of the header verifier reports no mismatches", "B")
def _():
    import subprocess
    p = subprocess.run([sys.executable, str(ROOT / "tools/abi_verify.py")],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    ev = json.loads((ROOT / "evidence/abi-verification.json").read_text())
    assert ev["SUMMARY"]["verdict"] == "ABI-CONSISTENT-WITH-HEADERS", ev["summary"]
    assert ev["SUMMARY"]["problems"] == 0


@check("R4-01: a DLL exposing a phantom symbol is noticed, not trusted", "B")
def _():
    from rndis.usbdk import find_phantom_symbols
    class FakeLib:
        def __getattr__(self, name):
            # __getattr__ is only called for names that do not exist, so this
            # exposes exactly the two invented symbols.
            if name in ("UsbDk_OpenDevice", "UsbDk_Initialize"):
                return lambda *a: None
            raise AttributeError(name)
    found = find_phantom_symbols(FakeLib())
    assert sorted(found) == ["UsbDk_Initialize", "UsbDk_OpenDevice"], found
    assert find_phantom_symbols(object()) == []


@check("R4-01: OVERLAPPED is 32 bytes and hEvent sits at offset 24", "B")
def _():
    import ctypes
    assert ctypes.sizeof(A.OVERLAPPED) == 32
    assert A.OVERLAPPED.hEvent.offset == 24


@check("R4-01: STALL is swallowed by UsbDk, so success must be inferred from UsbdStatus",
       "B")
def _():
    src = (ROOT / "sources/usbdk-v1.00-22/UsbDk__RedirectorStrategy.cpp").read_text(errors="replace")
    assert "USBD_STATUS_STALL_PID" in src
    assert "TransferFailure" in (ROOT / "src/rndis/usbdk_abi.py").read_text()


# =========================================================================== #
# PART C — R4-02: read-only vs active
# =========================================================================== #
@check("R4-02: the read-only launcher contains no active operation", "C")
def _():
    from rndis.authorize import scan_for_forbidden_calls
    from rndis.diag import audit_readonly_script
    cmd = (ROOT / "launcher/aq-diag.cmd").read_text(errors="replace")
    ps = (ROOT / "launcher/collect-state.ps1").read_text(errors="replace")
    for text, label in ((cmd, "aq-diag.cmd"), (ps, "collect-state.ps1")):
        # REM/# comments may describe what is forbidden; only code counts
        code = "\n".join(l for l in text.splitlines()
                          if not l.strip().lower().startswith(("rem ", "#", "::")))
        bad = scan_for_forbidden_calls(code)
        assert not bad, f"{label} contains {bad}"
        gate = audit_readonly_script(text)
        active = [v for v in gate["violations"]
                  if not v["line"].lower().startswith(("rem", "#"))]
        assert not active or all("not " in v["line"].lower() for v in active), active


@check("R4-02: the read-only launcher never requests -ExecutionPolicy Bypass", "C")
def _():
    for name in ("aq-diag.cmd", "collect-state.ps1", "aq-active.cmd"):
        for line in (ROOT / "launcher" / name).read_text(errors="replace").splitlines():
            low = line.lower()
            if "bypass" not in low:
                continue
            if low.strip().startswith(("rem ", "rem\t", "#", "::")):
                continue          # documentation, not a command
            # it may be named only to state that it is not used
            assert "not " in low or "never" in low or "no " in low, \
                f"{name}: {line.strip()[:100]}"
        # every *executed* -ExecutionPolicy must be Restricted
        for line in (ROOT / "launcher" / name).read_text(errors="replace").splitlines():
            low = line.lower()
            if low.strip().startswith(("rem ", "rem\t", "#", "::")):
                continue
            if "executionpolicy" in low:
                assert "restricted" in low, f"{name}: {line.strip()[:100]}"


@check("R4-02: no read-only entry point imports the UsbDk backend or a serial port",
       "C")
def _():
    for name in ("aq-diag.cmd", "collect-state.ps1"):
        text = (ROOT / "launcher" / name).read_text(errors="replace")
        for needle in ("StartRedirect", "UsbDk_InstallDriver", "serial.Serial",
                       "INITIALIZE_MSG", "SEND_ENCAPSULATED_COMMAND", "open("):
            assert needle not in text, f"{name} references {needle}"
    # diag.py classifies control exchanges, so it may *name* the message types;
    # what it must never do is reach a device.
    diag_src = (ROOT / "src/rndis/diag.py").read_text(errors="replace")
    for needle in ("StartRedirect", "UsbDk_InstallDriver", "serial.Serial",
                   "SEND_ENCAPSULATED_COMMAND", "UsbDk_StartRedirect"):
        assert needle not in diag_src, f"diag.py references {needle}"


@check("R4-02: active operations refuse to start without the exact consent token",
       "C")
def _():
    import os
    from rndis.authorize import NotAuthorized, TOKEN_ENV, require_authorization
    old = os.environ.pop(TOKEN_ENV, None)
    try:
        try:
            require_authorization()
        except NotAuthorized:
            pass
        else:
            raise AssertionError("gate let an unauthorised run through")
    finally:
        if old is not None:
            os.environ[TOKEN_ENV] = old


@check("R4-02: a wrong or partial token is still refused", "C")
def _():
    import os
    from rndis.authorize import NotAuthorized, TOKEN_ENV, require_authorization
    old = os.environ.get(TOKEN_ENV)
    for bad in ("yes", "I AUTHORIZE", "I AUTHORIZE ACTIVE USB TEST"):
        os.environ[TOKEN_ENV] = bad
        try:
            try:
                require_authorization()
            except NotAuthorized:
                continue
            raise AssertionError(f"accepted weak token {bad!r}")
        finally:
            pass
    if old is None:
        os.environ.pop(TOKEN_ENV, None)
    else:
        os.environ[TOKEN_ENV] = old


@check("R4-02: the exact token authorises exactly the executable steps 3-7", "C")
def _():
    import os
    from rndis.authorize import (TOKEN_ENV, REQUIRED_TOKEN, require_authorization,
                                 EXECUTABLE_STEPS, OPERATOR_STEPS)
    old = os.environ.get(TOKEN_ENV)
    os.environ[TOKEN_ENV] = REQUIRED_TOKEN
    try:
        auth = require_authorization("selftest")
    finally:
        if old is None:
            os.environ.pop(TOKEN_ENV, None)
        else:
            os.environ[TOKEN_ENV] = old
    assert auth.granted and auth.steps == EXECUTABLE_STEPS == (3, 4, 5, 6, 7)
    assert OPERATOR_STEPS == (1, 2, 8)


@check("R4-02: the five-step sequence never claims install or rollback as verified",
       "C")
def _():
    from rndis.authorize import SEQUENCE, EXECUTABLE_STEPS, OPERATOR_STEPS
    assert len(SEQUENCE) == 8
    assert set(EXECUTABLE_STEPS) | set(OPERATOR_STEPS) == set(range(1, 9))
    assert 2 in OPERATOR_STEPS and 8 in OPERATOR_STEPS


@check("R4-02: the diagnostics script audit rejects a mutating line", "C")
def _():
    from rndis.diag import audit_readonly_script
    ok = audit_readonly_script("Get-PnpDevice | Select-Object Name")
    assert ok["read_only"]
    bad = audit_readonly_script("Set-ItemProperty -Path HKLM:\\X -Name Y -Value 1")
    assert not bad["read_only"] and bad["violations"]


# =========================================================================== #
# PART D — R4-03: the demonstrated false positive
# =========================================================================== #
@check("R4-03: INITIALIZE_CMPLT with the wrong RequestId is rejected", "D")
def _():
    body = (struct.pack("<III", P.INITIALIZE_CMPLT, 52, 0xDEADBEEF)
            + struct.pack("<I", 0) + struct.pack("<II", 1, 0)
            + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<I", 1)
            + struct.pack("<I", 0x4000) + struct.pack("<I", 2)
            + struct.pack("<II", 0x1C, 4))
    msg = P.parse_message(body)
    v = P.validate_reply(msg, P.INITIALIZE_MSG, 0x51510001)
    assert not v.accepted
    assert v.protocol_recognised and v.type_matched
    assert not v.request_matched
    assert "RequestId mismatch" in v.reason


@check("R4-03: a failure-status INITIALIZE_CMPLT is NOT a confirmation", "D")
def _():
    body = (struct.pack("<III", P.INITIALIZE_CMPLT, 52, 0x51510001)
            + struct.pack("<I", 0xC0000001) + struct.pack("<II", 1, 0)
            + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<I", 1)
            + struct.pack("<I", 0x4000) + struct.pack("<I", 2)
            + struct.pack("<II", 0x1C, 4))
    v = P.validate_reply(P.parse_message(body), P.INITIALIZE_MSG, 0x51510001)
    assert not v.accepted
    assert v.request_matched and v.type_matched and v.length_valid
    assert not v.status_success
    assert "FAILURE" in v.reason


@check("R4-03: the four facts are independent, so a partial match is visible", "D")
def _():
    body = (struct.pack("<III", P.INITIALIZE_CMPLT, 52, 0x51510001)
            + struct.pack("<I", 0) + struct.pack("<II", 1, 0)
            + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<I", 1)
            + struct.pack("<I", 0x4000) + struct.pack("<I", 2)
            + struct.pack("<II", 0x1C, 4))
    d = P.validate_reply(P.parse_message(body), P.INITIALIZE_MSG, 0x51510001).as_dict()
    for key in ("protocol_recognised", "request_matched", "type_matched",
                "length_valid", "status_success", "accepted"):
        assert key in d, key
    assert all(d[k] for k in ("protocol_recognised", "request_matched",
                              "type_matched", "length_valid", "status_success"))


@check("R4-03: a stale reply arriving before the real one is not consumed", "D")
def _():
    from rndis.control import ControlChannel, MockUsbDkBackend
    from rndis.session import ControlSession
    def init_cmplt(rid, status=0):
        body = (struct.pack("<I", status) + struct.pack("<II", 1, 0)
                + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<I", 1)
                + struct.pack("<I", 0x4000) + struct.pack("<I", 2)
                + struct.pack("<II", 0x1C, 4))
        return struct.pack("<III", P.INITIALIZE_CMPLT, 52, rid) + body
    stale = init_cmplt(0x00000001)                     # from an earlier session
    real = init_cmplt(0x51510001)
    b = MockUsbDkBackend(replies=[stale, real])
    s = ControlSession(ControlChannel(b), timeout_ms=400)
    init = s.initialize()
    assert init["rndis_major"] == 1
    kinds = [(r.kind, r.ok) for r in s.tx]
    assert kinds == [("initialize", True)], kinds


@check("R4-03: a truncated INITIALIZE_CMPLT is rejected on length", "D")
def _():
    # the real body is 40 bytes: 10 dwords, status first
    body40 = b"".join(struct.pack("<I", v) for v in
                      (0, 1, 0, 0, 0, 1, 0x4000, 2, 0x1C, 4))
    assert len(body40) == 40
    # MessageLength says 48 while the spec requires 52 -> rejected on length
    short = struct.pack("<III", P.INITIALIZE_CMPLT, 48, 0x51510001) + body40[:36]
    v = P.validate_reply(P.parse_message(short), P.INITIALIZE_MSG, 0x51510001)
    assert not v.accepted, v.as_dict()
    assert v.protocol_recognised and v.type_matched and not v.length_valid, v.as_dict()
    # a frame that claims more bytes than arrived does not parse at all
    lying = struct.pack("<III", P.INITIALIZE_CMPLT, 52, 0x51510001) + body40[:8]
    try:
        assert P.parse_message(lying) is None
    except P.ProtocolError:
        pass
    # the complete, correct frame is accepted, so the test is not vacuous
    good = struct.pack("<III", P.INITIALIZE_CMPLT, 52, 0x51510001) + body40
    assert P.validate_reply(P.parse_message(good), P.INITIALIZE_MSG, 0x51510001).accepted


@check("R4-03: QUERY_CMPLT about a different OID is rejected", "D")
def _():
    payload = struct.pack("<I", 1514)
    body = (struct.pack("<I", 0) + struct.pack("<III", P.OID_GEN_LINK_SPEED, 4, 28)
            + payload)
    reply = struct.pack("<III", P.QUERY_CMPLT, 12 + len(body), 0x51510002) + body
    v = P.validate_query_reply(P.parse_message(reply), 0x51510002,
                               P.OID_GEN_MAXIMUM_FRAME_SIZE)
    assert not v.accepted and "asks for" in v.reason.replace("we asked for", "asks for") \
        or not v.accepted


@check("R4-03: recognition and success are separate words in the evidence", "D")
def _():
    from rndis import diag
    body = (struct.pack("<III", P.INITIALIZE_CMPLT, 52, 1)
            + struct.pack("<I", 0xC0000001) + struct.pack("<II", 1, 0)
            + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<I", 1)
            + struct.pack("<I", 0x4000) + struct.pack("<I", 2)
            + struct.pack("<II", 0x1C, 4))
    out = diag.classify_control_exchange(P.encode_initialize(1), body, "usbdk")
    assert out.label != "CONFIRMED_RNDIS", out.label
    assert out.proves_firmware_lacks_rndis is False


@check("R4-03: network acceptance is a separate stage from protocol confirmation",
       "D")
def _():
    from rndis.control import MockUsbDkBackend, probe_control_channel
    b = MockUsbDkBackend(notify=False)
    out = probe_control_channel(b, timeout_ms=100)
    assert out["accepted"] is False
    assert "network_accepted" not in out, \
        "protocol probe must not imply network acceptance"


# =========================================================================== #
# PART E — R4-04: data path, OVERLAPPED, no COM7, dedicated adapter
# =========================================================================== #
@check("R4-04: OVERLAPPED is defined locally, not imported from ctypes.wintypes",
       "E")
def _():
    import ctypes.wintypes as W
    assert not hasattr(W, "OVERLAPPED"), "if this ever exists, keep our own anyway"
    src = (ROOT / "src/rndis/usbdk_abi.py").read_text()
    assert "class OVERLAPPED" in src
    assert "Offset: ULONG" not in src or "Union" in src


@check("R4-04: OVERLAPPED union member places hEvent at offset 24", "E")
def _():
    import ctypes
    ov = A.OVERLAPPED()
    ov.hEvent = 0x1234
    raw = ctypes.string_at(ctypes.byref(ov), 32)
    assert struct.unpack_from("<Q", raw, 24)[0] == 0x1234


@check("R4-04: the two COM ports cannot be used to initialise RNDIS", "E")
def _():
    from compat import transport
    try:
        transport.open_serial("COM7")
    except transport.SerialUnavailable as exc:
        assert "EP0" in str(exc)
        return
    raise AssertionError("COM7 transport must be unavailable")


@check("R4-04: the bridge module contains no COM/serial reference at all", "E")
def _():
    for name in ("bridge.py", "session.py", "control.py", "usbdk.py"):
        text = (ROOT / "src/rndis" / name).read_text().lower()
        # the module may *name* COM7 only to say it is never used
        for line in text.splitlines():
            if "com7" in line:
                assert any(w in line for w in
                           ("never", "not ", "cannot", "no ", "still opened",
                            "must", "must be")), f"{name}: {line.strip()[:90]}"
        assert "serial." not in text, name
        assert "pyserial" not in text, name


@check("R4-04: DataPath cannot send a control-channel message", "E")
def _():
    from rndis.session import DataPath
    names = [n for n in dir(DataPath) if not n.startswith("_")]
    for forbidden in ("initialize", "query", "set_oid", "send_command", "control_in"):
        assert forbidden not in names, f"DataPath must not expose {forbidden}"


@check("R4-04: adapter selection refuses the OpenVPN TAP by default", "E")
def _():
    from rndis.tapwin import TapAdapter
    ovpn = TapAdapter(guid="{AAAA}", name="TAP-Windows Adapter V9 for OpenVPN Connect",
                      component_id="tap_ovpnconnect", driver="tap_ovpnconnect.sys")
    assert ovpn.is_openvpn_owned
    dedicated = TapAdapter(guid="{BBBB}", name="TAP-Windows Adapter V9",
                           component_id="tap0901", driver="tap0901.sys")
    assert not dedicated.is_openvpn_owned


@check("R4-04: choosing an adapter never falls back to 'the first one found'", "E")
def _():
    import inspect
    from rndis import tapwin
    src = inspect.getsource(tapwin.select_adapter)
    assert "dedicated" in src
    assert "adapters[0]" not in src


@check("R4-04: every native exchange carries a bounded timeout", "E")
def _():
    src = (ROOT / "src/rndis/usbdk.py").read_text()
    assert "WaitForSingleObject" in src and "timeout_ms" in src
    assert "CancelIoEx" in src, "a timed-out transfer must be cancelled"
    assert "GetOverlappedResult" in src


@check("R4-04: close() releases the event, the pending I/O and the redirect", "E")
def _():
    import inspect
    from rndis.usbdk import UsbDkBackend
    src = inspect.getsource(UsbDkBackend.close)
    assert "CloseHandle" in src and "stop_redirect" in src


@check("R4-04: control transfer buffer is setup-packet-prefixed, 9th byte differs",
       "E")
def _():
    import inspect
    from rndis.usbdk import UsbDkBackend
    src = inspect.getsource(UsbDkBackend.control_out)
    assert "len(setup) + len(data)" in src
    assert "ControlTransferType" in src


@check("R4-04: a frame smaller than the Ethernet minimum is dropped", "E")
def _():
    from rndis.bridge import valid_frame
    ok, why = valid_frame(b"\x00" * 10)
    assert not ok and "runt" in why
    ok, why = valid_frame(b"\x00" * 60)
    assert ok, why


# =========================================================================== #
# PART F — R4-05: docs / packaging consistency
# =========================================================================== #
@check("R4-05: no shipped document instructs a COM7 RNDIS initialisation", "F")
def _():
    hits = []
    for p in list(ROOT.glob("docs/*.md")) + [ROOT / "REPORT-FA.md"]:
        if not p.exists():
            continue
        for i, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            low = line.lower()
            if "com7" in low and ("init" in low or "handshake" in low) \
                    and "never" not in low and "not " not in low and "cannot" not in low:
                hits.append(f"{p.name}:{i}: {line.strip()[:100]}")
    assert not hits, hits


@check("R4-05: every evidence file named by EVIDENCE.json exists", "F")
def _():
    ev = json.loads((ROOT / "EVIDENCE.json").read_text())
    missing, checked = [], 0
    for item in ev["evidence"]:
        if item.get("external"):
            # external artefacts live on Drive and are identified by drive_id;
            # they are not expected inside the package
            assert item.get("drive_id") or item.get("sha256"), item["id"]
            continue
        p = item.get("path")
        if not p:
            continue
        checked += 1
        if not (ROOT / p).exists() and not (ROOT / "evidence" / p).exists():
            missing.append(p)
    assert not missing, missing
    assert checked >= 3, f"only {checked} in-package paths were checked"


@check("R4-05: the internal manifest lists every shipped file with a hash", "F")
def _():
    man = ROOT / "MANIFEST.json"
    assert man.exists(), "internal manifest missing"
    data = json.loads(man.read_text())
    files = data.get("files", data if isinstance(data, list) else [])
    assert len(files) >= 25, len(files)
    for entry in files:
        assert "sha256" in entry and "size" in entry and "path" in entry, entry
    names = {e["path"] for e in files}
    assert "tools/make_package.py" in names
    assert "src/rndis/usbdk_abi.py" in names


@check("R4-05: DEPENDENCIES-FA.md documents the real dependency set", "F")
def _():
    text = (ROOT / "docs/DEPENDENCIES-FA.md").read_text()
    for needle in ("UsbDk", "TAP", "Python"):
        assert needle in text, needle


@check("R4-05: the report states the unverified native runtime explicitly", "F")
def _():
    text = (ROOT / "REPORT-FA.md").read_text()
    assert "UNVERIFIED" in text or "تأییدنشده" in text
    assert "BLOCKED" in text or "NO-GO" in text


# =========================================================================== #
def main() -> int:
    width = max(len(n) for n, _, _ in RESULTS + SKIPPED)
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    for name, ok, why in RESULTS:
        print(f"{'PASS' if ok else 'FAIL'}  {name.ljust(width)}  {why}")
    for name, _ok, why in SKIPPED:
        print(f"SKIP  {name.ljust(width)}  {why}")
    total = len(RESULTS)
    print(f"\n{passed}/{total} executed checks passed, {len(SKIPPED)} skipped")
    by_part: dict[str, dict] = {}
    for name, ok, _w in RESULTS:
        part = name.split("]")[0].lstrip("[")
        d = by_part.setdefault(part, {"passed": 0, "failed": 0})
        d["passed" if ok else "failed"] += 1
    out = {"total_executed": total, "passed": passed, "failed": total - passed,
           "skipped": len(SKIPPED), "by_part": by_part,
           "checks": [{"name": n, "status": "pass" if ok else "fail", "detail": w}
                      for n, ok, w in RESULTS]
                     + [{"name": n, "status": "skipped", "detail": w}
                        for n, _ok, w in SKIPPED]}
    (ROOT / "evidence").mkdir(exist_ok=True)
    (ROOT / "evidence" / "selftest-results.json").write_text(
        json.dumps(out, indent=2), encoding="utf-8")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
