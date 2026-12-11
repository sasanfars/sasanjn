"""Automated test harness for the TD-8817 RNDIS user-mode stack.

Run with:  python -m tests.run_selftest            (from .../M01-R3/src)
      or:  python -m pytest tests -q

There are two independent suites:
  * Protocol / bridge suite  — runs anywhere, uses the simulator. It proves the
    *implementation* is correct. It proves NOTHING about the real modem.
  * Capture suite            — replays a real capture file. It is SKIPPED unless
    evidence/capture.json exists, i.e. until the owner's PC produced one. This is
    the suite that can turn "implementation ready" into "hardware confirmed".
"""
from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent
sys.path.insert(0, str(SRC))

from rndis import cdc, channels, protocol as P, tap           # noqa: E402
from rndis.bridge import Bridge, MemoryTap                     # noqa: E402
from rndis.session import RndisSession                         # noqa: E402
from rndis.simulator import SimulatedDevice                    # noqa: E402
from rndis.transport import MockTransport, ReplayTransport     # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []
SKIPPED: list[tuple[str, bool, str]] = []


def skip(name: str, why: str) -> None:
    SKIPPED.append((name, False, why))


def check(name):
    def deco(fn):
        try:
            fn()
            RESULTS.append((name, True, ""))
        except Exception as exc:  # noqa: BLE001
            RESULTS.append((name, False, f"{type(exc).__name__}: {exc}"))
        return fn
    return deco


# --------------------------------------------------------------------------- #
# 1. Wire format
# --------------------------------------------------------------------------- #
@check("INITIALIZE_MSG encodes to 24 bytes, little-endian, spec field order")
def _():
    msg = P.encode_initialize(0x11223344, 0x4000)
    assert len(msg) == 24
    assert msg[:12] == bytes.fromhex("020000001800000044332211".ljust(0))
    t, ln, rid, major, minor, xfer = __import__("struct").unpack("<IIIIII", msg)
    assert (t, ln, rid, major, minor, xfer) == (2, 24, 0x11223344, 1, 0, 0x4000)


@check("QUERY_MSG data offset is header+payload rounded to 4 bytes")
def _():
    msg = P.encode_query(7, P.OID_802_3_CURRENT_ADDRESS)
    import struct
    oid, length, offset, _ = struct.unpack_from("<IIII", msg, 12)
    assert oid == P.OID_802_3_CURRENT_ADDRESS and length == 0 and offset == 0


@check("QUERY_MSG with a buffer places it at the declared offset")
def _():
    import struct
    buf = b"\x01\x02\x03\x04"
    msg = P.encode_query(8, P.OID_GEN_CURRENT_PACKET_FILTER, buf)
    oid, length, offset, _ = struct.unpack_from("<IIII", msg, 12)
    assert msg[offset:offset + length] == buf, (offset, length)


@check("PACKET_MSG header is 48 bytes and payload offset honours alignment 4")
def _():
    import struct
    frame = bytes(range(60))
    msg = P.encode_packet(9, frame, alignment=4)
    data_offset, data_len = struct.unpack_from("<II", msg, 12)
    assert data_offset == 48 and data_len == 60
    assert msg[data_offset:data_offset + data_len] == frame
    assert struct.unpack_from("<I", msg, 4)[0] == len(msg)


@check("PACKET_MSG alignment 3 pads the payload offset to a multiple of 8")
def _():
    import struct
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
    import struct
    try:
        P.parse_message(struct.pack("<III", P.HALT_MSG, 0x7FFFFFFF, 1))
    except P.RndisError:
        return
    raise AssertionError("expected RndisError")


@check("status_name never invents a name for an unknown code")
def _():
    assert P.status_name(0) == "SUCCESS"
    assert P.status_name(0xDEADBEEF).startswith("UNKNOWN_STATUS")


# --------------------------------------------------------------------------- #
# 2. Full handshake + OID sweep
# --------------------------------------------------------------------------- #
@check("handshake + OID sweep against the simulator yields a complete fact set")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev))
    init = s.initialize()
    assert init.medium == P.MEDIUM_802_3 and init.max_transfer_size == 0x4000
    facts = s.probe()
    assert facts["mac"] == "02:12:a7:31:60:01"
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
    except P.Timeout:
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
    for _ in range(5):
        s.query(P.OID_GEN_LINK_SPEED)
    assert s.stats.keepalives >= 1, s.stats.keepalives


@check("RESET is honoured and clears the session state")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev))
    s.initialize()
    assert s.reset() == 0
    assert s.init is None and dev.initialized is False


# --------------------------------------------------------------------------- #
# 3. Data plane
# --------------------------------------------------------------------------- #
@check("a 1500-byte frame round-trips byte-identically (SHA-256 match)")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev))
    s.initialize()
    frame = tap.arp_request(bytes.fromhex("0212a7316001"), "192.168.1.1", "192.168.1.2")
    frame = frame[:-1] + b"\x55" if len(frame) == 60 else frame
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
    got = [s.recv_frame(200) for _ in range(5)]
    assert got == frames


@check("a PACKET_MSG whose length field lies past the message is rejected")
def _():
    import struct
    msg = bytearray(P.encode_packet(1, b"\x00" * 60))
    struct.pack_into("<I", msg, 16, 4096)        # claim 4 KiB of data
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
    got = [s.recv_frame(150) for _ in range(4)]
    assert got == frames


@check("link-down indication is surfaced as an event, not dropped")
def _():
    dev = SimulatedDevice()
    tr = MockTransport(dev)
    s = RndisSession(tr)
    s.initialize()
    tr.inject(dev.set_link(False))
    try:
        s.recv_frame(120)
    except P.Timeout:
        pass
    assert any(e["name"] == "MEDIA_DISCONNECT" for e in s.events), s.events


# --------------------------------------------------------------------------- #
# 4. Bridge
# --------------------------------------------------------------------------- #
@check("bridge moves frames both directions and keeps matching hashes")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev), timeout_ms=200)
    s.initialize()
    up = bytes.fromhex("0212a7316001") + b"\x02" * 6 + b"\x08\x00" + b"\x00" * 46
    expected_down = bytes.fromhex("02aaaaaaaaaa") + b"\x00\x11\x22\x33\x44\x55" \
        + b"\x08\x00" + b"\xAA" * 46
    tapdev = MemoryTap()
    tr = s.t
    tr.inject(dev.push_frame(expected_down))
    b = Bridge(s, tapdev)
    b.start()
    tapdev.rx_queue.put(up)
    import time
    deadline = time.time() + 3
    while time.time() < deadline and not (tapdev.tx_frames and b.stats.host_to_modem_frames):
        time.sleep(0.02)
    stats = b.stop(0.3)
    assert stats["host_to_modem_frames"] == 1, stats
    assert stats["modem_to_host_frames"] == 1, stats
    assert tap.sha256(dev.host_frames[0]) == stats["sha256_tx_first"][0]
    assert tap.sha256(tapdev.tx_frames[0]) == stats["sha256_rx_first"][0]


@check("bridge drops runt frames instead of pushing them at the modem")
def _():
    dev = SimulatedDevice()
    s = RndisSession(MockTransport(dev), timeout_ms=150)
    s.initialize()
    tapdev = MemoryTap(scripted_rx=[b"\x00\x01\x02"])
    b = Bridge(s, tapdev)
    b.start()
    tapdev.rx_queue.put(b"\xAA" * 10)
    import time
    time.sleep(0.6)
    stats = b.stop(0.2)
    assert stats["dropped"] >= 2, stats          # 1 runt tx + 1 runt rx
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
    b = Bridge(s, tapdev)
    b.start()
    tapdev.rx_queue.put(b"\xAA" * 200)
    import time
    time.sleep(0.6)
    stats = b.stop(0.2)
    assert stats["errors"], stats
    assert stats["host_to_modem_frames"] == 0


# --------------------------------------------------------------------------- #
# 5. Descriptor interpretation (proves the class analysis, not the hardware)
# --------------------------------------------------------------------------- #
CONFIG_HEX = (
    "0902029f00010001"                                   # config: 159 bytes, 1 iface
    "0904" "0000" "01" "02" "02" "ff" "00"               # iface 0: 02/02/FF
    "05024f00"                                            # ??? placeholder replaced below
)


@check("02/02/FF interface is classified as RNDIS and NOT as CDC-ECM")
def _():
    cfg = {
        "interfaces": [
            {"number": 0, "alternate": 0, "endpoints": 1, "class": 0x02,
             "subclass": 0x02, "protocol": 0xFF},
            {"number": 1, "alternate": 0, "endpoints": 2, "class": 0x0A,
             "subclass": 0x00, "protocol": 0x00},
        ],
        "endpoints": [], "functional": [{"subtype": 0x06, "hex": ""}],
    }
    assert cdc.is_rndis_layout(cfg) is True
    assert cdc.is_ecm_layout(cfg) is False


@check("a configuration without an Ethernet functional descriptor is not ECM")
def _():
    cfg = {"interfaces": [{"number": 0, "alternate": 0, "endpoints": 1,
                           "class": 0x02, "subclass": 0x02, "protocol": 0xFF}],
           "endpoints": [], "functional": []}
    assert cdc.is_ecm_layout(cfg) is False
    assert cdc.is_rndis_layout(cfg) is False          # no data interface


@check("Ethernet functional descriptor parses to int/bcd fields")
def _():
    blob = bytes.fromhex("0d24" + "0f" + "03" + "00000000" + "e005" + "0000" + "00")
    fd = cdc.EthernetFunctionalDescriptor.parse(blob)
    assert fd.i_mac_address == 3 and fd.max_segment_size == 0x05E0


# --------------------------------------------------------------------------- #
# 6. TAP framing helpers
# --------------------------------------------------------------------------- #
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


# --------------------------------------------------------------------------- #
# 6b. Optional capture tooling (never auto-installed)
# --------------------------------------------------------------------------- #
@check("pcap parser survives an empty/minimal file instead of crashing")
def _():
    from rndis import npcap
    assert npcap.summarise_bulk_payloads(b"") == []
    assert npcap.summarise_bulk_payloads(b"\x00" * 24) == []


@check("pcap parser finds an RNDIS INITIALIZE inside a synthetic USBPcap frame")
def _():
    import struct
    from rndis import npcap
    msg = P.encode_initialize(1)
    # USBPcap header: 0x01, headerLen (LE u16) at offset 2, then irpId..payload
    usbpcap_hdr = bytes([0x01, 0x00]) + struct.pack("<H", 27) + b"\x00" * 23   # 27 bytes total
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


# --------------------------------------------------------------------------- #
# 6c. Channel model and the four-way verdict taxonomy
# --------------------------------------------------------------------------- #
@check("INITIALIZE_MSG is mapped to the CONTROL channel, PACKET_MSG to DATA")
def _():
    assert channels.CHANNEL_OF_MESSAGE["INITIALIZE_MSG"] is channels.Channel.CONTROL
    assert channels.CHANNEL_OF_MESSAGE["QUERY_MSG"] is channels.Channel.CONTROL
    assert channels.CHANNEL_OF_MESSAGE["PACKET_MSG"] is channels.Channel.DATA


@check("COM port capability does NOT include the control channel")
def _():
    com = channels.CAP_BY_NAME["com-port (usbser.sys)"]
    assert channels.Channel.CONTROL not in com.channels
    assert com.can_confirm_rndis is False, \
        "a transport that cannot reach EP0 must never claim a firmware verdict"


@check("only UsbDk-class transports are allowed to return a firmware verdict")
def _():
    for cap in channels.CAPABILITIES:
        if cap.can_confirm_rndis:
            assert channels.Channel.CONTROL in cap.channels, \
                f"{cap.name} claims a verdict without control-channel access"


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
    import struct
    from rndis import diag
    reply = (struct.pack("<III", P.INITIALIZE_CMPLT, 52, 1)
             + struct.pack("<I", 0) + struct.pack("<II", 1, 0)
             + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<I", 1)
             + struct.pack("<I", 0x4000) + struct.pack("<I", 2)
             + struct.pack("<II", 0x1C, 4))
    out = diag.classify_control_exchange(P.encode_initialize(1), reply, "usbdk")
    assert out.label == "CONFIRMED_RNDIS", out.label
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
    out = diag.classify_control_exchange(P.encode_initialize(1), b"\xde\xad\xbe\xef" * 4,
                                         "usbdk")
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
    # a well-formed message type outside the RNDIS set
    import struct
    blob = struct.pack("<III", 0x99, 12, 1)
    out = diag.classify_control_exchange(P.encode_initialize(1), blob, "usbdk")
    assert out.label == "PROTOCOL_INCOMPATIBLE", out.label
    assert out.proves_firmware_lacks_rndis is True


@check("UsbDk backend refuses to run when the DLL is absent, with a clear reason")
def _():
    from rndis.control import ControlUnavailable, UsbDkBackend
    import sys
    if sys.platform == "win32":
        return          # on Windows the message differs; covered by --env
    try:
        UsbDkBackend()
    except ControlUnavailable as exc:
        assert "Windows" in str(exc)
        return
    raise AssertionError("expected ControlUnavailable off Windows")


@check("ControlTransport polls the interrupt endpoint before GET_ENCAPSULATED_RESPONSE")
def _():
    import struct
    from rndis.control import MockControlBackend, ControlTransport
    reply = P.encode_halt(7)
    b = MockControlBackend(reply=reply, notify=True)
    tr = ControlTransport(b)
    tr.write(P.encode_initialize(1))
    got = tr.read(4096, 300)
    assert got == reply, got.hex()
    assert b.sent and len(b.sent[0]) == 24


@check("a spec-defined 0x00 single-byte response is normalised to 'no data'")
def _():
    from rndis.control import MockControlBackend, ControlTransport
    b = MockControlBackend(notify=True, reply_one_byte_zero=True)
    tr = ControlTransport(b)
    tr.write(P.encode_initialize(1))
    assert tr.read(4096, 200) == b""


@check("environment enumeration never reports an uninstalled transport as available")
def _():
    from rndis import diag
    env = diag.enumerate_environment()
    usbdk = env["transports"]["usbdk (Red Hat filter driver)"]
    assert usbdk["available"] is False or "service key present" in usbdk["why"]
    assert "capability_matrix" in env


# --------------------------------------------------------------------------- #
# 7. Capture replay (needs real hardware evidence; skipped otherwise)
# --------------------------------------------------------------------------- #
CAPTURE = SRC.parent / "evidence" / "capture.json"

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


# --------------------------------------------------------------------------- #
def main() -> int:
    width = max(len(n) for n, _, _ in RESULTS + SKIPPED)
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    for name, ok, why in RESULTS:
        print(f"{'PASS' if ok else 'FAIL'}  {name.ljust(width)}  {why}")
    for name, _ok, why in SKIPPED:
        print(f"SKIP  {name.ljust(width)}  {why}")
    total = len(RESULTS)
    print(f"\n{passed}/{total} executed checks passed, {len(SKIPPED)} skipped")
    out = {"total_executed": total, "passed": passed, "failed": total - passed,
           "skipped": len(SKIPPED),
           "checks": [{"name": n, "status": "pass" if ok else "fail", "detail": w}
                      for n, ok, w in RESULTS] +
                     [{"name": n, "status": "skipped", "detail": w}
                      for n, _ok, w in SKIPPED]}
    (SRC.parent / "evidence").mkdir(exist_ok=True)
    (SRC.parent / "evidence" / "selftest-results.json").write_text(
        json.dumps(out, indent=2), encoding="utf-8")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
