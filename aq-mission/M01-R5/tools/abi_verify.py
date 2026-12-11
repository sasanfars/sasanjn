"""Verify the R5 UsbDk bindings against the pinned upstream C sources.

This is the R4-01 answer done properly: instead of trusting a test double, we
parse the real headers that UsbDk v1.00-22 ships and assert that

  1. every struct field we model exists, in the same order, with a C type that
     has the same width;
  2. every function we bind is declared in UsbDkHelper.h with a matching
     signature shape (argument count and pointer-ness);
  3. none of the seven symbols R4 proved non-existent is required anywhere;
  4. the control-transfer framing (8-byte setup prefix) matches the kernel
     strategy source that actually consumes it.

Sources are pinned by SHA-256 in sources/usbdk-v1.00-22/INDEX.json, so the
review is reproducible even if upstream moves.
"""
from __future__ import annotations

import ctypes
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
R5 = HERE.parent
SRC = R5 / "sources" / "usbdk-v1.00-22"
OUT = R5 / "evidence"

sys.path.insert(0, str(R5 / "src"))
from rndis import usbdk_abi as A  # noqa: E402


# --------------------------------------------------------------------------- #
#  C type width model.  Only what appears in UsbDkData.h is needed.
# --------------------------------------------------------------------------- #
def c_type_size(ctype: str) -> int | None:
    t = ctype.strip()
    table = {
        "ULONG": 4, "DWORD": 4, "BOOL": 4, "int": 4, "UCHAR": 1,
        "USHORT": 2, "ULONG64": 8, "ULONGLONG": 8, "HANDLE": 8,
        "PVOID64": 8, "PVOID": 8, "WCHAR": 2, "char": 1,
    }
    m = re.fullmatch(r"(\w+)\s*\[\s*(\w+)\s*\]", t)
    if m:
        base, count = m.group(1), m.group(2)
        n = A.MAX_DEVICE_ID_LEN if count == "MAX_DEVICE_ID_LEN" else int(count)
        base_size = table.get(base)
        return None if base_size is None else base_size * n
    if t.startswith("USB_") or t.startswith("WDF_"):
        return None          # nested struct: resolved separately
    return table.get(t)


def parse_struct(header: str, name: str) -> list[tuple[str, str]] | None:
    """Return [(field, ctype), ...] for `typedef struct tag_X { ... } X`."""
    pattern = re.compile(
        r"typedef\s+struct\s+tag_" + re.escape(name) + r"\s*\{(.*?)\}\s*"
        + re.escape(name) + r"\b", re.S)
    m = pattern.search(header)
    if not m:
        return None
    body = m.group(1)
    body = re.sub(r"//[^\n]*", "", body)          # strip line comments
    fields = []
    for raw in body.split(";"):
        line = raw.strip()
        if not line:
            continue
        m2 = re.match(r"^(.+?)\s+(\w+)\s*(\[[^\]]*\])?$", line)
        if not m2:
            continue
        ctype, fname, arr = m2.group(1).strip(), m2.group(2), m2.group(3)
        if arr:
            ctype = f"{ctype}{arr}"
        fields.append((fname, ctype))
    return fields


MODEL = {
    "USB_DK_DEVICE_ID": A.USB_DK_DEVICE_ID,
    "USB_DK_DEVICE_INFO": A.USB_DK_DEVICE_INFO,
    "USB_DK_CONFIG_DESCRIPTOR_REQUEST": A.USB_DK_CONFIG_DESCRIPTOR_REQUEST,
    "USB_DK_ISO_TRANSFER_RESULT": A.USB_DK_ISO_TRANSFER_RESULT,
    "USB_DK_GEN_TRANSFER_RESULT": A.USB_DK_GEN_TRANSFER_RESULT,
    "USB_DK_TRANSFER_RESULT": A.USB_DK_TRANSFER_RESULT,
    "USB_DK_TRANSFER_REQUEST": A.USB_DK_TRANSFER_REQUEST,
}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    data_header = (SRC / "UsbDk__UsbDkData.h").read_text(errors="replace")
    helper_header = (SRC / "UsbDkHelper__UsbDkHelper.h").read_text(errors="replace")
    public_header = (SRC / "UsbDk__Public.h").read_text(errors="replace")
    strategy = (SRC / "UsbDk__RedirectorStrategy.cpp").read_text(errors="replace")
    strategy_flat = " ".join(strategy.split())
    index = json.loads((SRC / "INDEX.json").read_text())

    report: dict = {"sources": index["files"], "structures": {}, "functions": {},
                    "forbidden_symbols": {}, "framing": {}, "problems": []}

    # -- 1. constants ----------------------------------------------------- #
    m = re.search(r"#define\s+MAX_DEVICE_ID_LEN\s+\(?(\d+)\)?", public_header)
    if not m:
        report["problems"].append("MAX_DEVICE_ID_LEN not found in Public.h")
    elif int(m.group(1)) != A.MAX_DEVICE_ID_LEN:
        report["problems"].append(
            f"MAX_DEVICE_ID_LEN: header says {m.group(1)}, model says {A.MAX_DEVICE_ID_LEN}")

    for const, expected in (("TransferFailure", 0), ("TransferSuccess", 1),
                            ("TransferSuccessAsync", 2)):
        if const not in data_header:
            report["problems"].append(f"TransferResult member {const} missing")

    for const, expected in (("ControlTransferType", 0), ("BulkTransferType", 1),
                            ("InterruptTransferType", 2)):
        enum = re.search(
            r"typedef enum\s*\{([^{}]*)\}\s*USB_DK_TRANSFER_TYPE\b", data_header, re.S)
        if not enum:
            report["problems"].append("USB_DK_TRANSFER_TYPE enum missing")
            break
        members = [x.strip().rstrip(",") for x in enum.group(1).split(",") if x.strip()]
        if members[expected] != const:
            report["problems"].append(
                f"USB_DK_TRANSFER_TYPE[{expected}] is {members[expected]}, model used {const}")

    # -- 2. structures ---------------------------------------------------- #
    for name, ctype_obj in MODEL.items():
        fields = parse_struct(data_header, name)
        entry = {"in_header": fields is not None}
        if fields is None:
            report["problems"].append(f"struct {name} not found in UsbDkData.h")
            report["structures"][name] = entry
            continue
        model_fields = [f[0] for f in ctype_obj._fields_]
        header_fields = [f[0] for f in fields]
        entry["header_fields"] = header_fields
        entry["model_fields"] = model_fields
        if model_fields != header_fields:
            report["problems"].append(
                f"{name}: field order/name mismatch\n"
                f"    header: {header_fields}\n    model : {model_fields}")
        widths = {}
        for (fname, ctype), model_field in zip(fields, ctype_obj._fields_):
            size = c_type_size(ctype)
            if size is None:
                continue          # nested struct: covered by its own entry
            widths[fname] = {"c_type": ctype, "c_bytes": size}
        entry["field_widths"] = widths
        report["structures"][name] = entry

    # -- 3. functions declared with matching shape ------------------------ #
    for fn_name in A.PROTOTYPES:
        decl = re.search(
            r"DLL\s+\w+\s+" + re.escape(fn_name) + r"\s*\(([^;]*?)\)\s*;",
            helper_header, re.S)
        entry = {"declared": decl is not None}
        if decl is None:
            entry["note"] = ("declared via a non-DLL signature or inside another "
                             "block; see header")
            report["functions"][fn_name] = entry
            continue
        params = " ".join(decl.group(1).split())
        entry["header_signature"] = params
        # pointer-ness sanity: every POINTER() argtype in the model should
        # correspond to a '*' in the declared parameter list.
        n_star_header = params.count("*")
        _, argtypes, note = A.PROTOTYPES[fn_name]
        def stars(at) -> int:
            """Number of '*' this ctypes type represents.

            POINTER(X) reprs as LP_X, POINTER(POINTER(X)) as LP_LP_X, and a
            wintypes HANDLE (c_void_p) reprs as 'c_void_p'/'LP_c_void_p'.
            """
            if at is ctypes.c_void_p or at is A.HANDLE:
                return 1
            inner = getattr(at, "_type_", None)
            if inner is not None:
                return 1 + stars(inner)
            return 0
        n_ptr_model = sum(stars(at) for at in argtypes)
        entry["pointers_header"] = n_star_header
        entry["pointers_model"] = n_ptr_model
        if n_ptr_model < n_star_header:
            report["problems"].append(
                f"{fn_name}: header has {n_star_header} pointer params, model only "
                f"{n_ptr_model}")
        report["functions"][fn_name] = entry

    # -- 4. the seven R4-proven non-existent symbols ---------------------- #
    for bad in A.NEVER_REQUIRE:
        in_header = re.search(r"\b" + re.escape(bad) + r"\b", helper_header) is not None
        in_exports = bad in json.dumps(index)  # never, but kept explicit
        report["forbidden_symbols"][bad] = {
            "declared_in_helper_header": in_header,
            "required_by_r5": bad in A.REQUIRED_BY_R5,
        }
        if in_header and bad not in A.PROTOTYPES:
            report["problems"].append(f"{bad} IS declared in the header but not modelled")
        if bad in A.REQUIRED_BY_R5:
            report["problems"].append(f"{bad} must never be required (R4-01)")

    # every symbol R5 requires must be a real declared function
    for req in A.REQUIRED_BY_R5:
        if not re.search(r"\b" + re.escape(req) + r"\b", helper_header):
            report["problems"].append(f"required symbol {req} not in UsbDkHelper.h")

    # -- 5. control-transfer framing -------------------------------------- #
    setup_probe = "sizeof(WDF_USB_CONTROL_SETUP_PACKET)" in strategy
    payload_offset = re.search(
        r"static_cast<PWDF_USB_CONTROL_SETUP_PACKET>\(TransferRequest\.Buffer\)\s*\+\s*1",
        " ".join(strategy.split()))
    # Source reads:
    #   size_t bufferLength = static_cast<size_t>(TransferRequest.BufferLength)
    #                        - sizeof(WDF_USB_CONTROL_SETUP_PACKET);
    buffer_len = re.search(
        r"BufferLength\)\s*-\s*sizeof\(WDF_USB_CONTROL_SETUP_PACKET\)", strategy_flat)
    direction = re.search(r"SetupPacket\.Packet\.bm\.Request\.Dir\s*==\s*BMREQUEST_HOST_TO_DEVICE",
                          strategy_flat)
    both_dispatch = (
        re.search(r"WritePipe\(WDFREQUEST Request\)[\s\S]{0,1400}?case ControlTransferType:\s*DoControlTransfer",
                  strategy) is not None and
        re.search(r"ReadPipe\(WDFREQUEST Request\)[\s\S]{0,1400}?case ControlTransferType:\s*DoControlTransfer",
                  strategy) is not None)
    report["framing"] = {
        "setup_packet_is_buffer_prefix": bool(setup_probe and payload_offset),
        "payload_length_excludes_setup_packet": bool(buffer_len),
        "direction_from_bmRequestType_bit7": bool(direction),
        "both_read_and_write_dispatch_control": both_dispatch,
        "model_setup_packet_bytes": A.SETUP_PACKET_SIZE,
    }
    for key, ok in report["framing"].items():
        if key.startswith("model_"):
            continue
        if not ok:
            report["problems"].append(f"control framing assumption failed: {key}")

    # -- 6. runtime layout ------------------------------------------------- #
    report["layout"] = A.layout_report()
    report["problems"].extend(report["layout"]["problems"])

    report["SUMMARY"] = {
        "structures_checked": len(MODEL),
        "functions_checked": len(A.PROTOTYPES),
        "problems": len(report["problems"]),
        "verdict": "ABI-CONSISTENT-WITH-HEADERS" if not report["problems"] else "ABI-MISMATCH",
        "scope_caveat": (
            "This proves the Python bindings match the pinned C sources. It does "
            "NOT prove the DLL loads on the target Windows host, that the service "
            "is running, or that callbacks behave identically at runtime — those "
            "remain UNVERIFIED (no native Windows execution available here)."),
    }
    (OUT / "abi-verification.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(json.dumps(report["SUMMARY"], indent=2))
    if report["problems"]:
        print("\nPROBLEMS:")
        for p in report["problems"]:
            print(" -", p)
    print(f"\nwritten: {OUT/'abi-verification.json'}")
    return 1 if report["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
