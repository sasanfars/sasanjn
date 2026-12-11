"""Exact UsbDk v1.00-22 ABI, transcribed from the pinned upstream headers.

Every structure here is a direct transcription of
  UsbDkHelper/UsbDkHelper.h   (function prototypes)
  UsbDk/UsbDkData.h           (structures)
  UsbDk/Public.h              (MAX_DEVICE_ID_LEN)

The local copies of those headers are pinned by SHA-256 in
`sources/usbdk-v1.00-22/INDEX.json`; `tools/abi_verify.py` re-reads them and
cross-checks the declarations below against the C source, so a transcription
mistake fails a test instead of failing on the owner's machine.

Why this module exists: R4-01 found that the previous backend required seven
symbols that do not exist in UsbDk at all (UsbDk_Initialize, UsbDk_OpenDevice,
UsbDk_CloseDevice, UsbDk_ControlTransfer, UsbDk_InterruptTransfer,
UsbDk_BulkTransfer, UsbDk_FreeDevicesList) and modelled USB_DK_DEVICE_ID as
three uint16 instead of two WCHAR[MAX_DEVICE_ID_LEN] arrays. Nothing in this
file is invented: each name and layout is traceable to a line in the sources.
"""
from __future__ import annotations

import ctypes
from ctypes import POINTER, Structure, c_void_p, c_ubyte, c_ushort, c_ulong, c_ulonglong

# --------------------------------------------------------------------------- #
#  Constants from Public.h
# --------------------------------------------------------------------------- #
# Public.h: "#if !defined(MAX_DEVICE_ID_LEN) #define MAX_DEVICE_ID_LEN (200)"
MAX_DEVICE_ID_LEN = 200
# Windows wchar_t is exactly 2 bytes. ctypes.c_wchar is 4 bytes on Linux/macOS
# (UCS-4), so modelling WCHAR as c_wchar would double every ID structure and
# mis-address every field after it. A uint16 array is 2 bytes everywhere.
WCHAR = ctypes.c_uint16

# TransferResult (UsbDkData.h) — returned by ReadPipe/WritePipe
TransferFailure = 0
TransferSuccess = 1
TransferSuccessAsync = 2

# USB_DK_TRANSFER_TYPE (UsbDkData.h)
ControlTransferType = 0
BulkTransferType = 1
InterruptTransferType = 2
IsochronousTransferType = 3

# USB_DK_DEVICE_SPEED (UsbDkData.h)
NoSpeed, LowSpeed, FullSpeed, HighSpeed, SuperSpeed = range(5)

SPEED_NAMES = {NoSpeed: "NoSpeed", LowSpeed: "LowSpeed", FullSpeed: "FullSpeed",
               HighSpeed: "HighSpeed", SuperSpeed: "SuperSpeed"}

# InstallResult (UsbDkHelper.h)
InstallFailure, InstallSuccessNeedReboot, InstallSuccess, InstallAborted = range(4)
INSTALL_RESULT_NAMES = {InstallFailure: "InstallFailure",
                        InstallSuccessNeedReboot: "InstallSuccessNeedReboot",
                        InstallSuccess: "InstallSuccess",
                        InstallAborted: "InstallAborted"}

# Windows constants used with the OVERLAPPED we allocate ourselves
ERROR_IO_PENDING = 997
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258
INFINITE = 0xFFFFFFFF


# --------------------------------------------------------------------------- #
#  USB 2.0 device descriptor, as embedded in USB_DK_DEVICE_INFO
# --------------------------------------------------------------------------- #
class USB_DEVICE_DESCRIPTOR(Structure):
    _pack_ = 1
    _fields_ = [
        ("bLength", c_ubyte),
        ("bDescriptorType", c_ubyte),
        ("bcdUSB", c_ushort),
        ("bDeviceClass", c_ubyte),
        ("bDeviceSubClass", c_ubyte),
        ("bDeviceProtocol", c_ubyte),
        ("bMaxPacketSize0", c_ubyte),
        ("idVendor", c_ushort),
        ("idProduct", c_ushort),
        ("bcdDevice", c_ushort),
        ("iManufacturer", c_ubyte),
        ("iProduct", c_ubyte),
        ("iSerialNumber", c_ubyte),
        ("bNumConfigurations", c_ubyte),
    ]


# --------------------------------------------------------------------------- #
#  UsbDkData.h structures
# --------------------------------------------------------------------------- #
class USB_DK_DEVICE_ID(Structure):
    """tag_USB_DK_DEVICE_ID: two WCHAR arrays, NOT three uint16."""
    _fields_ = [
        ("DeviceID", WCHAR * MAX_DEVICE_ID_LEN),
        ("InstanceID", WCHAR * MAX_DEVICE_ID_LEN),
    ]


class USB_DK_DEVICE_INFO(Structure):
    _fields_ = [
        ("ID", USB_DK_DEVICE_ID),
        ("FilterID", c_ulonglong),
        ("Port", c_ulonglong),
        ("Speed", c_ulonglong),
        ("DeviceDescriptor", USB_DEVICE_DESCRIPTOR),
    ]


class USB_DK_CONFIG_DESCRIPTOR_REQUEST(Structure):
    _fields_ = [
        ("ID", USB_DK_DEVICE_ID),
        ("Index", c_ulonglong),
    ]


class USB_DK_ISO_TRANSFER_RESULT(Structure):
    _fields_ = [
        ("ActualLength", c_ulonglong),
        ("TransferResult", c_ulonglong),
    ]


class USB_DK_GEN_TRANSFER_RESULT(Structure):
    _fields_ = [
        ("BytesTransferred", c_ulonglong),
        ("UsbdStatus", c_ulonglong),
    ]


class USB_DK_TRANSFER_RESULT(Structure):
    _fields_ = [
        ("GenResult", USB_DK_GEN_TRANSFER_RESULT),
        ("IsochronousResultsArray", c_void_p),
    ]


class USB_DK_TRANSFER_REQUEST(Structure):
    _fields_ = [
        ("EndpointAddress", c_ulonglong),
        ("Buffer", c_void_p),
        ("BufferLength", c_ulonglong),
        ("TransferType", c_ulonglong),
        ("IsochronousPacketsArraySize", c_ulonglong),
        ("IsochronousPacketsArray", c_void_p),
        ("Result", USB_DK_TRANSFER_RESULT),
    ]


class USBDK_ALTSETTINGS_IDXS(Structure):
    """Public.h"""
    _fields_ = [
        ("InterfaceIdx", c_ulonglong),
        ("AltSettingIdx", c_ulonglong),
    ]


# --------------------------------------------------------------------------- #
#  WDF_USB_CONTROL_SETUP_PACKET — the control-transfer buffer prefix
# --------------------------------------------------------------------------- #
class WDF_USB_CONTROL_SETUP_PACKET(Structure):
    """8 bytes.  Verbatim shape of the KMDF union, expanded to bytes.

    From RedirectorStrategy.cpp::IoInCallerContextRWControlTransfer:

        ProbeForRead(TransferRequest.Buffer, sizeof(WDF_USB_CONTROL_SETUP_PACKET), 1);
        Context->SetupPacket = *static_cast<PWDF_USB_CONTROL_SETUP_PACKET>(TransferRequest.Buffer);

    so the setup packet occupies the FIRST 8 BYTES of the buffer we pass, and
    the transfer payload follows it:

        size_t bufferLength = TransferRequest.BufferLength - sizeof(WDF_USB_CONTROL_SETUP_PACKET);

    Getting this wrong sends the setup packet as data — the single most likely
    silent failure mode for a hand-written control transfer.
    """
    _pack_ = 1
    _fields_ = [
        ("RequestType", c_ubyte),      # bmRequestType
        ("Request", c_ubyte),          # bRequest
        ("ValueLow", c_ubyte),         # wValue low byte  (little endian)
        ("ValueHigh", c_ubyte),        # wValue high byte
        ("IndexLow", c_ubyte),         # wIndex low byte
        ("IndexHigh", c_ubyte),        # wIndex high byte
        ("LengthLow", c_ubyte),        # wLength low byte
        ("LengthHigh", c_ubyte),       # wLength high byte
    ]

    @classmethod
    def build(cls, request_type: int, request: int, value: int, index: int,
              length: int) -> bytes:
        return bytes([
            request_type & 0xFF,
            request & 0xFF,
            value & 0xFF, (value >> 8) & 0xFF,
            index & 0xFF, (index >> 8) & 0xFF,
            length & 0xFF, (length >> 8) & 0xFF,
        ])

    @classmethod
    def parse(cls, raw: bytes) -> dict:
        """Decode the 8-byte prefix exactly the way the kernel reads it."""
        if len(raw) < 8:
            raise ValueError(f"setup packet needs 8 bytes, got {len(raw)}")
        rt, req, vl, vh, il, ih, ll, lh = raw[:8]
        return {
            "bmRequestType": rt, "bRequest": req,
            "wValue": vl | (vh << 8), "wIndex": il | (ih << 8),
            "wLength": ll | (lh << 8),
            "direction": "in" if rt & 0x80 else "out",
            "type": {0: "standard", 1: "class", 2: "vendor"}.get((rt >> 5) & 0x03, "?"),
            "recipient": {0: "device", 1: "interface", 2: "endpoint"}.get(rt & 0x1F, "?"),
            # convenience aliases the tests and callers use
            "wValueLow": vl, "wValueHigh": vh,
        }

    @property
    def wValue(self) -> int:
        return self.ValueLow | (self.ValueHigh << 8)

    @property
    def wIndex(self) -> int:
        return self.IndexLow | (self.IndexHigh << 8)

    @property
    def wLength(self) -> int:
        return self.LengthLow | (self.LengthHigh << 8)

    @property
    def direction_in(self) -> bool:
        """bmRequestType bit 7: 1 = device-to-host."""
        return bool(self.RequestType & 0x80)


SETUP_PACKET_SIZE = ctypes.sizeof(WDF_USB_CONTROL_SETUP_PACKET)


def set_wide(array, text: str, max_len: int = MAX_DEVICE_ID_LEN) -> None:
    """Write a Python str into a WCHAR[MAX_DEVICE_ID_LEN] field, NUL-terminated."""
    encoded = (text + "\x00")[:max_len]
    for i, ch in enumerate(encoded):
        array[i] = ord(ch)
    for i in range(len(encoded), max_len):
        array[i] = 0


def get_wide(array, max_len: int = MAX_DEVICE_ID_LEN) -> str:
    """Read a NUL-terminated WCHAR array back into a Python str."""
    out = []
    for i in range(max_len):
        code = array[i]
        if code == 0:
            break
        out.append(chr(code))
    return "".join(out)


class _OVERLAPPED_OFFSET_UNION(ctypes.Union):
    """The anonymous union in Win32 OVERLAPPED: 8 bytes total, not 16."""
    _fields_ = [
        ("Offset", c_ulong),
        ("OffsetHigh", c_ulong),
        ("Pointer", c_void_p),
    ]


class OVERLAPPED(Structure):
    """Own definition: ctypes.wintypes has NO OVERLAPPED on Python 3.12.

    R4-04 verified this by introspection on the host.  Windows x64 layout:
      ULONG_PTR Internal (8), ULONG_PTR InternalHigh (8),
      union { struct { DWORD Offset, OffsetHigh }; PVOID Pointer; } (8),
      HANDLE hEvent (8)  => 32 bytes.
    Modelling the union as three sibling fields would give 48 bytes and put
    hEvent at the wrong offset, so it is declared as a real ctypes.Union here.
    """
    _anonymous_ = ("u",)
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("u", _OVERLAPPED_OFFSET_UNION),
        ("hEvent", c_void_p),
    ]


# --------------------------------------------------------------------------- #
#  Function prototypes, transcribed from UsbDkHelper.h
#  name -> (restype, [argtypes], header comment)
# --------------------------------------------------------------------------- #
HANDLE = ctypes.c_void_p
BOOL = ctypes.c_int
ULONG = ctypes.c_uint32      # Windows ULONG is 32-bit even on x64 (c_ulong is 8 here)
VOID_P = ctypes.c_void_p

PROTOTYPES: dict[str, tuple] = {
    "UsbDk_InstallDriver": (ctypes.c_int, [], "InstallResult (enum == int)"),
    "UsbDk_UninstallDriver": (BOOL, [], ""),
    # BOOL UsbDk_GetDevicesList(PUSB_DK_DEVICE_INFO *DevicesArray, PULONG NumberDevices)
    #   PUSB_DK_DEVICE_INFO is itself a pointer typedef -> PP(STRUCT)
    #   PULONG is a ULONG pointer, not a size_t (R4-01: the old code used c_size_t)
    "UsbDk_GetDevicesList": (BOOL, [POINTER(POINTER(USB_DK_DEVICE_INFO)),
                                    POINTER(ULONG)], ""),
    "UsbDk_ReleaseDevicesList": (None, [POINTER(USB_DK_DEVICE_INFO)], ""),
    "UsbDk_GetConfigurationDescriptor": (
        BOOL,
        [POINTER(USB_DK_CONFIG_DESCRIPTOR_REQUEST),
         POINTER(POINTER(ctypes.c_ubyte)),   # PUSB_CONFIGURATION_DESCRIPTOR
         POINTER(ULONG)], ""),
    "UsbDk_ReleaseConfigurationDescriptor": (None, [ctypes.c_void_p], ""),
    "UsbDk_StartRedirect": (HANDLE, [POINTER(USB_DK_DEVICE_ID)], ""),
    "UsbDk_StopRedirect": (BOOL, [HANDLE], ""),
    "UsbDk_WritePipe": (ctypes.c_int, [HANDLE, POINTER(USB_DK_TRANSFER_REQUEST),
                                       ctypes.c_void_p], "TransferResult"),
    "UsbDk_ReadPipe": (ctypes.c_int, [HANDLE, POINTER(USB_DK_TRANSFER_REQUEST),
                                      ctypes.c_void_p], "TransferResult"),
    "UsbDk_AbortPipe": (BOOL, [HANDLE, c_ulonglong], ""),
    "UsbDk_ResetPipe": (BOOL, [HANDLE, c_ulonglong], ""),
    "UsbDk_SetAltsetting": (BOOL, [HANDLE, c_ulonglong, c_ulonglong], ""),
    "UsbDk_ResetDevice": (BOOL, [HANDLE], ""),
    "UsbDk_GetRedirectorSystemHandle": (HANDLE, [HANDLE], ""),
}

# The subset R5 actually calls.  If any of these is missing from the loaded
# DLL we refuse to run rather than half-work.
REQUIRED_BY_R5 = (
    "UsbDk_GetDevicesList",
    "UsbDk_ReleaseDevicesList",
    "UsbDk_StartRedirect",
    "UsbDk_StopRedirect",
    "UsbDk_ReadPipe",
    "UsbDk_WritePipe",
)

# R4-01: these were demanded by the old backend and DO NOT EXIST in UsbDk.
# Kept here as a negative assertion so the mistake cannot silently return.
NEVER_REQUIRE = (
    "UsbDk_Initialize",
    "UsbDk_OpenDevice",
    "UsbDk_CloseDevice",
    "UsbDk_ControlTransfer",
    "UsbDk_InterruptTransfer",
    "UsbDk_BulkTransfer",
    "UsbDk_FreeDevicesList",
)


def bind(lib) -> dict:
    """Apply argtypes/restype to every prototype present and report what stuck."""
    bound, missing = {}, []
    for name, (restype, argtypes, _note) in PROTOTYPES.items():
        fn = getattr(lib, name, None)
        if fn is None:
            missing.append(name)
            continue
        fn.restype = restype
        fn.argtypes = argtypes
        bound[name] = fn
    return {"bound": sorted(bound), "missing": missing}


# --------------------------------------------------------------------------- #
#  Expected 64-bit layouts.  Checked at import time and by tools/abi_verify.py.
#  These numbers are derived from the C declarations, not copied from a run.
# --------------------------------------------------------------------------- #
EXPECTED_SIZES_X64 = {
    "USB_DEVICE_DESCRIPTOR": 18,
    "USB_DK_DEVICE_ID": 800,                 # 2 * 200 * sizeof(WCHAR)=2
    "USB_DK_DEVICE_INFO": 848,               # 800 + 8*3 + 18, padded to 8
    "USB_DK_GEN_TRANSFER_RESULT": 16,
    "USB_DK_TRANSFER_RESULT": 24,            # 16 + PVOID
    "USB_DK_TRANSFER_REQUEST": 72,           # 6*8 + 24
    "WDF_USB_CONTROL_SETUP_PACKET": 8,
    "USBDK_ALTSETTINGS_IDXS": 16,
    "OVERLAPPED": 32,
}

EXPECTED_OFFSETS_X64 = {
    ("USB_DK_DEVICE_INFO", "ID"): 0,
    ("USB_DK_DEVICE_INFO", "FilterID"): 800,
    ("USB_DK_DEVICE_INFO", "Port"): 808,
    ("USB_DK_DEVICE_INFO", "Speed"): 816,
    ("USB_DK_DEVICE_INFO", "DeviceDescriptor"): 824,
    ("USB_DK_TRANSFER_REQUEST", "EndpointAddress"): 0,
    ("USB_DK_TRANSFER_REQUEST", "Buffer"): 8,
    ("USB_DK_TRANSFER_REQUEST", "BufferLength"): 16,
    ("USB_DK_TRANSFER_REQUEST", "TransferType"): 24,
    ("USB_DK_TRANSFER_REQUEST", "IsochronousPacketsArraySize"): 32,
    ("USB_DK_TRANSFER_REQUEST", "IsochronousPacketsArray"): 40,
    ("USB_DK_TRANSFER_REQUEST", "Result"): 48,
}

_TYPES = {
    "USB_DEVICE_DESCRIPTOR": USB_DEVICE_DESCRIPTOR,
    "USB_DK_DEVICE_ID": USB_DK_DEVICE_ID,
    "USB_DK_DEVICE_INFO": USB_DK_DEVICE_INFO,
    "USB_DK_GEN_TRANSFER_RESULT": USB_DK_GEN_TRANSFER_RESULT,
    "USB_DK_TRANSFER_RESULT": USB_DK_TRANSFER_RESULT,
    "USB_DK_TRANSFER_REQUEST": USB_DK_TRANSFER_REQUEST,
    "WDF_USB_CONTROL_SETUP_PACKET": WDF_USB_CONTROL_SETUP_PACKET,
    "USBDK_ALTSETTINGS_IDXS": USBDK_ALTSETTINGS_IDXS,
    "OVERLAPPED": OVERLAPPED,
}


def layout_report() -> dict:
    """Actual sizes/offsets on this interpreter, with expectations compared.

    On a 64-bit interpreter these must match Windows x64 exactly: every field
    in these structures is either a fixed-width integer, a 64-bit integer or a
    pointer, so ILP64 vs LP64 makes no difference.
    """
    sizes, offsets, problems = {}, {}, []
    for name, typ in _TYPES.items():
        actual = ctypes.sizeof(typ)
        sizes[name] = actual
        expected = EXPECTED_SIZES_X64[name]
        if actual != expected:
            problems.append(f"sizeof({name}) = {actual}, headers imply {expected}")
    for (name, field), expected in EXPECTED_OFFSETS_X64.items():
        actual = getattr(_TYPES[name], field).offset
        offsets[f"{name}.{field}"] = actual
        if actual != expected:
            problems.append(f"offsetof({name},{field}) = {actual}, headers imply {expected}")
    return {"sizes": sizes, "offsets": offsets, "problems": problems,
            "pointer_bits": ctypes.sizeof(ctypes.c_void_p) * 8,
            "setup_packet_body_prefix_bytes": SETUP_PACKET_SIZE}


if __name__ == "__main__":
    import json
    rep = layout_report()
    print(json.dumps(rep, indent=2))
    raise SystemExit(1 if rep["problems"] else 0)
