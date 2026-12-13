"""No synthetic or captured HID input from inside the macOS agent sandbox (DOM-007 N1.16, N5.4;
``platform/macos/devices/hid.py``; Ivan's red test test_blackbox_sandbox_macos_synthetic_input.py).

The REAL sandbox and kernel, 3 runs (LES-138), with no event posted and no TCC asked (LES-120):
- the kernel's own sandbox_check says ``hid-control`` is refused inside and allowed outside;
- reading a HID device (IOHIDLibUserClient, the Input Monitoring route) is refused inside with the
  sandbox's own kIOReturnNotPermitted WHERE such a device exists (a virtual one, e.g. Karabiner's; on
  a Mac with none this part checks nothing). It is never opened outside: on a keyboard that could ask
  for Input Monitoring;
- the HID event system's Mach services are refused inside under every name a stock plist gives them
  (the always-running com.apple.iohideventsystem is the outside control; the others are never looked
  up outside, so nothing is started).
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.devices import hid

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
PROBE = """import ctypes, os, sys
libc = ctypes.CDLL(None)
libc.sandbox_check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
hid_control = libc.sandbox_check(os.getpid(), b"hid-control", 0x40000000)   # no-report
iokit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
iokit.IOServiceMatching.restype = ctypes.c_void_p
iokit.IOServiceGetMatchingService.argtypes = [ctypes.c_uint, ctypes.c_void_p]
iokit.IOServiceOpen.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint)]
service = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b"IOHIDUserDevice"))
opened = "none"
if service and sys.argv[1:] == ["inside"]:   # only inside: outside, opening a keyboard could ask for Input Monitoring
    connection = ctypes.c_uint(0)
    code = iokit.IOServiceOpen(service, ctypes.c_uint.in_dll(libc, "mach_task_self_"), 0, ctypes.byref(connection)) & 0xffffffff
    if code == 0:
        iokit.IOServiceClose(connection)
    opened = hex(code)
port = ctypes.c_uint(0)
names = sys.argv[2:] if sys.argv[1:2] == ["inside"] else ["com.apple.iohideventsystem"]   # outside: only the always-running one
lookups = [libc.bootstrap_look_up(ctypes.c_uint.in_dll(libc, "bootstrap_port"), name.encode(), ctypes.byref(port)) for name in names]
print(hid_control, opened, *lookups)
"""
NOT_PERMITTED = "0xe00002e2"


def _run(argv: list[str]) -> list[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=60, check=True).stdout.split()


@REAL
@pytest.mark.parametrize("run", range(3))
def test_the_sandbox_refuses_the_hid_input_routes(tmp_path, run):
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    hid_control, opened, *lookups = _run([macos_profile.SANDBOX_EXEC, "-f", str(profile), sys.executable, "-I", "-c", PROBE,
                                          "inside", *hid.HID_SERVICES])
    control = _run([sys.executable, "-I", "-c", PROBE])
    assert control[0] == "0" and control[2] == "0", f"the control: outside, both are allowed ({control})"
    assert hid_control == "1" and lookups == ["1100"] * len(hid.HID_SERVICES)
    assert opened in (NOT_PERMITTED, "none"), "a HID device opened inside the sandbox"
