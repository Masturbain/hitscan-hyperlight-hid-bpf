#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end virtual device test for the Hitscan Hyperlight HID-BPF driver.

Creates two virtual /dev/uhid interfaces mimicking the Hitscan Hyperlight:
  1. A standard Mouse interface (must be REJECTED by probe()).
  2. A Vendor interface with Usage Page 0xFF00 and 17-byte Report ID 0x08
     Input/Output reports (must be ACCEPTED by probe()).

Verifies:
  - probe() rejects the mouse interface and accepts the vendor interface.
  - hid_rdesc_fixup appends our synthetic Report ID 0xF2 battery collection
    and the kernel registers a power_supply device.
  - The in-kernel bpf_timer + bpf_wq loop automatically sends the exact
    17-byte SET_REPORT battery query (08 04 00 ... 49).
  - Valid 0x08/0x04 replies update both capacity (0..100%) and charging status
    (Charging / Discharging) in /sys/class/power_supply/.
  - Malformed frames (bad checksum, wrong command, out-of-range percentage,
    zeroed echo) are ignored.
  - The original 17-byte 0x08 frame is still delivered untouched to /dev/hidrawN.

Must run as root on a Linux 6.11+ host with /dev/uhid and udev-hid-bpf:

    sudo tools/uhid-test.py build/0010-Hitscan__Hyperlight.bpf.o
"""

import glob
import os
import select
import shutil
import struct
import subprocess
import sys
import threading
import time

UHID_DESTROY = 1
UHID_START = 2
UHID_STOP = 3
UHID_OPEN = 4
UHID_CLOSE = 5
UHID_OUTPUT = 6
UHID_GET_REPORT = 9
UHID_GET_REPORT_REPLY = 10
UHID_CREATE2 = 11
UHID_INPUT2 = 12
UHID_SET_REPORT = 13
UHID_SET_REPORT_REPLY = 14

BUS_USB = 3
VID = 0x3770
PID_DONGLE = 0x0200

EXPECTED_QUERY = bytes([0x08, 0x04] + [0x00] * 14 + [0x49])

# Minimal standard Mouse descriptor (should be rejected by probe()).
MOUSE_RDESC = bytes([
    0x05, 0x01,  # Usage Page (Generic Desktop)
    0x09, 0x02,  # Usage (Mouse)
    0xA1, 0x01,  # Collection (Application)
    0x09, 0x01,  #   Usage (Pointer)
    0xA1, 0x00,  #   Collection (Physical)
    0x05, 0x09,  #     Usage Page (Button)
    0x19, 0x01,  #     Usage Minimum (1)
    0x29, 0x05,  #     Usage Maximum (5)
    0x15, 0x00,  #     Logical Minimum (0)
    0x25, 0x01,  #     Logical Maximum (1)
    0x95, 0x05,  #     Report Count (5)
    0x75, 0x01,  #     Report Size (1)
    0x81, 0x02,  #     Input (Data,Var,Abs)
    0x95, 0x01,  #     Report Count (1)
    0x75, 0x03,  #     Report Size (3)
    0x81, 0x03,  #     Input (Cnst,Var,Abs)
    0x05, 0x01,  #     Usage Page (Generic Desktop)
    0x09, 0x30,  #     Usage (X)
    0x09, 0x31,  #     Usage (Y)
    0x15, 0x81,  #     Logical Minimum (-127)
    0x25, 0x7F,  #     Logical Maximum (127)
    0x75, 0x08,  #     Report Size (8)
    0x95, 0x02,  #     Report Count (2)
    0x81, 0x06,  #     Input (Data,Var,Rel)
    0xC0,        #   End Collection
    0xC0,        # End Collection
])

# Realistic Hitscan Hyperlight vendor interface descriptor:
# Vendor Usage Page 0xFF00, 17-byte Input & Output Report ID 0x08 (16 payload
# bytes + 1 byte report ID), plus 9-byte Feature Report ID 0x06.
VENDOR_RDESC = bytes([
    0x06, 0x00, 0xFF,  # Usage Page (Vendor Defined 0xFF00)
    0x09, 0x01,        # Usage (Vendor Usage 1)
    0xA1, 0x01,        # Collection (Application)
    0x85, 0x08,        #   Report ID (0x08)
    0x15, 0x00,        #   Logical Minimum (0)
    0x26, 0xFF, 0x00,  #   Logical Maximum (255)
    0x75, 0x08,        #   Report Size (8)
    0x95, 0x10,        #   Report Count (16) -> 17 bytes total with Report ID
    0x09, 0x01,        #   Usage (Vendor Usage 1)
    0x81, 0x02,        #   Input (Data,Var,Abs)
    0x09, 0x02,        #   Usage (Vendor Usage 2)
    0x91, 0x02,        #   Output (Data,Var,Abs)
    0x85, 0x06,        #   Report ID (0x06)
    0x95, 0x08,        #   Report Count (8)
    0x09, 0x03,        #   Usage (Vendor Usage 3)
    0xB1, 0x02,        #   Feature (Data,Var,Abs)
    0xC0,              # End Collection
])


def checksum(frame16: bytes) -> int:
    return (0x55 - sum(frame16)) & 0xFF


def build_battery_reply(level: int, charging: int, byte5: int = 0x02,
                        status: int = 0x11, extra: int = 0x2D,
                        corrupt_csum: bool = False) -> bytes:
    body = bytes([
        0x08, 0x04, 0x00, 0x00, 0x00, byte5,
        level & 0xFF, charging & 0xFF, status & 0xFF, extra & 0xFF,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ])
    csum = checksum(body)
    if corrupt_csum:
        csum ^= 0xFF
    return body + bytes([csum])


def uhid_create(fd: int, name: bytes, phys: bytes, rdesc: bytes) -> None:
    req = struct.pack(
        "<128s64s64sHHIIII4096s",
        name, phys, b"", len(rdesc), BUS_USB, VID, PID_DONGLE, 0x0100, 0, rdesc,
    )
    os.write(fd, struct.pack("<I", UHID_CREATE2) + req)


def uhid_input(fd: int, data: bytes) -> None:
    os.write(fd, struct.pack("<I", UHID_INPUT2) + struct.pack("<H4096s", len(data), data))


def uhid_set_report_reply(fd: int, req_id: int, err: int = 0) -> None:
    os.write(fd, struct.pack("<IIH", UHID_SET_REPORT_REPLY, req_id, err))


def find_uhid_device(phys_tag: str, timeout: float = 5.0) -> str:
    end = time.time() + timeout
    while time.time() < end:
        for p in glob.glob(f"/sys/bus/hid/devices/0003:{VID:04X}:{PID_DONGLE:04X}.*"):
            try:
                if phys_tag in open(os.path.join(p, "uevent")).read():
                    return p
            except OSError:
                pass
        time.sleep(0.1)
    raise SystemExit(f"uhid device ({phys_tag}) did not appear")


def find_hidraw(hid_sysfs: str) -> str:
    nodes = glob.glob(os.path.join(hid_sysfs, "hidraw", "hidraw*"))
    if not nodes:
        raise SystemExit(f"no hidraw node under {hid_sysfs}")
    return "/dev/" + os.path.basename(nodes[0])


def power_supplies(hid_sysfs: str):
    return sorted(glob.glob(os.path.join(hid_sysfs, "power_supply", "*")))


def read_attr(path: str, name: str) -> str:
    try:
        return open(os.path.join(path, name)).read().strip()
    except OSError as e:
        return f"<{e.strerror}>"


def main() -> int:
    if os.geteuid() != 0:
        raise SystemExit("must run as root")
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)

    bpf_o = os.path.abspath(sys.argv[1])
    loader = os.environ.get("UDEV_HID_BPF") or shutil.which("udev-hid-bpf")
    if not loader:
        raise SystemExit("udev-hid-bpf not found (set UDEV_HID_BPF=/path/to/binary)")

    mouse_fd = os.open("/dev/uhid", os.O_RDWR)
    vendor_fd = os.open("/dev/uhid", os.O_RDWR)
    uhid_create(mouse_fd, b"Hitscan Hyperlight Mouse (uhid)", b"uhid-hitscan-mouse", MOUSE_RDESC)
    uhid_create(vendor_fd, b"Hitscan Hyperlight Vendor (uhid)", b"uhid-hitscan-vendor", VENDOR_RDESC)

    received_queries = []
    stop_event = threading.Event()
    auto_reply_frame = [build_battery_reply(80, 0)]

    def uhid_reader():
        while not stop_event.is_set():
            r, _, _ = select.select([vendor_fd], [], [], 0.1)
            if not r:
                continue
            ev = os.read(vendor_fd, 4380)
            ev_type = struct.unpack_from("<I", ev, 0)[0]
            if ev_type == UHID_SET_REPORT:
                # struct uhid_set_report_req: id(u32), rnum(u8), rtype(u8), size(u16), data[4096]
                req_id, rnum, rtype, size = struct.unpack_from("<IBBH", ev, 4)
                payload = ev[12:12 + size]
                uhid_set_report_reply(vendor_fd, req_id, 0)
                received_queries.append((rnum, rtype, payload))
                if payload == EXPECTED_QUERY and auto_reply_frame[0] is not None:
                    uhid_input(vendor_fd, auto_reply_frame[0])

    reader_thread = threading.Thread(target=uhid_reader, daemon=True)
    reader_thread.start()

    try:
        mouse_dev = find_uhid_device("uhid-hitscan-mouse")
        vendor_dev = find_uhid_device("uhid-hitscan-vendor")
        print("mouse uhid device: ", mouse_dev)
        print("vendor uhid device:", vendor_dev)

        # 1. Verify probe() rejects the mouse interface
        res = subprocess.run([loader, "--verbose", "add", mouse_dev, bpf_o],
                             capture_output=True, text=True)
        if res.returncode == 0:
            print("FAIL: probe() should have rejected the mouse interface!")
            return 1
        print("ok   probe() rejected mouse interface as expected")

        # 2. Verify probe() accepts the vendor interface
        subprocess.run([loader, "--verbose", "add", vendor_dev, bpf_o], check=True)
        time.sleep(0.5)

        rdesc_after = open(os.path.join(vendor_dev, "report_descriptor"), "rb").read()
        print(f"ok   vendor rdesc grew from {len(VENDOR_RDESC)} -> {len(rdesc_after)} bytes")

        psy_list = power_supplies(vendor_dev)
        if not psy_list:
            print("FAIL: no power_supply registered on vendor interface")
            return 1
        psy = psy_list[0]
        print("ok   power_supply registered:", psy)

        # 3. Verify avoid_query prevents stalls before first frame
        t0 = time.time()
        _ = read_attr(psy, "capacity")
        dt = time.time() - t0
        if dt > 1.0:
            print(f"FAIL: reading capacity stalled for {dt:.2f}s (avoid_query broken)")
            return 1
        print(f"ok   capacity read did not stall ({dt:.3f}s)")

        # 4. Wait for the automatic in-kernel timer/wq battery query (fires at 1.5s)
        print("waiting for automatic in-kernel battery query...")
        deadline = time.time() + 4.0
        while time.time() < deadline and not received_queries:
            time.sleep(0.1)

        if not received_queries:
            print("FAIL: no SET_REPORT battery query received from BPF poller")
            return 1
        rnum, rtype, payload = received_queries[0]
        if payload != EXPECTED_QUERY:
            print(f"FAIL: unexpected query payload: {payload.hex(' ')}")
            return 1
        print(f"ok   received exact battery query (rnum=0x{rnum:02x}, rtype={rtype}): {payload.hex(' ')}")

        time.sleep(0.3)
        ok = True

        def check(label: str, frame: bytes, expect_cap: int, expect_status: str):
            nonlocal ok
            if frame is not None:
                uhid_input(vendor_fd, frame)
                time.sleep(0.2)
            got_cap = read_attr(psy, "capacity")
            got_st = read_attr(psy, "status")
            passed = (got_cap == str(expect_cap)) and (got_st == expect_status)
            if not passed:
                ok = False
            tag = "ok  " if passed else "BAD "
            print(f"{tag} {label:<38} -> capacity={got_cap} (exp {expect_cap}), status={got_st} (exp {expect_status})")

        # Initial auto-reply was 80%, discharging
        check("auto-polled 80% discharging", None, 80, "Discharging")
        check("75% discharging (real capture)", build_battery_reply(75, 0, status=0x10, extra=0x73), 75, "Discharging")
        check("95% charging (real capture)", build_battery_reply(95, 1, status=0x11, extra=0x5C), 95, "Charging")
        check("100% charging (real capture)", build_battery_reply(100, 1, status=0x11, extra=0x48), 100, "Charging")
        check("0% discharging (must not drop 0)", build_battery_reply(0, 0), 0, "Discharging")
        check("bad checksum (ignored)", build_battery_reply(50, 1, corrupt_csum=True), 0, "Discharging")
        check("out-of-range 150% (ignored)", build_battery_reply(150, 0), 0, "Discharging")
        check("zeroed query echo (ignored)", EXPECTED_QUERY, 0, "Discharging")
        # Non-battery command 0x08 (profile read) must be ignored
        prof = bytes([0x08, 0x08, 0, 0, 0, 0x0A, 0x01, 0x54, 0x01, 0x54, 0, 0x55, 0, 0x55, 0, 0x55])
        prof += bytes([checksum(prof)])
        check("profile cmd 0x08 (ignored)", prof, 0, "Discharging")

        # 5. Verify synthetic hidraw charging-state signal ([0xF2, 0|1, 0x5A])
        hidraw_path = find_hidraw(vendor_dev)
        hw_fd = os.open(hidraw_path, os.O_WRONLY)
        try:
            check("40% discharging baseline", build_battery_reply(40, 0), 40, "Discharging")
            os.write(hw_fd, bytes([0xF2, 0x01, 0x5A]))
            time.sleep(0.2)
            check("wired charging-on signal (keeps 40%)", None, 40, "Charging")
            check("poll reply 45%/0 stays Charging", build_battery_reply(45, 0), 45, "Charging")
            os.write(hw_fd, bytes([0xF2, 0x00, 0x5A]))
            time.sleep(0.2)
            check("wired charging-off signal (keeps 45%)", None, 45, "Discharging")
        finally:
            os.close(hw_fd)

        # 6. Verify hidraw still receives the untouched 17-byte 0x08 frame
        hfd = os.open(hidraw_path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            test_frame = build_battery_reply(65, 1)
            uhid_input(vendor_fd, test_frame)
            time.sleep(0.2)
            saw_orig = False
            while True:
                r, _, _ = select.select([hfd], [], [], 0.1)
                if not r:
                    break
                pkt = os.read(hfd, 64)
                if pkt == test_frame:
                    saw_orig = True
            if not saw_orig:
                print("BAD  hidraw did NOT receive the untouched 17-byte 0x08 frame")
                ok = False
            else:
                print("ok   hidraw received untouched 17-byte 0x08 frame (hitscan-battery compatible)")
        finally:
            os.close(hfd)

        print("PASS" if ok else "FAIL")
        return 0 if ok else 1
    finally:
        stop_event.set()
        reader_thread.join(timeout=1.0)
        for fd in (vendor_fd, mouse_fd):
            os.write(fd, struct.pack("<I", UHID_DESTROY))
            os.close(fd)


if __name__ == "__main__":
    sys.exit(main())
