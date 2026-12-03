#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static & unit verification for the Hitscan Hyperlight HID-BPF driver.

Runs without root or /dev/uhid:
  1. Parses battery_rdesc[] directly from bpf/0010-Hitscan__Hyperlight.bpf.c
     using a USB HID 1.11 report descriptor parser and verifies every usage,
     collection, logical bound, and exact bit layout.
  2. Exercises the probe() HID item-walker logic across mouse, keyboard,
     vendor, collision, long-item, embedded-data, and malformed descriptors.
  3. Validates the checksum and reply decoder against real USBPcap captures
     from https://github.com/sopparus/hitscan-battery.
  4. If a compiled .bpf.o path is passed, inspects its ELF/BTF sections to
     verify .hid_bpf_config VID/PID metadata and GPL license.
"""

import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BPF_SRC = os.path.join(ROOT, "bpf", "0010-Hitscan__Hyperlight.bpf.c")


def extract_battery_rdesc(src_path: str) -> bytes:
    text = open(src_path, "r", encoding="utf-8").read()
    m = re.search(r"static const __u8 battery_rdesc\[\]\s*=\s*\{(.*?)\};", text, re.S)
    assert m, "battery_rdesc[] not found"
    body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
    body = re.sub(r"//.*", "", body)
    body = body.replace("BATTERY_REPORT_ID", "0xF2")
    tokens = [t.strip() for t in body.split(",") if t.strip()]
    return bytes(int(t, 0) for t in tokens)


def parse_hid_descriptor(desc: bytes):
    """Minimal USB HID 1.11 descriptor parser verifying collections and Input fields."""
    pos = 0
    usage_page = 0
    logical_min = 0
    logical_max = 0
    report_size = 0
    report_count = 0
    report_id = 0
    usages = []
    collections = []
    fields = []

    while pos < len(desc):
        b = desc[pos]
        assert b != 0xFE, "unexpected long item in battery_rdesc"
        size_code = b & 0x03
        data_len = 4 if size_code == 3 else size_code
        item_type = (b >> 2) & 0x03
        item_tag = (b >> 4) & 0x0F
        assert pos + 1 + data_len <= len(desc), f"truncated item at {pos}"
        val = int.from_bytes(desc[pos + 1:pos + 1 + data_len], "little")
        pos += 1 + data_len

        if item_type == 1:  # Global
            if item_tag == 0x0:
                usage_page = val
            elif item_tag == 0x1:
                logical_min = val
            elif item_tag == 0x2:
                logical_max = val
            elif item_tag == 0x7:
                report_size = val
            elif item_tag == 0x8:
                report_id = val
            elif item_tag == 0x9:
                report_count = val
        elif item_type == 2:  # Local
            if item_tag == 0x0:
                full = val if data_len == 4 else (usage_page << 16) | val
                usages.append(full)
        elif item_type == 0:  # Main
            if item_tag == 0xA:  # Collection
                u = usages[0] if usages else 0
                collections.append((val, u))
                usages.clear()
            elif item_tag == 0xC:  # End Collection
                assert collections, "unmatched End Collection"
                collections.pop()
                usages.clear()
            elif item_tag == 0x8:  # Input
                fields.append({
                    "report_id": report_id,
                    "flags": val,
                    "bits": report_size * report_count,
                    "report_size": report_size,
                    "report_count": report_count,
                    "logical_min": logical_min,
                    "logical_max": logical_max,
                    "usages": list(usages),
                    "collections": list(collections),
                })
                usages.clear()

    assert not collections, f"unclosed collections: {collections}"
    return fields


def test_battery_rdesc():
    rdesc = extract_battery_rdesc(BPF_SRC)
    fields = parse_hid_descriptor(rdesc)
    assert len(fields) == 4, f"expected 4 Input fields, got {len(fields)}"

    # Field 0: Byte 1 = Absolute State of Charge (0..100, 8 bits), inside Stylus Physical
    f0 = fields[0]
    assert f0["report_id"] == 0xF2
    assert f0["usages"] == [0x00850065], f"unexpected usage: {[hex(u) for u in f0['usages']]}"
    assert f0["logical_min"] == 0 and f0["logical_max"] == 100
    assert f0["bits"] == 8 and f0["flags"] == 0x02
    assert f0["collections"] == [(0x01, 0x000C0001), (0x00, 0x000D0020)]

    # Field 1: Byte 2 bit 0 = Charging (0..1, 1 bit), inside Stylus Physical
    f1 = fields[1]
    assert f1["report_id"] == 0xF2
    assert f1["usages"] == [0x00850044]
    assert f1["logical_min"] == 0 and f1["logical_max"] == 1
    assert f1["bits"] == 1 and f1["flags"] == 0x02
    assert f1["collections"] == [(0x01, 0x000C0001), (0x00, 0x000D0020)]

    # Field 2: Byte 2 bit 1 = Consumer AC Properties (0..1, 1 bit) for evdev population
    f2 = fields[2]
    assert f2["report_id"] == 0xF2
    assert f2["usages"] == [0x000C0209]
    assert f2["bits"] == 1 and f2["flags"] == 0x02
    assert f2["collections"] == [(0x01, 0x000C0001)]

    # Field 3: Byte 2 bits 2..7 = 6-bit constant padding
    f3 = fields[3]
    assert f3["report_id"] == 0xF2
    assert f3["bits"] == 6 and (f3["flags"] & 0x01) == 1

    total_bits = sum(f["bits"] for f in fields)
    assert total_bits == 16, f"expected 16 payload bits, got {total_bits}"
    print(f"ok   battery_rdesc ({len(rdesc)} bytes): valid HID 1.11, 16-bit payload + 1B ID = 3B report")


def probe_walker_model(rdesc: bytes, battery_rdesc_len: int) -> bool:
    """Exact Python mirror of probe()'s HID item walker."""
    rdesc_size = len(rdesc)
    if rdesc_size == 0 or rdesc_size > 4096 - battery_rdesc_len:
        return False

    next_item = 0
    has_vendor_page = False
    has_report_08 = False
    has_collision = False

    for i in range(4096):
        if i >= rdesc_size:
            break
        if i < next_item:
            continue
        b = rdesc[i]
        if b == 0xFE:
            if i + 1 >= rdesc_size:
                break
            next_item = i + 3 + rdesc[i + 1]
        else:
            size_code = b & 0x03
            data_len = 4 if size_code == 3 else size_code
            next_item = i + 1 + data_len

            if (b & 0xFC) == 0x04 and data_len == 2 and i + 2 < rdesc_size:
                if rdesc[i + 2] == 0xFF:
                    has_vendor_page = True
            if b == 0x85 and i + 1 < rdesc_size:
                rid = rdesc[i + 1]
                if rid == 0x08:
                    has_report_08 = True
                elif rid == 0xF2:
                    has_collision = True

    return has_vendor_page and has_report_08 and not has_collision


def test_probe_walker():
    rdesc_len = len(extract_battery_rdesc(BPF_SRC))

    mouse = bytes([0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x01, 0xC0])
    kbd = bytes([0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0xC0])
    vendor_ok = bytes([0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x08, 0xC0])
    vendor_ff01 = bytes([0x06, 0x01, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x08, 0xC0])
    vendor_no_r8 = bytes([0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x06, 0xC0])
    vendor_collide = bytes([0x06, 0x00, 0xFF, 0xA1, 0x01, 0x85, 0x08, 0x85, 0xF2, 0xC0])
    # Embedded 0x85 0x08 inside a 2-byte Logical Maximum (0x26, 0x85, 0x08) must NOT match Report ID 0x08
    vendor_fake_r8 = bytes([0x06, 0x00, 0xFF, 0xA1, 0x01, 0x26, 0x85, 0x08, 0xC0])
    # Long item containing 0x85 0xF2 as data must be skipped cleanly, followed by real Report ID 0x08
    vendor_long = bytes([0x06, 0x00, 0xFF, 0xFE, 0x02, 0x01, 0x85, 0xF2, 0x85, 0x08, 0xC0])
    oversized = vendor_ok + bytes([0x00] * (4096 - len(vendor_ok)))

    cases = [
        ("mouse interface", mouse, False),
        ("keyboard interface", kbd, False),
        ("vendor 0xFF00 + report 0x08", vendor_ok, True),
        ("vendor 0xFF01 + report 0x08", vendor_ff01, True),
        ("vendor without report 0x08", vendor_no_r8, False),
        ("vendor with 0xF2 collision", vendor_collide, False),
        ("0x85 0x08 inside data payload", vendor_fake_r8, False),
        ("long item skipping 0x85 0xF2", vendor_long, True),
        ("empty descriptor", b"", False),
        ("oversized descriptor", oversized, False),
    ]
    for label, desc, expected in cases:
        got = probe_walker_model(desc, rdesc_len)
        assert got == expected, f"probe walker mismatch on {label}: got {got}, expected {expected}"
    print(f"ok   probe() HID descriptor walker passed all {len(cases)} test cases")


def decode_battery_frame(frame: bytes):
    """Exact Python mirror of hitscan_device_event() frame validation."""
    if len(frame) != 17:
        return None
    if frame[0] != 0x08 or frame[1] != 0x04:
        return None
    if frame[5] < 0x02:
        return None
    if ((0x55 - sum(frame[:16])) & 0xFF) != frame[16]:
        return None
    level, charging = frame[6], frame[7]
    if level > 100 or charging > 1:
        return None
    return (level, charging)


def test_real_captures():
    # Real frames from https://github.com/sopparus/hitscan-battery/blob/main/NOTES.md
    query = bytes.fromhex("08 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 49")
    cap_100_dis = bytes.fromhex("08 04 00 00 00 02 64 00 11 2d 00 00 00 00 00 00 a5")
    cap_100_dis2 = bytes.fromhex("08 04 00 00 00 02 64 00 11 29 00 00 00 00 00 00 a9")
    cap_75_dis = bytes.fromhex("08 04 00 00 00 02 4b 00 10 73 00 00 00 00 00 00 79")
    cap_prof_read = bytes.fromhex("08 08 00 00 00 0a 01 54 01 54 00 55 00 55 00 55 92")

    # Verify query checksum itself
    assert ((0x55 - sum(query[:16])) & 0xFF) == 0x49
    # Query echo must be rejected (byte 5 == 0)
    assert decode_battery_frame(query) is None
    # Real captured replies must decode accurately
    assert decode_battery_frame(cap_100_dis) == (100, 0)
    assert decode_battery_frame(cap_100_dis2) == (100, 0)
    assert decode_battery_frame(cap_75_dis) == (75, 0)
    # Profile read command 0x08 must be ignored
    assert decode_battery_frame(cap_prof_read) is None
    # Corrupted checksum must be rejected
    bad = bytearray(cap_75_dis)
    bad[16] ^= 1
    assert decode_battery_frame(bytes(bad)) is None
    print("ok   protocol checksum & battery frame decoding verified against real captures")


def read_elf64_sections(obj_path: str) -> dict:
    data = open(obj_path, "rb").read()
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "not 64-bit LE ELF"
    e_machine, = struct.unpack_from("<H", data, 18)
    assert e_machine == 247, f"expected EM_BPF (247), got {e_machine}"
    e_shoff, = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off, shstr_sz = struct.unpack_from("<QQ", data, e_shoff + e_shstrndx * e_shentsize + 24)
    shstr = data[shstr_off:shstr_off + shstr_sz]

    sections = {}
    for idx in range(e_shnum):
        base = e_shoff + idx * e_shentsize
        sh_name, sh_type, _flags, _addr, sh_off, sh_sz = struct.unpack_from("<IIQQQQ", data, base)
        end = shstr.index(b"\x00", sh_name)
        name = shstr[sh_name:end].decode("ascii", errors="replace")
        sections[name] = b"" if sh_type == 8 else data[sh_off:sh_off + sh_sz]
    return sections


def test_bpf_elf(obj_path: str):
    sections = read_elf64_sections(obj_path)
    for sec in ("struct_ops/hid_rdesc_fixup", "struct_ops/hid_device_event",
                "struct_ops/hid_hw_output_report",
                "syscall", ".struct_ops.link", ".hid_bpf_config", ".maps",
                ".BTF", "license"):
        assert sec in sections, f"missing expected ELF section {sec}"

    lic = sections["license"]
    assert lic == b"GPL\x00", f"unexpected license: {lic!r}"

    btf = sections[".BTF"]
    magic, ver, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from(
        "<HBBIIIII", btf, 0
    )
    assert magic == 0xEB9F, f"bad BTF magic: {magic:#x}"
    strs = btf[hdr_len + str_off:hdr_len + str_off + str_len]

    def btf_str(off: int) -> str:
        end = strs.index(b"\x00", off)
        return strs[off:end].decode("ascii", errors="replace")

    # Walk BTF types to map type_id -> (kind, name, extra)
    pos = hdr_len + type_off
    end_pos = pos + type_len
    types = [None]  # 1-indexed
    while pos < end_pos:
        name_off, info, size_or_type = struct.unpack_from("<III", btf, pos)
        pos += 12
        kind = (info >> 24) & 0x1F
        vlen = info & 0xFFFF
        name = btf_str(name_off)
        extra = None
        if kind == 1:  # INT
            pos += 4
        elif kind == 3:  # ARRAY
            elem_type, idx_type, nelems = struct.unpack_from("<III", btf, pos)
            pos += 12
            extra = nelems
        elif kind in (4, 5):  # STRUCT / UNION
            members = []
            for _ in range(vlen):
                m_name, m_type, m_off = struct.unpack_from("<III", btf, pos)
                pos += 12
                members.append((btf_str(m_name), m_type))
            extra = members
        elif kind == 6:  # ENUM
            pos += vlen * 8
        elif kind == 13:  # FUNC_PROTO
            pos += vlen * 8
        elif kind == 14:  # VAR
            pos += 4
        elif kind == 15:  # DATASEC
            vars_ = []
            for _ in range(vlen):
                v_type, v_off, v_sz = struct.unpack_from("<III", btf, pos)
                pos += 12
                vars_.append(v_type)
            extra = vars_
        elif kind == 17:  # DECL_TAG
            pos += 4
        elif kind == 19:  # ENUM64
            pos += vlen * 12
        types.append((kind, name, size_or_type, extra))

    # Locate .hid_bpf_config DATASEC -> VAR -> UNION -> entries
    cfg_sec = [t for t in types[1:] if t[0] == 15 and t[1] == ".hid_bpf_config"]
    assert cfg_sec, ".hid_bpf_config DATASEC not found in BTF"
    var_tid = cfg_sec[0][3][0]
    union_tid = types[var_tid][2]
    union_members = types[union_tid][3]
    found_devices = []
    for _, entry_tid in union_members:
        entry_fields = {}
        for fname, ftid in types[entry_tid][3]:
            # Field is int (*fname)[N] -> PTR -> ARRAY(nelems=N)
            ptr_target = types[ftid][2]
            nelems = types[ptr_target][3]
            entry_fields[fname] = nelems
        found_devices.append((
            entry_fields["bus"],
            entry_fields["group"],
            entry_fields["vid"],
            entry_fields["pid"],
        ))

    expected_devices = [
        (3, 1, 0x3770, 0x0200),
    ]
    assert found_devices == expected_devices, f"unexpected HID_BPF_CONFIG devices: {found_devices}"
    print(f"ok   ELF & BTF verified ({obj_path}): GPL, struct_ops, HID_BPF_CONFIG={[(hex(v), hex(p)) for _, _, v, p in found_devices]}")


def main() -> int:
    test_battery_rdesc()
    test_probe_walker()
    test_real_captures()
    if len(sys.argv) > 1:
        test_bpf_elf(sys.argv[1])
    print("ALL VERIFICATION CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
