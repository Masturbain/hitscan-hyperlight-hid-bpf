# Hitscan Hyperlight HID-BPF Driver

Native Linux battery reporting (percentage and charging state) for the **Hitscan
Hyperlight** gaming mouse, implemented as a pure **HID-BPF** driver.

Once attached via `udev-hid-bpf`, the Linux kernel exposes a standard
`power_supply` device under `/sys/class/power_supply/hid-*-battery*`, which
UPower, GNOME, KDE Plasma, and Waybar pick up automatically. No out-of-tree
kernel module, no DKMS, and no userspace polling daemon are required.

Based on the USB HID protocol reverse-engineered in
[sopparus/hitscan-battery](https://github.com/sopparus/hitscan-battery).

## Supported Devices

| Device | USB VID:PID | Role |
|---|---|---|
| 2.4 GHz wireless receiver | `3770:0200` | Sole battery `power_supply` (reports real battery percentage) |
| Wired / cable USB interface | `3770:0100` | Charging indicator only (never exposes a second battery or battery level) |

When the USB cable (`3770:0100`) is plugged in, the udev helper signals the
wireless receiver's BPF program in-kernel to flip its `power_supply` status to
`Charging` while keeping the receiver's own battery percentage — never creating
a second device or swapping to `3770:0100`'s inflated reading. Unplugging the
cable flips the receiver's status back to `Discharging`.

The udev rules also set `ID_INPUT_MOUSE=1` and clear `ID_INPUT_KEYBOARD` on all
parent `input*` nodes of `3770:0200` (including interface 0's macro-key
interface, while leaving `event*` / `libinput` untouched) so UPower and desktop
environments identify the device as a **mouse** with a mouse icon instead of a
keyboard.

## How It Works

The Hitscan Hyperlight exposes three USB HID interfaces (keyboard, vendor,
mouse). Interface 1 (the vendor interface) communicates with 17-byte Report ID
`0x08` frames:

- **Battery query** (`SET_REPORT` on Output Report `0x08`):
  `08 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 49`
- **Battery reply** (Input Report `0x08` on Interrupt IN):
  `08 04 00 00 00 02 NN CH ST XX 00 00 00 00 00 00 CC`
  - Byte 5: payload length (`0x02`)
  - Byte 6: battery level in percent (`0..100`, quantised in 5 % steps)
  - Byte 7: charging flag (`0x00` = discharging, `0x01` = charging)
  - Byte 16: checksum `(0x55 - sum(bytes[0..15])) & 0xFF`

The BPF program (`bpf/0010-Hitscan__Hyperlight.bpf.c`) operates in four stages:

1. **`probe()`**: Copies the device's raw report descriptor and walks its HID
   items, matching only the vendor interface (Vendor Usage Page `>= 0xFF00` and
   Report ID `0x08`) on the wireless receiver (`3770:0200`) while leaving the
   keyboard, mouse, and wired (`3770:0100`) interfaces untouched.
2. **`hitscan_fix_rdesc()` (`hid_rdesc_fixup`)**: Appends a synthetic 63-byte
   Consumer Control / Battery System collection (Report ID `0xF2`) exposing
   `Absolute State of Charge` (`0..100 %`) and `Charging` (`0..1`), wrapped in a
   `Digitizers / Stylus` physical collection so `hid-input` sets `avoid_query`
   and never stalls issuing `GET_REPORT` on `0xF2`. It also starts an in-kernel
   `bpf_timer` + `bpf_wq` loop that sends the `0x04` battery query via
   `hid_bpf_hw_request(..., HID_OUTPUT_REPORT, HID_REQ_SET_REPORT)` (1.5 s
   initial delay, 5 s retry until the first reply arrives, then every 30 s).
3. **`hitscan_device_event()` (`hid_device_event`)**: Validates incoming 17-byte
   `0x08`/`0x04` replies (checksum, payload length, value bounds), injects a
   3-byte synthetic `0xF2` report via `hid_bpf_try_input_report()` (preserving
   the charging flag whenever `3770:0100` is connected), and restores the
   original 17-byte `0x08` frame so `hidraw` userspace tools (such as
   `hitscan-battery`) keep working without interference.
4. **`hitscan_hw_output_report()` (`hid_hw_output_report`)**: Intercepts
   synthetic 3-byte `[0xF2, 0|1, 0x5A]` charging-state signals written by the
   udev helper when `3770:0100` connects or disconnects, immediately flipping
   the receiver's `Charging` / `Discharging` state while keeping the receiver's
   own battery percentage and never forwarding Report ID `0xF2` to USB.

## Requirements

- **Linux kernel 6.11+** with `CONFIG_HID_BPF=y` and `CONFIG_DEBUG_INFO_BTF=y`
- [`udev-hid-bpf`](https://gitlab.freedesktop.org/libevdev/udev-hid-bpf)
- Build dependencies: `clang`, `bpftool` (or `llvm-strip`), `libbpf` headers

## Arch Linux Installation

### Prebuilt Package (Recommended)

Download and install the `.pkg.tar.zst` package from the
[latest GitHub Release](https://github.com/Masturbain/hitscan-hyperlight-hid-bpf/releases/latest):

```sh
sudo pacman -U https://github.com/Masturbain/hitscan-hyperlight-hid-bpf/releases/latest/download/hitscan-hyperlight-hid-bpf-0.2.0-1-any.pkg.tar.zst
```

Pacman automatically installs `udev-hid-bpf` if needed, installs the BPF object
and udev rule, reloads udev, and attaches the driver to any already-connected
Hitscan Hyperlight (cable or wireless receiver). Uninstalling with
`sudo pacman -R hitscan-hyperlight-hid-bpf` cleanly detaches the BPF program.

### Build from Source (`PKGBUILD`)

```sh
cd arch
makepkg -si
```

## Building & Installing (Other Distros)

```sh
make
sudo make install
```

Re-plug the mouse or dongle (or run `sudo udevadm trigger -c add -s hid`), then
verify:

```sh
upower -d
# or directly in sysfs:
grep . /sys/class/power_supply/hid-*battery*/{capacity,status,model_name}
```

To test non-persistently on a plugged-in device before installing:

```sh
make test
```

To uninstall:

```sh
sudo make uninstall
```

### Headless / Non-Desktop Systems

On desktop Linux (Wayland/X11), `libinput` opens the interface's `evdev` node
automatically, keeping the USB interrupt IN endpoint active. On headless/TTY-only
systems where nothing opens `/dev/input/event*`, install the optional `usbhid`
`HID_QUIRK_ALWAYS_POLL` config:

```sh
sudo make install-headless-quirk
```

## Verification & Testing

Run static descriptor, protocol, and compiled BTF/ELF checks (no root needed):

```sh
python3 tools/verify_driver.py build/0010-Hitscan__Hyperlight.bpf.o
```

Run the end-to-end virtual device test using `/dev/uhid` (requires root and
`udev-hid-bpf` on a Linux 6.11+ host):

```sh
sudo python3 tools/uhid-test.py build/0010-Hitscan__Hyperlight.bpf.o
```
