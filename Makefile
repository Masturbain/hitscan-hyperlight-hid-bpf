# SPDX-License-Identifier: GPL-2.0-only

NAME         := 0010-Hitscan__Hyperlight
SRC          := bpf/$(NAME).bpf.c
BUILD        := build
VMLINUX      := $(BUILD)/vmlinux.h
UNSTRIP      := $(BUILD)/$(NAME).unstripped.bpf.o
OBJ          := $(BUILD)/$(NAME).bpf.o

CLANG        ?= clang
BPFTOOL      ?= bpftool
LLVM_STRIP   ?= llvm-strip
UDEV_HID_BPF ?= udev-hid-bpf

ARCH         := $(shell uname -m)
MULTIARCH    := /usr/include/$(ARCH)-linux-gnu
EXTRA_INC    := $(if $(wildcard $(MULTIARCH)),-idirafter $(MULTIARCH))

CFLAGS       := -std=gnu11 -fno-stack-protector -O2 -target bpf -g -Wall -Werror -c \
                -fms-extensions -Wno-microsoft-anon-tag \
                -D__$(ARCH)__ $(EXTRA_INC) -I$(BUILD) -Ibpf

PREFIX       ?= /usr
MODPROBE_DST := /etc/modprobe.d/hitscan-hyperlight.conf

all: $(OBJ)

$(BUILD):
	mkdir -p $@

$(VMLINUX): | $(BUILD)
ifeq ($(VMLINUX_H),)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@
else
	cp "$(VMLINUX_H)" $@
endif

$(UNSTRIP): $(SRC) bpf/*.h $(VMLINUX)
	$(CLANG) $(CFLAGS) -o $@ $<

$(OBJ): $(UNSTRIP)
	@if command -v $(BPFTOOL) >/dev/null 2>&1; then \
		$(BPFTOOL) gen object $@ $<; \
	else \
		cp $< $@ && $(LLVM_STRIP) -g $@; \
	fi

# Attach to any currently plugged-in Hitscan USB Receiver (3770:0200).
# Non-persistent across unplug/reboot.
test: $(OBJ)
	@found=0; \
	for dev in /sys/bus/hid/devices/0003:3770:0200.*; do \
		[ -e "$$dev" ] || continue; \
		found=1; \
		echo "probing $$dev"; \
		sudo $(UDEV_HID_BPF) --verbose add "$$dev" "$(abspath $(OBJ))" || true; \
	done; \
	if [ "$$found" -eq 0 ]; then \
		echo "No Hitscan USB Receiver (3770:0200) found under /sys/bus/hid/devices/"; \
		exit 1; \
	fi
	@sleep 2; ls -d /sys/class/power_supply/hid-*battery* 2>/dev/null || echo "No HID battery power_supply found yet"

install: $(OBJ)
	sudo $(MAKE) PREFIX=$(PREFIX) install-package
	-sudo rm -f /etc/udev-hid-bpf/$(NAME).bpf.o /etc/udev/rules.d/*$(NAME)*.rules
	sudo udevadm control --reload
	@echo "Installed $(NAME).bpf.o and udev rules."
	@echo "Re-plug the receiver or run: sudo udevadm trigger -c change -s input && sudo udevadm trigger -c add -s hid"

# Staged installation for distro packages (e.g. Arch PKGBUILD).
install-package: $(OBJ)
	install -Dm644 $(OBJ) "$(DESTDIR)$(PREFIX)/lib/firmware/hid/bpf/$(NAME).bpf.o"
	install -Dm755 udev/hitscan-hyperlight-hid-bpf \
		"$(DESTDIR)$(PREFIX)/lib/udev/hitscan-hyperlight-hid-bpf"
	install -Dm644 udev/82-hid-bpf-hitscan-hyperlight.rules \
		"$(DESTDIR)$(PREFIX)/lib/udev/rules.d/82-hid-bpf-hitscan-hyperlight.rules"
	install -Dm644 README.md \
		"$(DESTDIR)$(PREFIX)/share/doc/hitscan-hyperlight-hid-bpf/README.md"
	install -Dm644 modprobe/hitscan-hyperlight.conf \
		"$(DESTDIR)$(PREFIX)/share/doc/hitscan-hyperlight-hid-bpf/hitscan-hyperlight.conf"

arch-pkg: $(OBJ)
	./arch/build-pkg.sh

# Optional: force usbhid to always poll the interrupt IN endpoint even on
# headless systems where no Wayland/X11 compositor opens the evdev node.
install-headless-quirk:
	sudo install -m 0644 modprobe/hitscan-hyperlight.conf $(MODPROBE_DST)
	@echo "Installed $(MODPROBE_DST). Reload usbhid or reboot to apply."

uninstall:
	-for dev in /sys/bus/hid/devices/0003:3770:0100.* /sys/bus/hid/devices/0003:3770:0200.*; do \
		[ -e "$$dev" ] && sudo $(UDEV_HID_BPF) remove "$$dev" >/dev/null 2>&1 || true; \
	done
	-sudo rm -f $(PREFIX)/lib/firmware/hid/bpf/$(NAME).bpf.o \
		$(PREFIX)/lib/udev/hitscan-hyperlight-hid-bpf \
		$(PREFIX)/lib/udev/rules.d/82-hid-bpf-hitscan-hyperlight.rules \
		/etc/udev-hid-bpf/$(NAME).bpf.o \
		/etc/udev/rules.d/*$(NAME)*.rules
	-sudo rm -f $(MODPROBE_DST)
	sudo udevadm control --reload

clean:
	rm -rf $(BUILD)

.PHONY: all test install install-package arch-pkg install-headless-quirk uninstall clean
