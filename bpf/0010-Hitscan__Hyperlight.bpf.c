// SPDX-License-Identifier: GPL-2.0-only
/*
 * HID-BPF driver for the Hitscan Hyperlight gaming mouse.
 *
 * Exposes native Linux battery reporting (capacity and charging status)
 * through hid-input / power_supply / UPower without a kernel module or
 * userspace daemon.
 *
 * Protocol documented by https://github.com/sopparus/hitscan-battery:
 *
 *   USB IDs:
 *     3770:0200 - 2.4 GHz wireless receiver (exposes battery level)
 *     3770:0100 - wired / cable mode (presence indicates charging only; never
 *                 attached as a separate battery device)
 *
 *   Vendor interface (interface 1) uses 17-byte Report ID 0x08 frames:
 *     byte 0      : 0x08 (report ID)
 *     byte 1      : command code (0x04 = battery query)
 *     bytes 2..15 : payload
 *     byte 16     : checksum = (0x55 - sum(bytes[0..15])) & 0xFF
 *
 *   Battery query (Output Report 0x08 via SET_REPORT):
 *     08 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 49
 *
 *   Battery reply (Input Report 0x08 on interrupt IN):
 *     08 04 00 00 00 02 NN CH ST XX 00 00 00 00 00 00 CC
 *       byte 5 : 0x02 (payload length)
 *       byte 6 : battery percentage (0..100, moves in 5 % steps)
 *       byte 7 : charging flag (0x00 = discharging, 0x01 = charging)
 *
 * How this driver works:
 *   1. probe() walks the HID report descriptor items and binds only to the
 *      vendor interface (Usage Page >= 0xFF00 and Report ID 0x08) on the
 *      wireless receiver (3770:0200).
 *   2. hid_rdesc_fixup appends a synthetic Consumer Control / Battery System
 *      collection (Report ID 0xF2) so hid-input creates a power_supply while
 *      keeping all original vendor reports intact.  It also arms an in-kernel
 *      bpf_timer + bpf_wq loop that periodically sends the 0x04 battery query
 *      via hid_bpf_hw_request(HID_OUTPUT_REPORT, HID_REQ_SET_REPORT).
 *   3. hid_device_event validates incoming 0x08/0x04 replies, injects a
 *      synthetic 3-byte Report ID 0xF2 event via hid_bpf_try_input_report(),
 *      and restores the original 17-byte 0x08 frame so hidraw userspace tools
 *      continue to work untouched.
 *   4. hid_hw_output_report intercepts synthetic 3-byte Report ID 0xF2
 *      charging-state signals ([0xF2, 0|1, 0x5A]) sent by the udev helper
 *      when the wired USB interface (3770:0100) is plugged/unplugged, updating
 *      only the charging flag on the receiver's power_supply without ever
 *      touching the hardware or replacing the receiver's battery percentage.
 *
 * Requires Linux 6.11+ (struct_ops HID-BPF, bpf_wq, hid_bpf_try_input_report).
 */

#include "vmlinux.h"
#include "hid_bpf.h"
#include "hid_bpf_helpers.h"
#include <bpf/bpf_tracing.h>

#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC			1
#endif

#define VID_HITSCAN			0x3770
#define PID_HYPERLIGHT_USB		0x0100	/* wired / cable mode */
#define PID_HYPERLIGHT_DONGLE		0x0200	/* 2.4 GHz wireless receiver */

#define PROTOCOL_REPORT_ID		0x08
#define FRAME_LEN			17
#define CMD_BATTERY			0x04
#define CHECKSUM_BASE			0x55
#define BATTERY_QUERY_CSUM		0x49	/* (0x55 - 0x08 - 0x04) & 0xFF */

/* Synthetic input report ID appended to the vendor descriptor */
#define BATTERY_REPORT_ID		0xF2
#define BATTERY_REPORT_LEN		3	/* [0]=0xF2, [1]=level, [2]=charging */

/* Synthetic hidraw output signal from udev when 3770:0100 connects/disconnects */
#define CHARGING_SIGNAL_MAGIC		0x5A	/* [0]=0xF2, [1]=0|1, [2]=0x5A */

/* Polling intervals */
#define NSEC_PER_MSEC			1000000ULL
#define INITIAL_POLL_DELAY_NS		(1500ULL * NSEC_PER_MSEC)
#define RETRY_POLL_INTERVAL_NS		(5000ULL * NSEC_PER_MSEC)
#define NORMAL_POLL_INTERVAL_NS		(30000ULL * NSEC_PER_MSEC)

HID_BPF_CONFIG(
	HID_DEVICE(BUS_USB, HID_GROUP_GENERIC, VID_HITSCAN, PID_HYPERLIGHT_DONGLE)
);

/*
 * Appended to the original vendor report descriptor without modifying any
 * existing collections or report IDs.
 */
static const __u8 battery_rdesc[] = {
	0x05, 0x0c,		/* Usage Page (Consumer)                  */
	0x09, 0x01,		/* Usage (Consumer Control)               */
	0xa1, 0x01,		/* Collection (Application)               */
	0x85, BATTERY_REPORT_ID,/*  Report ID (0xF2)                      */
	/*
	 * Wrapping the battery fields in Digitizers / Stylus (Physical) makes
	 * hid-input set bat->avoid_query = true so it never issues an invalid
	 * GET_REPORT for synthetic report ID 0xF2.  Using Battery System (0x85)
	 * rather than Digitizers (0x0D) for Absolute State of Charge also
	 * ensures a genuine 0 % reading is not dropped by hid-input.
	 */
	0x05, 0x0d,		/*  Usage Page (Digitizers)               */
	0x09, 0x20,		/*  Usage (Stylus)                        */
	0xa1, 0x00,		/*  Collection (Physical)                 */
	/* Byte 1: Battery percentage (0..100 %) */
	0x05, 0x85,		/*   Usage Page (Battery System)          */
	0x09, 0x65,		/*   Usage (Absolute State of Charge)     */
	0x15, 0x00,		/*   Logical Minimum (0)                  */
	0x25, 0x64,		/*   Logical Maximum (100)                */
	0x75, 0x08,		/*   Report Size (8)                      */
	0x95, 0x01,		/*   Report Count (1)                     */
	0x81, 0x02,		/*   Input (Data,Var,Abs)                 */
	/* Byte 2, bit 0: Charging flag (0 = discharging, 1 = charging) */
	0x09, 0x44,		/*   Usage (Charging)                     */
	0x15, 0x00,		/*   Logical Minimum (0)                  */
	0x25, 0x01,		/*   Logical Maximum (1)                  */
	0x75, 0x01,		/*   Report Size (1)                      */
	0x95, 0x01,		/*   Report Count (1)                     */
	0x81, 0x02,		/*   Input (Data,Var,Abs)                 */
	0xc0,			/*  End Collection (Physical)             */
	/*
	 * Byte 2, bit 1: Always-0 Consumer key (AC Properties -> KEY_PROPS) so
	 * hidinput_has_been_populated() succeeds even if the vendor interface
	 * has no other standard input usages.  This ensures HID_CLAIMED_INPUT
	 * is set and lets libinput/logind open the interface so usbhid keeps
	 * polling the interrupt IN endpoint.
	 */
	0x05, 0x0c,		/*  Usage Page (Consumer)                 */
	0x0a, 0x09, 0x02,	/*  Usage (AC Properties)                 */
	0x15, 0x00,		/*  Logical Minimum (0)                   */
	0x25, 0x01,		/*  Logical Maximum (1)                   */
	0x75, 0x01,		/*  Report Size (1)                       */
	0x95, 0x01,		/*  Report Count (1)                      */
	0x81, 0x02,		/*  Input (Data,Var,Abs)                  */
	/* Byte 2, bits 2..7: Constant padding */
	0x75, 0x06,		/*  Report Size (6)                       */
	0x95, 0x01,		/*  Report Count (1)                      */
	0x81, 0x03,		/*  Input (Cnst,Var,Abs)                  */
	0xc0,			/* End Collection (Application)           */
};

struct poll_state {
	struct bpf_timer timer;
	struct bpf_wq wq;
	__u32 hid_id;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct poll_state);
} poll_map SEC(".maps");

static __u8 has_battery_reading;
static __u8 last_level;
static __u8 last_hw_charging;
static __u8 wired_charging;

static int poll_wq_cb(void *map, int *key, void *value)
{
	struct poll_state *st = value;
	struct hid_bpf_ctx *hctx;
	__u8 query[FRAME_LEN] = {
		PROTOCOL_REPORT_ID,
		CMD_BATTERY,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		BATTERY_QUERY_CSUM,
	};
	__u64 next_ns;

	hctx = hid_bpf_allocate_context(st->hid_id);
	if (!hctx)
		return 0; /* device disconnected: stop polling */

	/*
	 * The mouse expects SET_REPORT on Output Report 0x08 (bmRequestType
	 * 0x21, bRequest 0x09, wValue 0x0208, wLength 17).  The reply arrives
	 * asynchronously on the interrupt IN endpoint and is handled by
	 * hitscan_device_event().
	 */
	hid_bpf_hw_request(hctx, query, sizeof(query),
			   HID_OUTPUT_REPORT, HID_REQ_SET_REPORT);

	hid_bpf_release_context(hctx);

	next_ns = has_battery_reading ? NORMAL_POLL_INTERVAL_NS
				      : RETRY_POLL_INTERVAL_NS;
	bpf_timer_start(&st->timer, next_ns, 0);

	return 0;
}

static int poll_timer_cb(void *map, int *key, void *value)
{
	struct poll_state *st = value;

	bpf_wq_start(&st->wq, 0);
	return 0;
}

static __always_inline void start_battery_polling(__u32 hid_id)
{
	__u32 key = 0;
	struct poll_state *st;
	int err;

	st = bpf_map_lookup_elem(&poll_map, &key);
	if (!st)
		return;

	st->hid_id = hid_id;

	err = bpf_timer_init(&st->timer, &poll_map, CLOCK_MONOTONIC);
	if (err && err != -EBUSY)
		return;

	err = bpf_wq_init(&st->wq, &poll_map, 0);
	if (err && err != -EBUSY)
		return;

	if (bpf_timer_set_callback(&st->timer, poll_timer_cb))
		return;

	if (bpf_wq_set_callback(&st->wq, poll_wq_cb, 0))
		return;

	bpf_timer_start(&st->timer, INITIAL_POLL_DELAY_NS, 0);
}

SEC(HID_BPF_RDESC_FIXUP)
int BPF_PROG(hitscan_fix_rdesc, struct hid_bpf_ctx *hctx)
{
	__s32 rdesc_size = hctx->size;
	__u8 *tail;

	if (rdesc_size <= 0 ||
	    rdesc_size > HID_MAX_DESCRIPTOR_SIZE - (int)sizeof(battery_rdesc))
		return 0;

	tail = hid_bpf_get_data(hctx, (unsigned int)rdesc_size,
				sizeof(battery_rdesc));
	if (!tail)
		return 0;

	__builtin_memcpy(tail, battery_rdesc, sizeof(battery_rdesc));

	/*
	 * Arming the timer here keeps poll_map referenced by the pinned
	 * struct_ops program for the exact lifetime of the attached device.
	 * On detach or unplug, the kernel automatically cancels both the
	 * bpf_timer and bpf_wq when poll_map's user reference count hits zero.
	 */
	start_battery_polling(hctx->hid->id);

	return rdesc_size + sizeof(battery_rdesc);
}

SEC(HID_BPF_DEVICE_EVENT)
int BPF_PROG(hitscan_device_event, struct hid_bpf_ctx *hctx,
	     enum hid_report_type report_type, __u64 source)
{
	__u8 orig[FRAME_LEN];
	__u8 bat_report[BATTERY_REPORT_LEN];
	__u8 *data;
	__u8 sum = 0;
	__u8 level, charging;
	int i;

	if (report_type != HID_INPUT_REPORT || hctx->size != FRAME_LEN)
		return 0;

	data = hid_bpf_get_data(hctx, 0, FRAME_LEN);
	if (!data)
		return 0;

	if (data[0] != PROTOCOL_REPORT_ID || data[1] != CMD_BATTERY)
		return 0;

	/* Real battery replies carry byte 5 = 0x02; reject zeroed echoes */
	if (data[5] < 0x02)
		return 0;

	/* Verify checksum: (0x55 - sum(bytes[0..15])) & 0xFF */
	#pragma unroll
	for (i = 0; i < FRAME_LEN - 1; i++)
		sum += data[i];

	if ((__u8)(CHECKSUM_BASE - sum) != data[FRAME_LEN - 1])
		return 0;

	level = data[6];
	charging = data[7];
	if (level > 100 || charging > 1)
		return 0;

	last_level = level;
	last_hw_charging = charging;

	/*
	 * Save the hardware frame before injecting the synthetic battery
	 * report: hid_bpf_try_input_report() re-enters
	 * dispatch_hid_bpf_device_event(), which zeroes and overwrites the
	 * shared hdev->bpf.device_data buffer.
	 */
	__builtin_memcpy(orig, data, FRAME_LEN);

	bat_report[0] = BATTERY_REPORT_ID;
	bat_report[1] = level;
	bat_report[2] = wired_charging ? 1 : charging;

	if (hid_bpf_try_input_report(hctx, HID_INPUT_REPORT,
				     bat_report, sizeof(bat_report)) == 0)
		has_battery_reading = 1;

	/* Restore original 0x08 report so hidraw userspace tools keep working */
	data = hid_bpf_get_data(hctx, 0, FRAME_LEN);
	if (data)
		__builtin_memcpy(data, orig, FRAME_LEN);

	return 0;
}

SEC(HID_BPF_HW_OUTPUT_REPORT)
int BPF_PROG(hitscan_hw_output_report, struct hid_bpf_ctx *hctx, __u64 source)
{
	__u8 *data;
	__u8 bat_report[BATTERY_REPORT_LEN];
	__u32 key = 0;
	struct poll_state *st;

	if (hctx->size != BATTERY_REPORT_LEN)
		return 0;

	data = hid_bpf_get_data(hctx, 0, BATTERY_REPORT_LEN);
	if (!data)
		return 0;

	if (data[0] != BATTERY_REPORT_ID || data[2] != CHARGING_SIGNAL_MAGIC ||
	    data[1] > 1)
		return 0;

	wired_charging = data[1];

	if (has_battery_reading) {
		bat_report[0] = BATTERY_REPORT_ID;
		bat_report[1] = last_level;
		bat_report[2] = wired_charging ? 1 : last_hw_charging;
		hid_bpf_try_input_report(hctx, HID_INPUT_REPORT,
					 bat_report, sizeof(bat_report));
	}

	st = bpf_map_lookup_elem(&poll_map, &key);
	if (st)
		bpf_timer_start(&st->timer, INITIAL_POLL_DELAY_NS, 0);

	/* Consume the synthetic signal; never forward Report ID 0xF2 to USB */
	return BATTERY_REPORT_LEN;
}

HID_BPF_OPS(hitscan_hyperlight) = {
	.hid_rdesc_fixup = (void *)hitscan_fix_rdesc,
	.hid_device_event = (void *)hitscan_device_event,
	.hid_hw_output_report = (void *)hitscan_hw_output_report,
};

static __u8 rdesc_buf[HID_MAX_DESCRIPTOR_SIZE];

SEC("syscall")
int probe(struct hid_bpf_probe_args *ctx)
{
	struct hid_bpf_ctx *hctx;
	const __u8 *dev_rdesc;
	__u32 rdesc_size;
	__u32 next_item = 0;
	__u32 i;
	int err;
	bool has_vendor_page = false;
	bool has_report_08 = false;
	bool has_collision = false;

	hctx = hid_bpf_allocate_context(ctx->hid);
	if (!hctx) {
		ctx->retval = -EINVAL;
		return 0;
	}

	dev_rdesc = hctx->hid->dev_rdesc;
	rdesc_size = hctx->hid->dev_rsize;

	if (!dev_rdesc || rdesc_size == 0 ||
	    rdesc_size > HID_MAX_DESCRIPTOR_SIZE - sizeof(battery_rdesc)) {
		hid_bpf_release_context(hctx);
		ctx->retval = -EINVAL;
		return 0;
	}

	/*
	 * Copy the hardware report descriptor into a .bss buffer
	 * (PTR_TO_MAP_VALUE) because the BPF verifier forbids variable-offset
	 * reads directly on PTR_TO_CTX (ctx->rdesc).
	 */
	err = bpf_probe_read_kernel(rdesc_buf, rdesc_size, dev_rdesc);
	hid_bpf_release_context(hctx);
	if (err) {
		ctx->retval = -EINVAL;
		return 0;
	}

	/*
	 * Walk HID report descriptor items to match only the vendor interface
	 * (interface 1): it must contain a vendor-defined Usage Page (>= 0xFF00)
	 * and Report ID 0x08, and must not already use synthetic Report ID 0xF2.
	 */
	bpf_for(i, 0, HID_MAX_DESCRIPTOR_SIZE) {
		__u8 b;

		if (i >= rdesc_size)
			break;
		if (i < next_item)
			continue;

		b = rdesc_buf[i];

		if (b == 0xfe) {
			/* Long item: header (1) + data_size (1) + tag (1) + data */
			if (i + 1 >= rdesc_size ||
			    i + 1 >= HID_MAX_DESCRIPTOR_SIZE)
				break;
			next_item = i + 3 + rdesc_buf[i + 1];
		} else {
			__u32 size_code = b & 0x03;
			__u32 data_len = (size_code == 3) ? 4 : size_code;

			next_item = i + 1 + data_len;

			/* Usage Page (Global, tag 0x0) with 2-byte page >= 0xFF00 */
			if ((b & 0xfc) == 0x04 && data_len == 2 &&
			    i + 2 < rdesc_size &&
			    i + 2 < HID_MAX_DESCRIPTOR_SIZE) {
				if (rdesc_buf[i + 2] == 0xff)
					has_vendor_page = true;
			}

			/* Report ID (Global, tag 0x8, 1-byte ID) */
			if (b == 0x85 &&
			    i + 1 < rdesc_size &&
			    i + 1 < HID_MAX_DESCRIPTOR_SIZE) {
				__u8 rid = rdesc_buf[i + 1];

				if (rid == PROTOCOL_REPORT_ID)
					has_report_08 = true;
				else if (rid == BATTERY_REPORT_ID)
					has_collision = true;
			}
		}
	}

	if (has_vendor_page && has_report_08 && !has_collision)
		ctx->retval = 0;
	else
		ctx->retval = -EINVAL;

	return 0;
}

char _license[] SEC("license") = "GPL";
