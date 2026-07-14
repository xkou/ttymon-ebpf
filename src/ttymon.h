/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Shared definitions between BPF and userspace. */
#ifndef TTYMON_H
#define TTYMON_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define TTYMON_TTY_NAME_LEN 64
#define TTYMON_COMM_LEN     16
#define TTYMON_DATA_MAX     256

enum tty_dir {
	TTY_DIR_RX = 0, /* device -> host (receive) */
	TTY_DIR_TX = 1, /* host -> device (write)   */
};

struct tty_event {
	__u64 ts_ns;
	__u32 pid;
	__u32 tid;
	__u32 len;      /* original I/O length */
	__u32 data_len; /* bytes captured in data[] */
	__u8  dir;      /* enum tty_dir */
	__u8  pad[3];
	char  comm[TTYMON_COMM_LEN];
	char  tty_name[TTYMON_TTY_NAME_LEN];
	__u8  data[TTYMON_DATA_MAX];
};

/* Filter: empty name matches all TTYs; otherwise exact match on tty->name
 * (e.g. "ttyUSB0", without the /dev/ prefix).
 */
struct tty_filter {
	char name[TTYMON_TTY_NAME_LEN];
};

#endif /* TTYMON_H */
