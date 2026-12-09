/*
 * DFRoot Safety Guard — pre-flight compatibility check.
 *
 * Purpose: refuse to start the DirtyFrag exploit on a device that is
 * likely to hang / kernel-panic, BEFORE any page-cache patching happens.
 *
 * This header + kernel_guard.c are new code (BSD-2-Clause). They are meant
 * to be copied into a DFRoot checkout (app/src/main/jni/) and called from
 * main() in exp.c before setup()/exploit(). See README.md in this folder
 * and patches/ for the exact integration diffs.
 *
 * What is checked (all read-only, no memory writes):
 *   1. CPU architecture must be aarch64/arm64 (dfroot.ko is arm64-only).
 *   2. Kernel must be a GKI kernel whose KMI has a matching dfroot.ko
 *      (same whitelist as DFRoot's Makefile / select_ko_image()).
 *   3. Kernel config (/proc/config.gz, /proc/config, /boot/config-*) must
 *      be readable and match the dfroot.ko build expectations:
 *      CONFIG_CFI_CLANG, CONFIG_SHADOW_CALL_STACK, CONFIG_MODULES, and
 *      CONFIG_KALLSYMS must all be explicitly y. CFI/SCS mismatch can
 *      panic during module loading, so missing/mismatched data blocks.
 *      Fallback KOs are always BLOCKED.
 *   4. /dev/df must not already exist (a previous run may already have
 *      hooked init; re-running is refused).
 *   5. Battery status must be readable and at least 20%.
 *   6. A verified CVE fix threshold must be configured; until then the
 *      exploit is blocked. Patched/unknown patch levels also block.
 *
 * Honest limitation: this guard REDUCES the chance of a hang/reboot to
 * the minimum achievable from userspace, it does not make it zero. A
 * kernel panic inside the exploit itself (vendor hardening, a wrong
 * whitelist entry, a race) can still reboot the phone. These patches do
 * not write system partitions, but that does not guarantee recovery from
 * every possible failure. Never run on a device you cannot afford to
 * reboot, and keep a backup.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifndef DFROOT_KERNEL_GUARD_H
#define DFROOT_KERNEL_GUARD_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Verdicts returned by dfroot_guard_run() / dfroot_guard_evaluate(). */
#define DFROOT_GUARD_ALLOW 0
#define DFROOT_GUARD_BLOCK 1

/* Tri-state kernel-config value. */
#define DFROOT_GUARD_CFG_UNKNOWN (-1)
#define DFROOT_GUARD_CFG_NO 0
#define DFROOT_GUARD_CFG_YES 1
#define DFROOT_GUARD_CFG_MODULE 2

/*
 * Security-patch fix threshold for CVE-2026-43284 (DirtyFrag).
 * If ro.build.version.security_patch is >= this date, the running kernel
 * already contains the mitigation and the exploit cannot work — block
 * instead of patching page cache for nothing.
 *
 * MAINTAINER: set these to the verified year/month the CVE was fixed in
 * the relevant vendor/GKI kernels. 0/0 is intentionally fail-closed:
 * the guard blocks the exploit until this threshold is supplied.
 */
#define DFROOT_GUARD_FIX_PATCH_YEAR 0
#define DFROOT_GUARD_FIX_PATCH_MONTH 0

/* Parsed kernel config flags. Each field is a DFROOT_GUARD_CFG_* value. */
struct dfroot_guard_config {
    int cfi_clang;        /* CONFIG_CFI_CLANG */
    int shadow_call_stack;/* CONFIG_SHADOW_CALL_STACK */
    int arm64_ptr_auth;   /* CONFIG_ARM64_PTR_AUTH */
    int modules;          /* CONFIG_MODULES */
    int kallsyms;         /* CONFIG_KALLSYMS */
};

/* One supported KMI (kernel major.minor + Android release) and the config
 * the dfroot.ko built for it expects. Must stay in sync with the KMIS list
 * in DFRoot's top-level Makefile and select_ko_image() in exp.c. */
struct dfroot_guard_kmi {
    int android_release;
    int kernel_major;
    int kernel_minor;
    int expect_cfi; /* expected CONFIG_CFI_CLANG (GKI arm64: y) */
    int expect_scs; /* expected CONFIG_SHADOW_CALL_STACK (GKI arm64: y) */
};

/* Everything dfroot_guard_run() collects, for logging and for tests. */
struct dfroot_guard_report {
    char kernel_release[128]; /* uname -r */
    char machine[65];         /* uname -m (struct utsname field size) */
    char security_patch[16];  /* ro.build.version.security_patch, may be "" */
    int android_release;      /* parsed from kernel_release, 0 if absent */
    int kernel_major;
    int kernel_minor;
    int kmi_index;            /* exact KMI table index, or -1 */
    int kmi_fallback;         /* 1: only a same-kernel/different-Android KO exists */
    int patch_year;           /* parsed from security_patch, 0 if unknown */
    int patch_month;
    int config_available;     /* 1 if a kernel config file was read */
    struct dfroot_guard_config config;
    int arch_ok;              /* 1 if machine is aarch64/arm64 */
    int already_hooked;       /* 1 if /dev/df exists (previous run) */
    int battery_pct;          /* 0..100, or -1 if unknown */
    int warnings;             /* number of non-fatal warnings */
};

/*
 * Pure parsers — no I/O, safe to unit-test on a host machine.
 * Each returns 0 on success, -1 on failure.
 */

/* Parse a GKI uname -r string, e.g. "5.15.123-android13-8-g1a2b3c4".
 * Fails for non-GKI kernels such as "4.14.117" (no "android" part). */
int dfroot_guard_parse_kernel_release(const char *release,
                                      int *android_release,
                                      int *major, int *minor);

/* Parse "YYYY-MM-DD" (or "YYYY-MM") security patch level. */
int dfroot_guard_parse_security_patch(const char *patch, int *year, int *month);

/* Parse kernel config text (the decompressed contents of /proc/config.gz).
 * Unknown flags stay DFROOT_GUARD_CFG_UNKNOWN. Always returns 0. */
int dfroot_guard_parse_config_text(const char *text,
                                   struct dfroot_guard_config *out);

/* Look up (android, major, minor) in the supported-KMI table.
 * Returns the exact-match index, or -1. If no exact match exists but a KO
 * for the same kernel version under a different Android release exists
 * (the fallback select_ko_image() in exp.c would use), *fallback is set
 * to 1. *fallback may be NULL. */
int dfroot_guard_find_kmi(int android_release, int major, int minor,
                          int *fallback);

/* Combine a filled report into a verdict. fix_year/fix_month are the
 * security-patch fix threshold (0/0 = fail-closed). On BLOCK, a short
 * human-readable reason is written to reason[] (if non-NULL). */
int dfroot_guard_evaluate(const struct dfroot_guard_report *r,
                          int fix_year, int fix_month,
                          char *reason, size_t reason_len);

/*
 * I/O entry point: read uname, /proc/version, the security patch level
 * (getprop) and the kernel config, print a "[guard] ..." log, and return
 * DFROOT_GUARD_ALLOW or DFROOT_GUARD_BLOCK.
 *
 * Call this BEFORE any exploit activity (before patch_helper(), before
 * creating the IpSec transform). It performs no writes to memory or
 * partitions itself.
 */
int dfroot_guard_run(void);

#ifdef __cplusplus
}
#endif

#endif /* DFROOT_KERNEL_GUARD_H */
