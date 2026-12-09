/*
 * Host unit tests for kernel_guard.c (pure parsers + evaluate only;
 * dfroot_guard_run() does I/O and is smoke-tested separately).
 *
 * Build & run:  make -C tests test
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "../kernel_guard.h"

#include <stdio.h>
#include <string.h>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        g_checks++;                                                     \
        if (!(cond)) {                                                  \
            g_failures++;                                               \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
        }                                                               \
    } while (0)

static void base_report(struct dfroot_guard_report *r)
{
    memset(r, 0, sizeof(*r));
    r->kmi_index = -1;
    r->config.cfi_clang = DFROOT_GUARD_CFG_UNKNOWN;
    r->config.shadow_call_stack = DFROOT_GUARD_CFG_UNKNOWN;
    r->config.arm64_ptr_auth = DFROOT_GUARD_CFG_UNKNOWN;
    r->config.modules = DFROOT_GUARD_CFG_UNKNOWN;
    r->config.kallsyms = DFROOT_GUARD_CFG_UNKNOWN;
    snprintf(r->machine, sizeof(r->machine), "aarch64");
    r->arch_ok = 1;
    r->battery_pct = 50;
    r->patch_year = 2025;
    r->patch_month = 12;
    r->already_hooked = 0;
    r->config_available = 1;
    r->config.cfi_clang = DFROOT_GUARD_CFG_YES;
    r->config.shadow_call_stack = DFROOT_GUARD_CFG_YES;
    r->config.modules = DFROOT_GUARD_CFG_YES;
    r->config.kallsyms = DFROOT_GUARD_CFG_YES;
}

static void test_parse_kernel_release(void)
{
    int andr, major, minor;

    CHECK(dfroot_guard_parse_kernel_release("5.10.198-android12-9-g1234",
                                            &andr, &major, &minor) == 0);
    CHECK(andr == 12 && major == 5 && minor == 10);

    CHECK(dfroot_guard_parse_kernel_release("5.15.123-android13-8-gabcdef",
                                            &andr, &major, &minor) == 0);
    CHECK(andr == 13 && major == 5 && minor == 15);

    CHECK(dfroot_guard_parse_kernel_release("6.1.43-android14-11-g123",
                                            &andr, &major, &minor) == 0);
    CHECK(andr == 14 && major == 6 && minor == 1);

    CHECK(dfroot_guard_parse_kernel_release("6.6.30-android15-2-g999",
                                            &andr, &major, &minor) == 0);
    CHECK(andr == 15 && major == 6 && minor == 6);

    CHECK(dfroot_guard_parse_kernel_release("6.12.0-android16-1-g1",
                                            &andr, &major, &minor) == 0);
    CHECK(andr == 16 && major == 6 && minor == 12);

    CHECK(dfroot_guard_parse_kernel_release("6.18.5-android17-1-g1",
                                            &andr, &major, &minor) == 0);
    CHECK(andr == 17 && major == 6 && minor == 18);

    /* Non-GKI kernels must fail: there is no dfroot.ko for them. */
    CHECK(dfroot_guard_parse_kernel_release("4.14.117", &andr, &major, &minor) != 0);
    CHECK(dfroot_guard_parse_kernel_release("4.19.157-perf-g123", &andr, &major, &minor) != 0);
    CHECK(dfroot_guard_parse_kernel_release("", &andr, &major, &minor) != 0);
    CHECK(dfroot_guard_parse_kernel_release(NULL, &andr, &major, &minor) != 0);
    CHECK(dfroot_guard_parse_kernel_release("5.15.123", &andr, &major, &minor) != 0);
    CHECK(dfroot_guard_parse_kernel_release("5.15x.123-android13-8", &andr, &major, &minor) != 0);
    CHECK(dfroot_guard_parse_kernel_release("5.15.123-androidx-8", &andr, &major, &minor) != 0);
    CHECK(dfroot_guard_parse_kernel_release("5.15.123-android13bad", &andr, &major, &minor) != 0);
}

static void test_parse_security_patch(void)
{
    int y, m;
    CHECK(dfroot_guard_parse_security_patch("2026-01-05", &y, &m) == 0);
    CHECK(y == 2026 && m == 1);
    CHECK(dfroot_guard_parse_security_patch("2025-12", &y, &m) == 0);
    CHECK(y == 2025 && m == 12);
    CHECK(dfroot_guard_parse_security_patch("", &y, &m) != 0);
    CHECK(dfroot_guard_parse_security_patch("unknown", &y, &m) != 0);
    CHECK(dfroot_guard_parse_security_patch("2026-13-01", &y, &m) != 0);
    CHECK(dfroot_guard_parse_security_patch("2026-01-extra", &y, &m) != 0);
    CHECK(dfroot_guard_parse_security_patch("2026-01-xx", &y, &m) != 0);
    CHECK(dfroot_guard_parse_security_patch(NULL, &y, &m) != 0);
}

static void test_parse_config(void)
{
    struct dfroot_guard_config c;
    const char *text =
        "# Linux/arm64 5.15.123 Kernel Configuration\n"
        "CONFIG_MODULES=y\n"
        "CONFIG_KALLSYMS=y\n"
        "CONFIG_CFI_CLANG=y\n"
        "CONFIG_SHADOW_CALL_STACK=y\n"
        "CONFIG_ARM64_PTR_AUTH=y\n"
        "CONFIG_SOMETHING_ELSE=y\n";
    CHECK(dfroot_guard_parse_config_text(text, &c) == 0);
    CHECK(c.cfi_clang == DFROOT_GUARD_CFG_YES);
    CHECK(c.shadow_call_stack == DFROOT_GUARD_CFG_YES);
    CHECK(c.arm64_ptr_auth == DFROOT_GUARD_CFG_YES);
    CHECK(c.modules == DFROOT_GUARD_CFG_YES);
    CHECK(c.kallsyms == DFROOT_GUARD_CFG_YES);

    const char *text_n =
        "# CONFIG_CFI_CLANG is not set\n"
        "CONFIG_SHADOW_CALL_STACK=n\n"
        "CONFIG_MODULES=m\n";
    CHECK(dfroot_guard_parse_config_text(text_n, &c) == 0);
    CHECK(c.cfi_clang == DFROOT_GUARD_CFG_NO);
    CHECK(c.shadow_call_stack == DFROOT_GUARD_CFG_NO);
    CHECK(c.modules == DFROOT_GUARD_CFG_MODULE);
    CHECK(c.kallsyms == DFROOT_GUARD_CFG_UNKNOWN);
    CHECK(c.arm64_ptr_auth == DFROOT_GUARD_CFG_UNKNOWN);

    CHECK(dfroot_guard_parse_config_text("", &c) == 0);
    CHECK(c.cfi_clang == DFROOT_GUARD_CFG_UNKNOWN);
    CHECK(dfroot_guard_parse_config_text(NULL, &c) == 0);
    CHECK(c.modules == DFROOT_GUARD_CFG_UNKNOWN);

    /* Line-anchoring: comments and longer names must not match. */
    const char *text_trap =
        "# CONFIG_CFI_CLANG=y is recommended for GKI\n"
        "CONFIG_MODULES_USE_SIG=y\n"
        "CONFIG_KALLSYMS_ALL=y\n";
    CHECK(dfroot_guard_parse_config_text(text_trap, &c) == 0);
    CHECK(c.cfi_clang == DFROOT_GUARD_CFG_UNKNOWN);
    CHECK(c.modules == DFROOT_GUARD_CFG_UNKNOWN);
    CHECK(c.kallsyms == DFROOT_GUARD_CFG_UNKNOWN);

    const char *duplicate =
        "CONFIG_CFI_CLANG=y\nCONFIG_CFI_CLANG=n\n"
        "CONFIG_SHADOW_CALL_STACK=y\nCONFIG_MODULES=y\nCONFIG_KALLSYMS=y\n";
    CHECK(dfroot_guard_parse_config_text(duplicate, &c) == 0);
    CHECK(c.cfi_clang == DFROOT_GUARD_CFG_UNKNOWN);
    CHECK(dfroot_guard_parse_config_text(
              "CONFIG_CFI_CLANG=y extra\nCONFIG_SHADOW_CALL_STACK=y\n"
              "CONFIG_MODULES=y\nCONFIG_KALLSYMS=y\n", &c) == 0);
    CHECK(c.cfi_clang == DFROOT_GUARD_CFG_UNKNOWN);
}

static void test_find_kmi(void)
{
    int fb = -1;
    CHECK(dfroot_guard_find_kmi(13, 5, 15, &fb) >= 0 && fb == 0);
    CHECK(dfroot_guard_find_kmi(14, 6, 1, &fb) >= 0 && fb == 0);
    CHECK(dfroot_guard_find_kmi(17, 6, 18, &fb) >= 0 && fb == 0);
    /* Same kernel, different Android release: fallback only. */
    CHECK(dfroot_guard_find_kmi(12, 5, 15, &fb) == -1 && fb == 1);
    CHECK(dfroot_guard_find_kmi(14, 5, 10, &fb) == -1 && fb == 1);
    /* Unsupported kernels. */
    CHECK(dfroot_guard_find_kmi(13, 5, 19, &fb) == -1 && fb == 0);
    CHECK(dfroot_guard_find_kmi(11, 4, 14, &fb) == -1 && fb == 0);
    CHECK(dfroot_guard_find_kmi(15, 6, 1, &fb) == -1 && fb == 1);
    /* NULL fallback pointer must be tolerated. */
    CHECK(dfroot_guard_find_kmi(13, 5, 15, NULL) >= 0);
    CHECK(dfroot_guard_find_kmi(13, 5, 19, NULL) == -1);
}

static void test_evaluate(void)
{
    struct dfroot_guard_report r;
    char reason[192];

    /* Happy path requires a verified threshold and a pre-fix security patch. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    snprintf(r.kernel_release, sizeof(r.kernel_release), "5.15.123-android13-8-g1");
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.config_available = 1;
    r.config.cfi_clang = DFROOT_GUARD_CFG_YES;
    r.config.shadow_call_stack = DFROOT_GUARD_CFG_YES;
    r.config.modules = DFROOT_GUARD_CFG_YES;
    r.config.kallsyms = DFROOT_GUARD_CFG_YES;
    CHECK(dfroot_guard_evaluate(&r, 2026, 3, reason, sizeof(reason)) == DFROOT_GUARD_ALLOW);

    r.kernel_minor = 10; /* reported KMI index no longer matches release */
    CHECK(dfroot_guard_evaluate(&r, 2026, 3, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "inconsistent KMI") != NULL);
    r.kernel_minor = 15;
    r.kmi_index = 999;
    CHECK(dfroot_guard_evaluate(&r, 2026, 3, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);

    /* Wrong architecture (e.g. x86_64 emulator). */
    base_report(&r);
    snprintf(r.machine, sizeof(r.machine), "x86_64");
    r.arch_ok = 0;
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = 0;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "architecture") != NULL);

    /* Non-GKI kernel (4.14). */
    base_report(&r);
    snprintf(r.kernel_release, sizeof(r.kernel_release), "4.14.117");
    r.android_release = 0;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "GKI") != NULL);

    /* Unsupported kernel version. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 19;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "unsupported kernel") != NULL);

    /* Fallback KO is blocked even with readable config. */
    base_report(&r);
    r.android_release = 12;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_fallback = 1;
    r.config_available = 1;
    r.config.cfi_clang = DFROOT_GUARD_CFG_YES;
    r.config.shadow_call_stack = DFROOT_GUARD_CFG_YES;
    r.config.modules = DFROOT_GUARD_CFG_YES;
    r.config.kallsyms = DFROOT_GUARD_CFG_YES;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "fallback") != NULL);

    /* Fallback KO WITHOUT readable config is also blocked. */
    base_report(&r);
    r.android_release = 12;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_fallback = 1;
    r.config_available = 0;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "fallback") != NULL);

    /* Already hooked by a previous run: blocked. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.already_hooked = 1;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "already hooked") != NULL);

    /* Unknown/low battery: blocked. Safe battery: may pass this check. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.battery_pct = 5;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "battery") != NULL);

    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.battery_pct = 50;
    CHECK(dfroot_guard_evaluate(&r, 2026, 3, reason, sizeof(reason)) == DFROOT_GUARD_ALLOW);

    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.battery_pct = -1;
    CHECK(dfroot_guard_evaluate(&r, 2026, 3, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    r.battery_pct = 101;
    CHECK(dfroot_guard_evaluate(&r, 2026, 3, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);

    /* CFI mismatch: this is the insmod-panic case, must block. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.config_available = 1;
    r.config.cfi_clang = DFROOT_GUARD_CFG_NO;
    r.config.shadow_call_stack = DFROOT_GUARD_CFG_YES;
    r.config.modules = DFROOT_GUARD_CFG_YES;
    r.config.kallsyms = DFROOT_GUARD_CFG_YES;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "CFI") != NULL);

    /* SCS mismatch: must block. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.config_available = 1;
    r.config.cfi_clang = DFROOT_GUARD_CFG_YES;
    r.config.shadow_call_stack = DFROOT_GUARD_CFG_NO;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "SHADOW_CALL_STACK") != NULL);

    /* MODULES=n / KALLSYMS=n: must block. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.config_available = 1;
    r.config.modules = DFROOT_GUARD_CFG_NO;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "MODULES") != NULL);

    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.config_available = 1;
    r.config.kallsyms = DFROOT_GUARD_CFG_NO;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "KALLSYMS") != NULL);

    /* Config unreadable or a required flag unknown: fail closed. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.config_available = 0;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "unreadable") != NULL);

    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.config.cfi_clang = DFROOT_GUARD_CFG_UNKNOWN;
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);

    /* Security patch at/after fix threshold: block. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.patch_year = 2026;
    r.patch_month = 5;
    CHECK(dfroot_guard_evaluate(&r, 2026, 3, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "mitigated") != NULL);

    /* Security patch before fix threshold: allow. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    r.patch_year = 2025;
    r.patch_month = 12;
    CHECK(dfroot_guard_evaluate(&r, 2026, 3, reason, sizeof(reason)) == DFROOT_GUARD_ALLOW);

    /* Unconfigured CVE threshold blocks by default. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    CHECK(dfroot_guard_evaluate(&r, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    CHECK(strstr(reason, "not configured") != NULL);

    /* NULL report: block, do not crash. */
    CHECK(dfroot_guard_evaluate(NULL, 0, 0, reason, sizeof(reason)) == DFROOT_GUARD_BLOCK);
    /* NULL reason buffer must be tolerated. */
    base_report(&r);
    r.android_release = 13;
    r.kernel_major = 5;
    r.kernel_minor = 15;
    r.kmi_index = dfroot_guard_find_kmi(13, 5, 15, NULL);
    CHECK(dfroot_guard_evaluate(&r, 2026, 3, NULL, 0) == DFROOT_GUARD_ALLOW);
}

int main(void)
{
    test_parse_kernel_release();
    test_parse_security_patch();
    test_parse_config();
    test_find_kmi();
    test_evaluate();
    printf("%d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0)
        printf("ALL TESTS PASSED\n");
    return g_failures ? 1 : 0;
}
