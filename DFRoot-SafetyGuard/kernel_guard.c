/*
 * DFRoot Safety Guard — implementation. See kernel_guard.h for the design
 * notes and the honest limitations. BSD-2-Clause.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "kernel_guard.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/utsname.h>

#ifdef DFROOT_GUARD_HAVE_ZLIB
#include <zlib.h>
#endif

/* Supported KMIs. Keep in sync with KMIS in DFRoot's top-level Makefile
 * and with select_ko_image() in exp.c. GKI arm64 kernels ship with
 * CONFIG_CFI_CLANG=y and CONFIG_SHADOW_CALL_STACK=y; if a future KMI
 * differs, update its row (the dfroot.ko for it is built against that
 * KMI's DDK config, so the expectation must match the DDK, not the
 * device). */
static const struct dfroot_guard_kmi kKmis[] = {
    { 12, 5, 10, 1, 1 }, /* android12-5.10  */
    { 13, 5, 10, 1, 1 }, /* android13-5.10  */
    { 13, 5, 15, 1, 1 }, /* android13-5.15  */
    { 14, 5, 15, 1, 1 }, /* android14-5.15  */
    { 14, 6,  1, 1, 1 }, /* android14-6.1   */
    { 15, 6,  6, 1, 1 }, /* android15-6.6   */
    { 16, 6, 12, 1, 1 }, /* android16-6.12  */
    { 17, 6, 18, 1, 1 }, /* android17-6.18  */
};

int dfroot_guard_parse_kernel_release(const char *release,
                                      int *android_release,
                                      int *major, int *minor)
{
    if (!release || !android_release || !major || !minor)
        return -1;
    *android_release = 0;
    *major = 0;
    *minor = 0;
    int consumed = 0;
    if (sscanf(release, "%d.%d%n", major, minor, &consumed) != 2
        || consumed <= 0 || release[consumed] != '.')
        return -1;
    const char *m = strstr(release, "android");
    if (!m)
        return -1; /* non-GKI kernel (e.g. 4.14): no dfroot.ko exists */
    m += 7;
    if (*m < '0' || *m > '9')
        return -1;
    char *end = NULL;
    long android = strtol(m, &end, 10);
    if (android <= 0 || android > 100 || (*end != '-' && *end != '\0')
        || *major <= 0 || *major > 100 || *minor < 0 || *minor > 1000)
        return -1;
    *android_release = (int)android;
    return 0;
}

int dfroot_guard_parse_security_patch(const char *patch, int *year, int *month)
{
    if (!patch || !year || !month)
        return -1;
    *year = 0;
    *month = 0;
    size_t len = strlen(patch);
    if (len != 7 && len != 10)
        return -1;
    if (patch[4] != '-' || (len == 10 && patch[7] != '-'))
        return -1;
    for (size_t i = 0; i < len; ++i) {
        if (i == 4 || (len == 10 && i == 7))
            continue;
        if (patch[i] < '0' || patch[i] > '9')
            return -1;
    }
    *year = (patch[0] - '0') * 1000 + (patch[1] - '0') * 100
        + (patch[2] - '0') * 10 + (patch[3] - '0');
    *month = (patch[5] - '0') * 10 + (patch[6] - '0');
    if (*year < 2000 || *year > 2100 || *month < 1 || *month > 12)
        return -1;
    return 0;
}

/* Find one CONFIG_*=value line. Returns DFROOT_GUARD_CFG_* or UNKNOWN.
 * Matching is anchored at line starts so that a comment mentioning the
 * flag (or a longer name such as CONFIG_MODULES_USE_SIG) cannot produce
 * a false value. */
static int config_lookup(const char *text, const char *name)
{
    size_t name_len = strlen(name);
    int found = 0;
    int value = DFROOT_GUARD_CFG_UNKNOWN;
    const char *line = text;
    while (*line) {
        const char *eol = strchr(line, '\n');
        size_t line_len = eol ? (size_t)(eol - line) : strlen(line);
        int matched = 0;
        int current = DFROOT_GUARD_CFG_UNKNOWN;
        if (line_len >= name_len + 1 && strncmp(line, name, name_len) == 0
            && line[name_len] == '=') {
            matched = 1;
            if (line_len == name_len + 2) {
                char v = line[name_len + 1];
                if (v == 'y') current = DFROOT_GUARD_CFG_YES;
                else if (v == 'm') current = DFROOT_GUARD_CFG_MODULE;
                else if (v == 'n') current = DFROOT_GUARD_CFG_NO;
            }
        }
        /* "# CONFIG_X is not set" form. */
        static const char suffix[] = " is not set";
        if (line_len == name_len + 2 + sizeof(suffix) - 1
            && line[0] == '#' && line[1] == ' '
            && strncmp(line + 2, name, name_len) == 0
            && memcmp(line + 2 + name_len, suffix, sizeof(suffix) - 1) == 0) {
            matched = 1;
            current = DFROOT_GUARD_CFG_NO;
        }
        if (matched) {
            if (found)
                return DFROOT_GUARD_CFG_UNKNOWN; /* ambiguous config */
            found = 1;
            value = current;
        }
        if (!eol)
            break;
        line = eol + 1;
    }
    return value;
}

int dfroot_guard_parse_config_text(const char *text,
                                   struct dfroot_guard_config *out)
{
    if (!out)
        return -1;
    out->cfi_clang = DFROOT_GUARD_CFG_UNKNOWN;
    out->shadow_call_stack = DFROOT_GUARD_CFG_UNKNOWN;
    out->arm64_ptr_auth = DFROOT_GUARD_CFG_UNKNOWN;
    out->modules = DFROOT_GUARD_CFG_UNKNOWN;
    out->kallsyms = DFROOT_GUARD_CFG_UNKNOWN;
    if (!text)
        return 0;
    out->cfi_clang = config_lookup(text, "CONFIG_CFI_CLANG");
    out->shadow_call_stack = config_lookup(text, "CONFIG_SHADOW_CALL_STACK");
    out->arm64_ptr_auth = config_lookup(text, "CONFIG_ARM64_PTR_AUTH");
    out->modules = config_lookup(text, "CONFIG_MODULES");
    out->kallsyms = config_lookup(text, "CONFIG_KALLSYMS");
    return 0;
}

int dfroot_guard_find_kmi(int android_release, int major, int minor,
                          int *fallback)
{
    if (fallback)
        *fallback = 0;
    int fb = 0;
    size_t n = sizeof(kKmis) / sizeof(kKmis[0]);
    for (size_t i = 0; i < n; i++) {
        if (kKmis[i].kernel_major != major || kKmis[i].kernel_minor != minor)
            continue;
        if (kKmis[i].android_release == android_release)
            return (int)i;
        fb = 1; /* same kernel, different Android release */
    }
    if (fallback)
        *fallback = fb;
    return -1;
}

static void set_reason(char *reason, size_t len, const char *msg)
{
    if (reason && len > 0)
        snprintf(reason, len, "%s", msg);
}

int dfroot_guard_evaluate(const struct dfroot_guard_report *r,
                          int fix_year, int fix_month,
                          char *reason, size_t reason_len)
{
    char buf[192];

    if (!r) {
        set_reason(reason, reason_len, "empty guard report");
        return DFROOT_GUARD_BLOCK;
    }

    /* 1. Architecture: dfroot.ko is arm64-only. */
    if (!r->arch_ok) {
        snprintf(buf, sizeof(buf),
                 "unsupported architecture '%s' (need aarch64/arm64)",
                 r->machine);
        set_reason(reason, reason_len, buf);
        return DFROOT_GUARD_BLOCK;
    }

    /* 2. GKI + supported KMI. Without this there is no matching
     *    dfroot.ko, and loading a wrong-KO module is exactly what
     *    panics the kernel. */
    if (r->android_release <= 0 || r->kernel_major <= 0) {
        snprintf(buf, sizeof(buf),
                 "not a GKI kernel (uname -r '%s' has no Android release)",
                 r->kernel_release);
        set_reason(reason, reason_len, buf);
        return DFROOT_GUARD_BLOCK;
    }
    if (r->kmi_index < 0 && !r->kmi_fallback) {
        snprintf(buf, sizeof(buf),
                 "unsupported kernel %d.%d (Android %d): no dfroot.ko for this KMI",
                 r->kernel_major, r->kernel_minor, r->android_release);
        set_reason(reason, reason_len, buf);
        return DFROOT_GUARD_BLOCK;
    }
    size_t kmi_count = sizeof(kKmis) / sizeof(kKmis[0]);
    if (r->kmi_index >= 0
        && ((size_t)r->kmi_index >= kmi_count
            || kKmis[r->kmi_index].android_release != r->android_release
            || kKmis[r->kmi_index].kernel_major != r->kernel_major
            || kKmis[r->kmi_index].kernel_minor != r->kernel_minor)) {
        set_reason(reason, reason_len, "inconsistent KMI report: refusing to select a module");
        return DFROOT_GUARD_BLOCK;
    }

    /* 3. Already hooked by a previous run: do not re-run. The hook
     *    lives in init's page cache; only a reboot clears it. */
    if (r->already_hooked) {
        set_reason(reason, reason_len,
                   "already hooked (/dev/df exists): reboot the phone to clear it, "
                   "do not run the exploit again");
        return DFROOT_GUARD_BLOCK;
    }

    /* 4. Never use a fallback KO: same kernel major/minor is not enough
     *    to establish ABI/config compatibility. */
    if (r->kmi_index < 0) {
        set_reason(reason, reason_len,
                   "fallback dfroot.ko is disabled: exact Android/KMI match required");
        return DFROOT_GUARD_BLOCK;
    }

    /* 5. Fail closed if battery status is unavailable or below 20%; an
     *    unexpected shutdown during the exploit can itself cause a reboot. */
    if (r->battery_pct < 20 || r->battery_pct > 100) {
        snprintf(buf, sizeof(buf),
                 "battery status unknown or too low (%d%%): require at least 20%%",
                 r->battery_pct);
        set_reason(reason, reason_len, buf);
        return DFROOT_GUARD_BLOCK;
    }

    /* 6. Require readable config and explicit agreement for every module
     *    loading prerequisite. Unknown is not treated as safe. */
    if (!r->config_available) {
        set_reason(reason, reason_len,
                   "kernel config unreadable: cannot verify module compatibility; blocked");
        return DFROOT_GUARD_BLOCK;
    }
    if (r->config.cfi_clang == DFROOT_GUARD_CFG_UNKNOWN
        || r->config.shadow_call_stack == DFROOT_GUARD_CFG_UNKNOWN
        || r->config.modules == DFROOT_GUARD_CFG_UNKNOWN
        || r->config.kallsyms == DFROOT_GUARD_CFG_UNKNOWN) {
        set_reason(reason, reason_len,
                   "required kernel config flags are unknown: cannot verify dfroot.ko; blocked");
        return DFROOT_GUARD_BLOCK;
    }
    {
        const struct dfroot_guard_kmi *kmi = &kKmis[r->kmi_index];
        if (r->config.modules != DFROOT_GUARD_CFG_YES) {
            set_reason(reason, reason_len,
                       "CONFIG_MODULES is not explicitly y: module loading is not verified");
            return DFROOT_GUARD_BLOCK;
        }
        if (r->config.kallsyms != DFROOT_GUARD_CFG_YES) {
            set_reason(reason, reason_len,
                       "CONFIG_KALLSYMS is not explicitly y: dfroot.ko symbol access is not verified");
            return DFROOT_GUARD_BLOCK;
        }
        if (kmi && r->config.cfi_clang != kmi->expect_cfi) {
            snprintf(buf, sizeof(buf),
                     "CONFIG_CFI_CLANG mismatch (kernel=%d, dfroot.ko expects %d): "
                     "loading the module would panic the kernel",
                     r->config.cfi_clang, kmi->expect_cfi);
            set_reason(reason, reason_len, buf);
            return DFROOT_GUARD_BLOCK;
        }
        if (r->config.shadow_call_stack != kmi->expect_scs) {
            snprintf(buf, sizeof(buf),
                     "CONFIG_SHADOW_CALL_STACK mismatch (kernel=%d, dfroot.ko expects %d): "
                     "loading the module would panic the kernel",
                     r->config.shadow_call_stack, kmi->expect_scs);
            set_reason(reason, reason_len, buf);
            return DFROOT_GUARD_BLOCK;
        }
    }

    /* 7. Fail closed until maintainers provide the verified vendor/GKI
     *    fix threshold. Without it we cannot safely distinguish patched
     *    devices from vulnerable ones before entering the exploit. */
    if (fix_year < 2000 || fix_year > 2100 || fix_month < 1 || fix_month > 12) {
        set_reason(reason, reason_len,
                   "verified CVE fix threshold is not configured; exploit disabled");
        return DFROOT_GUARD_BLOCK;
    }
    if (r->patch_year <= 0) {
        set_reason(reason, reason_len,
                   "security patch level unknown while a CVE fix threshold is configured");
        return DFROOT_GUARD_BLOCK;
    }
    if (fix_year > 0
        && (r->patch_year > fix_year
            || (r->patch_year == fix_year && r->patch_month >= fix_month))) {
        snprintf(buf, sizeof(buf),
                 "security patch %04d-%02d is at/after the CVE fix "
                 "(%04d-%02d): kernel already mitigated",
                 r->patch_year, r->patch_month, fix_year, fix_month);
        set_reason(reason, reason_len, buf);
        return DFROOT_GUARD_BLOCK;
    }

    return DFROOT_GUARD_ALLOW;
}

/* ---- I/O helpers (not unit-tested; the parsers above are) ---- */

static int read_file_capped(const char *path, char **out, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    char *buf = malloc(cap + 2);
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t n = fread(buf, 1, cap + 1, f);
    int failed = ferror(f);
    fclose(f);
    if (failed || n == 0 || n > cap || memchr(buf, '\0', n) != NULL) {
        free(buf);
        return -1;
    }
    buf[n] = '\0';
    *out = buf;
    return 0;
}

#ifdef DFROOT_GUARD_HAVE_ZLIB
static int read_gzip_capped(const char *path, char **out, size_t cap)
{
    gzFile f = gzopen(path, "rb");
    if (!f)
        return -1;
    char *buf = malloc(cap + 2);
    if (!buf) {
        gzclose(f);
        return -1;
    }
    /* Read one byte over the limit so oversized/truncated configs fail
     * closed; gzread returns int (negative on error), never cast unchecked. */
    int n = gzread(f, buf, (unsigned)(cap + 1));
    int close_result = gzclose(f);
    if (n <= 0 || (size_t)n > cap || close_result != Z_OK
        || memchr(buf, '\0', (size_t)n) != NULL) {
        free(buf);
        return -1;
    }
    buf[n] = '\0';
    *out = buf;
    return 0;
}
#endif

/* Return battery percentage or -1 when no trustworthy reading is available. */
static int read_battery_pct(void)
{
    static const char *const paths[] = {
        "/sys/class/power_supply/battery/capacity",
        "/sys/class/power_supply/battery1/capacity",
        "/sys/class/power_supply/bms/capacity",
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        FILE *f = fopen(paths[i], "r");
        if (!f)
            continue;
        int pct = -1;
        int valid = fscanf(f, "%d", &pct) == 1;
        fclose(f);
        if (valid && pct >= 0 && pct <= 100)
            return pct;
    }
    return -1;
}

static void read_security_patch(char *out, size_t len)
{
    out[0] = '\0';
    FILE *f = popen("getprop ro.build.version.security_patch", "r");
    if (!f)
        return;
    if (fgets(out, (int)len, f)) {
        size_t n = strlen(out);
        while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r'
                         || out[n - 1] == ' ' || out[n - 1] == '\t'))
            out[--n] = '\0';
    }
    pclose(f);
}

int dfroot_guard_run(void)
{
    struct dfroot_guard_report r;
    memset(&r, 0, sizeof(r));
    r.kmi_index = -1;
    r.config.cfi_clang = DFROOT_GUARD_CFG_UNKNOWN;
    r.config.shadow_call_stack = DFROOT_GUARD_CFG_UNKNOWN;
    r.config.arm64_ptr_auth = DFROOT_GUARD_CFG_UNKNOWN;
    r.config.modules = DFROOT_GUARD_CFG_UNKNOWN;
    r.config.kallsyms = DFROOT_GUARD_CFG_UNKNOWN;

    struct utsname u;
    if (uname(&u) == 0) {
        snprintf(r.kernel_release, sizeof(r.kernel_release), "%s", u.release);
        snprintf(r.machine, sizeof(r.machine), "%s", u.machine);
    }
    r.arch_ok = (strcmp(r.machine, "aarch64") == 0
                 || strcmp(r.machine, "arm64") == 0);

    if (dfroot_guard_parse_kernel_release(r.kernel_release,
                                          &r.android_release,
                                          &r.kernel_major,
                                          &r.kernel_minor) != 0) {
        r.android_release = 0;
    }

    read_security_patch(r.security_patch, sizeof(r.security_patch));
    if (dfroot_guard_parse_security_patch(r.security_patch,
                                          &r.patch_year,
                                          &r.patch_month) != 0) {
        r.patch_year = 0;
        r.patch_month = 0;
    }

    /* Kernel config: try the usual locations, first readable wins. */
    char *text = NULL;
    const char *config_src = NULL;
#ifdef DFROOT_GUARD_HAVE_ZLIB
    if (read_gzip_capped("/proc/config.gz", &text, 1u << 20) == 0)
        config_src = "/proc/config.gz";
#endif
    if (!text && read_file_capped("/proc/config", &text, 1u << 20) == 0)
        config_src = "/proc/config";
    if (!text) {
        char path[192];
        snprintf(path, sizeof(path), "/boot/config-%s", r.kernel_release);
        if (read_file_capped(path, &text, 1u << 20) == 0)
            config_src = path;
    }
    if (text) {
        dfroot_guard_parse_config_text(text, &r.config);
        r.config_available = 1;
        free(text);
    }

    r.kmi_index = dfroot_guard_find_kmi(r.android_release, r.kernel_major,
                                        r.kernel_minor, &r.kmi_fallback);

    r.already_hooked = (access("/dev/df", F_OK) == 0);
    r.battery_pct = read_battery_pct();

    char reason[192] = "";
    int verdict = dfroot_guard_evaluate(&r, DFROOT_GUARD_FIX_PATCH_YEAR,
                                        DFROOT_GUARD_FIX_PATCH_MONTH,
                                        reason, sizeof(reason));

    printf("[guard] kernel: %s (%s)\n", r.kernel_release, r.machine);
    printf("[guard] security patch: %s\n",
           r.security_patch[0] ? r.security_patch : "unknown");
    printf("[guard] battery: %s\n",
           r.battery_pct >= 0 ? "ok" : "unknown");
    if (r.battery_pct >= 0 && r.battery_pct < 20)
        printf("[guard] WARNING: battery low (%d%%), charge before running\n",
               r.battery_pct);
    if (r.kmi_index >= 0)
        printf("[guard] KMI: android%d-%d.%d (exact match)\n",
               r.android_release, r.kernel_major, r.kernel_minor);
    else if (r.kmi_fallback)
        printf("[guard] KMI: android%d-%d.%d (fallback KO for same kernel)\n",
               r.android_release, r.kernel_major, r.kernel_minor);
    else
        printf("[guard] KMI: none\n");
    if (r.config_available) {
        printf("[guard] config (%s): CFI=%d SCS=%d MODULES=%d KALLSYMS=%d\n",
               config_src ? config_src : "?",
               r.config.cfi_clang, r.config.shadow_call_stack,
               r.config.modules, r.config.kallsyms);
    } else {
        printf("[guard] BLOCK: kernel config is unreadable; module compatibility "
               "cannot be verified\n");
    }
    if (DFROOT_GUARD_FIX_PATCH_YEAR == 0)
        printf("[guard] BLOCK: verified security-patch fix threshold is not "
               "configured; exploit is disabled\n");
    if (verdict == DFROOT_GUARD_BLOCK)
        printf("[guard] BLOCKED: %s\n", reason);
    else
        printf("[guard] OK: device looks compatible\n");
    return verdict;
}
