package df.root;

import android.os.Build;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPInputStream;

/**
 * Fail-closed preflight before the native exploit. This is a risk reduction,
 * not a guarantee: a kernel bug/race inside the exploit can still panic.
 * Keep the KMI list and config expectations in sync with DFRoot's Makefile
 * and the exact dfroot.ko build artifacts.
 */
public final class KernelGuard {
    private static final int MAX_CONFIG_CHARS = 1 << 20;
    private static final int MIN_BATTERY_PERCENT = 20;
    // Keep unset until maintainers verify the affected vendor/GKI patch date.
    // An unset threshold intentionally disables exploitation (fail-closed).
    private static final int FIX_PATCH_YEAR = 0;
    private static final int FIX_PATCH_MONTH = 0;
    private static final int[][] KMIS = {
        {12, 5, 10}, {13, 5, 10}, {13, 5, 15}, {14, 5, 15},
        {14, 6, 1}, {15, 6, 6}, {16, 6, 12}, {17, 6, 18}
    };

    private KernelGuard() {}

    public static String check(IReporter reporter) {
        String arch = System.getProperty("os.arch", "");
        String kernelRelease = System.getProperty("os.version", "unknown");
        reporter.report("[guard] kernel: " + kernelRelease + " (" + arch + ")\n");
        reporter.report("[guard] security patch: " + Build.VERSION.SECURITY_PATCH + "\n");
        if (FIX_PATCH_YEAR < 2000 || FIX_PATCH_YEAR > 2100
                || FIX_PATCH_MONTH < 1 || FIX_PATCH_MONTH > 12) {
            return "verified CVE fix threshold is not configured; exploit disabled";
        }
        int[] patch = parseSecurityPatch(Build.VERSION.SECURITY_PATCH);
        if (patch == null) {
            return "security patch level unknown; cannot verify whether the exploit is fixed";
        }
        if (patch[0] > FIX_PATCH_YEAR
                || (patch[0] == FIX_PATCH_YEAR && patch[1] >= FIX_PATCH_MONTH)) {
            return "security patch is at/after the verified CVE fix; exploit blocked";
        }

        if (!"aarch64".equals(arch) && !"arm64".equals(arch)) {
            return "unsupported architecture '" + arch + "' (need aarch64/arm64)";
        }
        int[] ver = parseKernelRelease(kernelRelease);
        if (ver == null) {
            return "kernel release is not a recognized GKI release: " + kernelRelease;
        }
        int android = ver[0], major = ver[1], minor = ver[2];
        boolean exact = false;
        for (int[] kmi : KMIS) {
            if (kmi[0] == android && kmi[1] == major && kmi[2] == minor) {
                exact = true;
                break;
            }
        }
        if (!exact) {
            return "no exact dfroot.ko KMI match for android" + android + "-" + major + "." + minor
                    + "; fallback modules are disabled";
        }
        reporter.report("[guard] KMI: android" + android + "-" + major + "." + minor
                + " (exact match)\n");

        if (new File("/dev/df").exists()) {
            return "/dev/df already exists; exploit appears to have run, refusing to repeat";
        }

        int battery = readBatteryPercent();
        reporter.report("[guard] battery: " + (battery < 0 ? "unknown" : battery + "%") + "\n");
        if (battery < MIN_BATTERY_PERCENT) {
            return "battery status unknown or below " + MIN_BATTERY_PERCENT
                    + "%; charge the device and make status readable before running";
        }

        String config = readKernelConfig();
        if (config == null) {
            return "kernel config unreadable or larger than 1 MiB; cannot verify dfroot.ko compatibility";
        }
        String cfi = configLookup(config, "CONFIG_CFI_CLANG");
        String scs = configLookup(config, "CONFIG_SHADOW_CALL_STACK");
        String modules = configLookup(config, "CONFIG_MODULES");
        String kallsyms = configLookup(config, "CONFIG_KALLSYMS");
        reporter.report("[guard] config: CFI=" + printable(cfi) + " SCS=" + printable(scs)
                + " MODULES=" + printable(modules) + " KALLSYMS=" + printable(kallsyms) + "\n");
        if (!"y".equals(cfi) || !"y".equals(scs) || !"y".equals(modules)
                || !"y".equals(kallsyms)) {
            return "kernel config is missing required explicit y values for CFI, SCS, MODULES, KALLSYMS";
        }

        if ("samsung".equalsIgnoreCase(Build.MANUFACTURER)) {
            reporter.report("[guard] WARNING: do not unlock the bootloader or write system partitions; "
                    + "those actions may irreversibly trip Knox.\n");
        }
        reporter.report("[guard] preflight passed; exploit-time panic/reboot risk is not zero\n");
        return null;
    }

    private static String printable(String value) {
        return value == null ? "unknown" : value;
    }

    private static int[] parseSecurityPatch(String patch) {
        if (patch == null || (patch.length() != 7 && patch.length() != 10)
                || patch.charAt(4) != '-' || (patch.length() == 10 && patch.charAt(7) != '-')) {
            return null;
        }
        try {
            for (int i = 0; i < patch.length(); i++) {
                if (i == 4 || (patch.length() == 10 && i == 7)) continue;
                if (!Character.isDigit(patch.charAt(i))) return null;
            }
            int year = Integer.parseInt(patch.substring(0, 4));
            int month = Integer.parseInt(patch.substring(5, 7));
            if (year < 2000 || year > 2100 || month < 1 || month > 12) return null;
            return new int[]{year, month};
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static boolean digitsOnly(String value) {
        if (value.length() == 0) return false;
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) < '0' || value.charAt(i) > '9') return false;
        }
        return true;
    }

    private static int[] parseKernelRelease(String release) {
        if (release == null) return null;
        try {
            int dot = release.indexOf('.');
            if (dot <= 0 || !digitsOnly(release.substring(0, dot))) return null;
            int major = Integer.parseInt(release.substring(0, dot));
            int end = dot + 1;
            while (end < release.length() && Character.isDigit(release.charAt(end))) end++;
            if (end == dot + 1 || end >= release.length() || release.charAt(end) != '.') return null;
            int minor = Integer.parseInt(release.substring(dot + 1, end));
            int a = release.indexOf("android");
            if (a < 0) return null;
            int start = a + 7, aEnd = start;
            while (aEnd < release.length() && Character.isDigit(release.charAt(aEnd))) aEnd++;
            if (aEnd == start || (aEnd < release.length() && release.charAt(aEnd) != '-')) return null;
            int android = Integer.parseInt(release.substring(start, aEnd));
            if (android <= 0 || major <= 0 || minor < 0) return null;
            return new int[]{android, major, minor};
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String readKernelConfig() {
        String config = readConfigFile("/proc/config.gz", true);
        if (config != null) return config;
        config = readConfigFile("/proc/config", false);
        if (config != null) return config;
        return readConfigFile("/boot/config-" + System.getProperty("os.version", ""), false);
    }

    private static String readConfigFile(String path, boolean gzip) {
        try (FileInputStream file = new FileInputStream(path);
             InputStreamReader chars = new InputStreamReader(
                     gzip ? new GZIPInputStream(file) : file, StandardCharsets.UTF_8);
             BufferedReader reader = new BufferedReader(chars)) {
            StringBuilder result = new StringBuilder();
            char[] buffer = new char[4096];
            int count;
            while ((count = reader.read(buffer)) != -1) {
                if (result.length() + count > MAX_CONFIG_CHARS) return null;
                result.append(buffer, 0, count);
            }
            return result.length() == 0 ? null : result.toString();
        } catch (Exception e) {
            return null;
        }
    }

    private static String configLookup(String text, String name) {
        String found = null;
        String unset = "# " + name + " is not set";
        for (String line : text.split("\\n")) {
            String value = null;
            if (line.equals(unset)) value = "n";
            else if (line.startsWith(name + "=")) {
                String candidate = line.substring(name.length() + 1);
                if ("y".equals(candidate) || "n".equals(candidate) || "m".equals(candidate)) {
                    value = candidate;
                }
            }
            if (value != null) {
                if (found != null) return null; // ambiguous duplicate flag
                found = value;
            } else if (line.startsWith(name + "=")) {
                return null;
            }
        }
        return found;
    }

    private static int readBatteryPercent() {
        String[] paths = {
            "/sys/class/power_supply/battery/capacity",
            "/sys/class/power_supply/battery1/capacity",
            "/sys/class/power_supply/bms/capacity"
        };
        for (String path : paths) {
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    new FileInputStream(path), StandardCharsets.US_ASCII))) {
                String line = reader.readLine();
                if (line == null) continue;
                int value = Integer.parseInt(line.trim());
                if (value >= 0 && value <= 100) return value;
            } catch (Exception ignored) {
                // Try another standard power-supply path; unknown fails closed.
            }
        }
        return -1;
    }
}
