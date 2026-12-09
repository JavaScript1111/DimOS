# DFRoot Safety Guard — fail-closed preflight for DFRoot

> **Scope:** this checkout is SerenityOS, not DFRoot. No DFRoot source is
> present here. This folder contains an integration bundle for the upstream
> [diabl0w/DFRoot](https://github.com/diabl0w/DFRoot): new guard sources,
> an optional read-only device-check script, tests, and patches. It does not
> modify SerenityOS itself and is not compiled into this repository.

## Safety statement

No userspace preflight can make an exploit incapable of causing a kernel panic
or reboot. A panic can still occur inside the exploit due to a race, an
unmodelled vendor kernel change, an incorrect KMI/config assumption, or a bug
in the exploit itself. **The only way to make exploit-induced reboot risk
zero is not to run the exploit.** The changes here reduce avoidable risk and
fail closed when safety cannot be established; consequently, many real
phones will be rejected if they do not expose kernel config or battery data.
Do not weaken those blocks just to make a device pass.

No patch in this bundle writes system partitions. Keep DFRoot's RO partition
protection enabled and do not use tools/modules that write `/boot`, `/system`,
`/vendor`, `super`, or other system partitions. Samsung Knox warnings concern
irreversible warranty/security-state changes, not a guaranteed hard brick.

## Risks addressed

1. **Guard before the exploit:** patch `0001` calls the C preflight at the
   beginning of `main()`, before `setup()`/`exploit()` and therefore before
   page-cache manipulation. The Java preflight is also called before asset
   staging/IpSec setup. The native check remains a second line of defence.
2. **Exact supported KMI only:** rejects non-GKI and unsupported kernels;
   fallback `.ko` selection (same kernel version but different Android
   release) is blocked. The KMI table must still be confirmed against the
   exact upstream module artifacts.
3. **Kernel module compatibility:** requires a readable kernel config with
   explicit `CONFIG_CFI_CLANG=y`, `CONFIG_SHADOW_CALL_STACK=y`,
   `CONFIG_MODULES=y`, and `CONFIG_KALLSYMS=y`. Missing, ambiguous, `n`, `m`,
   or unreadable values block. The Android CMake patch enables zlib so the
   native guard can inspect `/proc/config.gz`; plain config files are also
   tried. Inputs are capped at 1 MiB and oversized/malformed data fails closed.
4. **Repeat execution:** blocks if `/dev/df` already exists, to avoid running
   the exploit again after a previous successful hook.
5. **Battery:** blocks if no standard battery-capacity sysfs path is readable
   or the reported level is below 20%.
6. **Security patch level:** C, Java, and the script require a maintainer-
   verified CVE fix threshold. It is **unset by default, so exploitation is
   blocked on every device until that date is verified and configured in all
   three checks**. Missing patch-level data or a patch at/after that threshold
   also blocks. Never invent the threshold; confirm it against vendor/GKI
   release data.
7. **Autostart:** patches `0003*` remove Start on Boot, its receiver, and the
   boot-completed permission to avoid an exploit/root module being started
   automatically after reboot.

The device checker (`check_device.sh`) only reads system information and
never launches DFRoot. It intentionally uses the same strict conditions.

## Bundle files

- `kernel_guard.c` / `kernel_guard.h` — native preflight and pure testable
  parsers/evaluator.
- `KernelGuard.java` — Android-side preflight; keep its KMI list and checks
  synchronized with the native guard and exact module build configs.
- `check_device.sh` — read-only preflight for ADB/Termux.
- `patches/0001*` and `0002*` — native/Java integration and CMake zlib link.
- `patches/0003*` — remove automatic boot start.
- `tests/` — host unit tests for parsers/evaluator.

## Apply to a fresh DFRoot checkout

```sh
git clone https://github.com/diabl0w/DFRoot.git
cd DFRoot
cp /path/to/DimOS/DFRoot-SafetyGuard/kernel_guard.{c,h} app/src/main/jni/
cp /path/to/DimOS/DFRoot-SafetyGuard/KernelGuard.java app/src/main/java/df/root/
for p in /path/to/DimOS/DFRoot-SafetyGuard/patches/*.patch; do
    patch -p1 < "$p"
done
make
```

The patches were checked against a fresh upstream snapshot with `patch -p1`.
The full Android/NDK build must still be run by a maintainer with the project
SDK/NDK. The host environment used for this bundle does not contain the
Android toolchain, Java compiler, or zlib development headers, so this is not
represented as a full Android build verification.

Run host tests:

```sh
make -C DFRoot-SafetyGuard/tests clean test
```

The tests exercise the parser/evaluator, not Android filesystem access, the
kernel exploit, module loading, or device-specific kernel behaviour.

## Device check

```sh
adb push DFRoot-SafetyGuard/check_device.sh /sdcard/
adb shell sh /sdcard/check_device.sh
# or in Termux:
sh DFRoot-SafetyGuard/check_device.sh
```

Exit code 0 means only that the preflight observations matched the current
allowlist and required config/battery checks. It is **not** a guarantee that
running DFRoot is safe. Exit code 1 means blocked; do not bypass the block.

## Residual risks / required maintainer work

- Confirm the exact KMI-to-`.ko` mapping and expected CFI/SCS settings from
  each artifact build. Kernel release strings and KMI names alone do not
  establish binary compatibility.
- Build the Android app and native executable in the upstream CI toolchain;
  then test on disposable devices matching every supported KMI. No physical
  device testing was performed for this bundle.
- Confirm how `/dev/df` is represented across supported devices and whether
  the app process can read battery/config files. Unknown means block by
  design, not “probably safe.”
- A read-only check cannot eliminate TOCTOU races or vendor changes after
  checking. A kernel panic may still reboot the device.
- Back up important data and do not run on a device where an unexpected
  reboot or loss of access would be unacceptable.

## License

The new guard code is BSD-2-Clause. Upstream DFRoot is GPLv2; its source is
not copied here, only integration patches are included.
