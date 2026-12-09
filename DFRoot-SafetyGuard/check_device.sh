#!/system/bin/sh
# Read-only, fail-closed DFRoot preflight. This does not launch the exploit.
# Exit: 0 = preflight checks passed; 1 = blocked (unknown data also blocks).

set -u

# Intentionally unset until a maintainer verifies the CVE fix month for
# supported vendor/GKI kernels. Zero means fail-closed: do not run DFRoot.
FIX_PATCH_YEAR=0
FIX_PATCH_MONTH=0

block() {
    echo "[BLOCK] $*"
    echo "Вердикт: запуск запрещён; это намеренно fail-closed."
    exit 1
}

getprop_value() {
    value=$(getprop "$1" 2>/dev/null) || value=""
    [ -n "$value" ] || value="unknown"
    printf '%s' "$value"
}

echo "=== DFRoot Safety Guard: только чтение, без запуска эксплойта ==="
model=$(getprop_value ro.product.model)
manufacturer=$(getprop_value ro.product.manufacturer)
android_ver=$(getprop_value ro.build.version.release)
patch=$(getprop_value ro.build.version.security_patch)
kernel=$(uname -r 2>/dev/null) || block "uname -r недоступен"
machine=$(uname -m 2>/dev/null) || block "uname -m недоступен"
printf 'Модель: %s %s\nAndroid: %s\nПатч безопасности: %s\nЯдро: %s\nАрхитектура: %s\n' \
    "$manufacturer" "$model" "$android_ver" "$patch" "$kernel" "$machine"

if [ "$FIX_PATCH_YEAR" -lt 2000 ] || [ "$FIX_PATCH_YEAR" -gt 2100 ] \
        || [ "$FIX_PATCH_MONTH" -lt 1 ] || [ "$FIX_PATCH_MONTH" -gt 12 ]; then
    block "проверенная дата исправления CVE не задана; эксплуатация отключена"
fi
patch_year=${patch%%-*}
patch_rest=${patch#*-}
patch_month=${patch_rest%%-*}
case "$patch_year:$patch_month" in *[!0-9:]*|:*) block "уровень патча безопасности неизвестен" ;; esac
[ "${#patch_year}" -eq 4 ] && [ "${#patch_month}" -eq 2 ] \
    || block "неверный формат уровня патча безопасности"
[ "$patch_year" -lt "$FIX_PATCH_YEAR" ] \
    || { [ "$patch_year" -eq "$FIX_PATCH_YEAR" ] && [ "$patch_month" -lt "$FIX_PATCH_MONTH" ]; } \
    || block "патч безопасности на/после исправления CVE"

case "$machine" in aarch64|arm64) ;; *) block "архитектура $machine не arm64" ;; esac

major=${kernel%%.*}
rest=${kernel#*.}
minor=${rest%%.*}
case "$major:$minor" in *[!0-9:]*|:*) block "не удалось разобрать версию ядра" ;; esac
andr=$(printf '%s\n' "$kernel" | sed -n 's/.*android\([0-9][0-9]*\).*/\1/p')
[ -n "$andr" ] || block "ядро не распознано как GKI Android"

exact=0
for kmi in "12 5 10" "13 5 10" "13 5 15" "14 5 15" "14 6 1" "15 6 6" "16 6 12" "17 6 18"; do
    set -- $kmi
    if [ "$1" = "$andr" ] && [ "$2" = "$major" ] && [ "$3" = "$minor" ]; then
        exact=1
        break
    fi
done
[ "$exact" = 1 ] || block "нет точного KMI android$andr-$major.$minor; fallback KO запрещён"
echo "[OK] Точное KMI android$andr-$major.$minor"

[ ! -e /dev/df ] || block "/dev/df уже существует: повторный запуск запрещён"

battery=""
for path in /sys/class/power_supply/battery/capacity \
            /sys/class/power_supply/battery1/capacity \
            /sys/class/power_supply/bms/capacity; do
    if [ -r "$path" ]; then
        IFS= read -r battery < "$path" || battery=""
        case "$battery" in *[!0-9]*|'') battery="" ;; esac
        [ -n "$battery" ] && break
    fi
done
case "$battery" in
    ''|*[!0-9]*) block "уровень батареи неизвестен; требуется минимум 20%" ;;
esac
[ "$battery" -ge 20 ] && [ "$battery" -le 100 ] \
    || block "уровень батареи ${battery}% вне безопасного диапазона 20–100%"
echo "[OK] Батарея ${battery}%"

config=""
if [ -r /proc/config.gz ]; then
    if command -v gzip >/dev/null 2>&1; then
        config=$(gzip -dc /proc/config.gz 2>/dev/null | head -c 1048577)
    elif command -v zcat >/dev/null 2>&1; then
        config=$(zcat /proc/config.gz 2>/dev/null | head -c 1048577)
    fi
fi
if [ -z "$config" ] && [ -r /proc/config ]; then
    config=$(head -c 1048577 /proc/config 2>/dev/null)
fi
if [ -z "$config" ]; then
    config_path="/boot/config-$kernel"
    [ -r "$config_path" ] && config=$(head -c 1048577 "$config_path" 2>/dev/null)
fi
[ -n "$config" ] || block "конфигурация ядра недоступна; совместимость модуля не подтверждена"
config_bytes=$(printf '%s' "$config" | wc -c | tr -d ' ')
[ "$config_bytes" -le 1048576 ] || block "конфигурация ядра больше 1 MiB"

config_value() {
    key=$1
    lines=$(printf '%s\n' "$config" | grep -E "^${key}=(y|n|m)$" || true)
    unset_line=$(printf '%s\n' "$config" | grep -F -x "# ${key} is not set" || true)
    count=$(printf '%s\n%s\n' "$lines" "$unset_line" | grep -c -E "." || true)
    [ "$count" -eq 1 ] || { printf 'unknown'; return; }
    if [ -n "$lines" ]; then
        printf '%s' "${lines#*=}"
    else
        printf 'n'
    fi
}
cfi=$(config_value CONFIG_CFI_CLANG)
scs=$(config_value CONFIG_SHADOW_CALL_STACK)
modules=$(config_value CONFIG_MODULES)
kallsyms=$(config_value CONFIG_KALLSYMS)
printf 'Kernel config: CFI=%s SCS=%s MODULES=%s KALLSYMS=%s\n' "$cfi" "$scs" "$modules" "$kallsyms"
[ "$cfi" = y ] && [ "$scs" = y ] && [ "$modules" = y ] && [ "$kallsyms" = y ] \
    || block "не все требуемые параметры ядра явно установлены в y"

case "$manufacturer" in
    [Ss][Aa][Mm][Ss][Uu][Nn][Gg])
        echo "[WARN] Не разблокируйте загрузчик и не записывайте системные разделы: это может необратимо активировать Knox."
        ;;
esac

echo "[OK] Проверки пройдены. Это не гарантирует отсутствие паники внутри эксплойта."
echo "Не запускайте эксплойт, если не готовы к возможной перезагрузке устройства."
exit 0
