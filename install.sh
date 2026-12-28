#!/usr/bin/env bash
# Install the OpenSnitch traffic monitor (collector service, shared library,
# UI plugin, action config and plugin registration).
#
# Usage: sudo ./install.sh [--user USER] [--no-systemd] [--skip-deps]
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

LIB_DIR="${TRAFFIC_LIB_DIR:-/usr/local/lib/opensnitch-traffic}"
DATA_DIR="${TRAFFIC_DATA_DIR:-/var/lib/opensnitch-traffic}"
UNIT_PATH="${TRAFFIC_UNIT_PATH:-/etc/systemd/system/opensnitch-trafficd.service}"
PLUGIN_DIR="${TRAFFIC_PLUGIN_DIR:-}"
CONFIG_DIR="${TRAFFIC_CONFIG_DIR:-}"
RULES_DIR="${TRAFFIC_RULES_DIR:-/etc/opensnitchd/rules}"
PYTHON_BIN="${TRAFFIC_PYTHON:-$(command -v python3 || true)}"
SERVICE_NAME="opensnitch-trafficd.service"
TEST_MODE="${OPENSNITCH_TRAFFIC_TEST:-0}"

TARGET_USER="${SUDO_USER:-}"
NO_SYSTEMD=0
SKIP_DEPS=0

log() { printf '[opensnitch-traffic] %s\n' "$*"; }
warn() { printf '[opensnitch-traffic] AVISO: %s\n' "$*" >&2; }
die() { printf '[opensnitch-traffic] ERROR: %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --user)
            [[ $# -ge 2 ]] || die "--user requiere un nombre de usuario"
            TARGET_USER="$2"
            shift 2
            ;;
        --no-systemd)
            NO_SYSTEMD=1
            shift
            ;;
        --skip-deps)
            SKIP_DEPS=1
            shift
            ;;
        -h|--help)
            sed -n '2,6p' "$0"
            exit 0
            ;;
        *)
            die "opción desconocida: $1"
            ;;
    esac
done

if [[ "$TEST_MODE" != "1" && $EUID -ne 0 ]]; then
    die "ejecuta la instalación como root: sudo ./install.sh"
fi
[[ -n "$PYTHON_BIN" ]] || die "no se encontró python3 en PATH"

if [[ -z "$TARGET_USER" ]]; then
    if [[ "$TEST_MODE" == "1" ]]; then
        TARGET_USER="$(id -un)"
    else
        die "no se pudo determinar el usuario destino; ejecuta con sudo desde tu usuario o pasa --user USUARIO"
    fi
fi
if ! id "$TARGET_USER" >/dev/null 2>&1; then
    die "el usuario destino no existe: $TARGET_USER"
fi

if [[ -z "$CONFIG_DIR" ]]; then
    TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
    [[ -n "$TARGET_HOME" ]] || die "no se pudo resolver el home de $TARGET_USER"
    CONFIG_DIR="$TARGET_HOME/.config/opensnitch"
fi
if [[ -z "$PLUGIN_DIR" ]]; then
    PLUGIN_DIR="$("$PYTHON_BIN" - <<'PY'
import os
try:
    import opensnitch
except Exception:
    raise SystemExit(1)
print(os.path.join(os.path.dirname(opensnitch.__file__), "plugins", "traffic"))
PY
)" || die "no se encontró el paquete Python de OpenSnitch (opensnitch). Instala OpenSnitch primero."
    [[ -n "$PLUGIN_DIR" ]] || die "no se pudo resolver el directorio de plugins de OpenSnitch"
fi

if ! "$PYTHON_BIN" -c 'import PyQt5' >/dev/null 2>&1; then
    warn "no se pudo importar PyQt5 con $PYTHON_BIN; verifica la instalación de OpenSnitch"
fi

install_nethogs_if_needed() {
    if command -v nethogs >/dev/null 2>&1; then
        log "nethogs encontrado: $(command -v nethogs)"
        return 0
    fi
    log "nethogs no está instalado; intentando instalar la dependencia..."
    if command -v pacman >/dev/null 2>&1; then
        # First try with the cached package DB; a 404 on every mirror means
        # the local DB is stale, so retry after refreshing it with -Sy.
        if ! pacman -S --needed --noconfirm nethogs; then
            log "falló con la base de paquetes local; refrescando con -Sy y reintentando..."
            pacman -Sy --needed --noconfirm nethogs || \
                warn "pacman no pudo instalar nethogs. Probá manualmente: sudo pacman -Syu nethogs"
        fi
    elif command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
        DEBIAN_FRONTEND=noninteractive apt-get install -y nethogs || \
            warn "apt-get no pudo instalar nethogs. Instalalo manualmente: sudo apt-get install nethogs"
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y nethogs || warn "dnf no pudo instalar nethogs. Instalalo manualmente: sudo dnf install nethogs"
    elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install nethogs || warn "zypper no pudo instalar nethogs."
    else
        warn "gestor de paquetes no reconocido; instalá nethogs manualmente."
    fi
    if command -v nethogs >/dev/null 2>&1; then
        log "nethogs instalado correctamente."
        return 0
    fi
    die "nethogs sigue sin estar instalado y es imprescindible: sin él el colector no arranca (el backend eBPF infla los datos y ya no se usa como fallback). Instalá nethogs ('sudo pacman -Syu nethogs') y volvé a ejecutar ./install.sh"
}

if [[ "$SKIP_DEPS" != "1" ]]; then
    install_nethogs_if_needed
elif ! command -v nethogs >/dev/null 2>&1; then
    warn "nethogs no está instalado (--skip-deps): el colector no arrancará hasta que lo instales."
fi

log "instalando colector y librería compartida en $LIB_DIR"
install -d -m 0755 "$LIB_DIR"
rm -rf "$LIB_DIR/opensnitch_traffic"
install -d -m 0755 "$LIB_DIR/opensnitch_traffic"
install -m 0644 "$REPO_DIR"/common/opensnitch_traffic/*.py "$LIB_DIR/opensnitch_traffic/"
install -m 0755 "$REPO_DIR/collector/opensnitch_trafficd.py" "$LIB_DIR/opensnitch_trafficd.py"

install -d -m 0755 "$DATA_DIR"

log "instalando plugin de la interfaz en $PLUGIN_DIR"
install -d -m 0755 "$PLUGIN_DIR"
rm -rf "$PLUGIN_DIR/__pycache__"
install -m 0644 "$REPO_DIR"/plugin/traffic/*.py "$PLUGIN_DIR/"

log "instalando unidad systemd en $UNIT_PATH"
# Point the unit at the effective install/data directories (they are
# overridable through TRAFFIC_LIB_DIR / TRAFFIC_DATA_DIR).
LIB_DIR_SED="${LIB_DIR//&/\\&}"
DATA_DIR_SED="${DATA_DIR//&/\\&}"
UNIT_TMP="$(mktemp)"
sed \
    -e "s|/usr/local/lib/opensnitch-traffic|${LIB_DIR_SED}|g" \
    -e "s|/var/lib/opensnitch-traffic|${DATA_DIR_SED}|g" \
    "$REPO_DIR/systemd/opensnitch-trafficd.service" > "$UNIT_TMP"
install -D -m 0644 "$UNIT_TMP" "$UNIT_PATH"
rm -f "$UNIT_TMP"
if [[ "$NO_SYSTEMD" != "1" ]]; then
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME"
    systemctl restart "$SERVICE_NAME"
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        log "servicio $SERVICE_NAME activo"
    else
        warn "el servicio $SERVICE_NAME no quedó activo; revisa: systemctl status $SERVICE_NAME"
    fi
else
    log "--no-systemd: se omite daemon-reload/enable/restart"
fi

log "registrando el plugin y la acción para el usuario $TARGET_USER"
if [[ $EUID -eq 0 ]]; then
    TARGET_GROUP="$(id -gn "$TARGET_USER")"
    install -d -o "$TARGET_USER" -g "$TARGET_GROUP" -m 0755 "$(dirname "$CONFIG_DIR")"
    install -d -o "$TARGET_USER" -g "$TARGET_GROUP" -m 0700 "$CONFIG_DIR"
    install -d -o "$TARGET_USER" -g "$TARGET_GROUP" -m 0700 "$CONFIG_DIR/actions"
else
    install -d -m 0700 "$CONFIG_DIR"
    install -d -m 0700 "$CONFIG_DIR/actions"
fi
install -m 0644 "$REPO_DIR/actions/traffic.json" "$CONFIG_DIR/actions/traffic.json"
SETTINGS_FILE="$CONFIG_DIR/settings.conf"
"$PYTHON_BIN" "$REPO_DIR/scripts/opensnitch_settings.py" add traffic --file "$SETTINGS_FILE"

if [[ $EUID -eq 0 ]]; then
    chown "$TARGET_USER:$TARGET_GROUP" "$CONFIG_DIR/actions/traffic.json" "$SETTINGS_FILE"
fi

log "instalación completada."
log "Reinicia la interfaz de OpenSnitch (cierra y vuelve a abrir opensnitch-ui) para ver el botón 'Consumo'."
log "Perfil y reglas existentes en $RULES_DIR no fueron modificados."
