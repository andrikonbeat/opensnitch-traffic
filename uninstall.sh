#!/usr/bin/env bash
# Uninstall the OpenSnitch traffic monitor: service, collector, shared library,
# UI plugin, user action/registration, UI-managed OpenSnitch rules and data.
#
# Usage: sudo ./uninstall.sh [--user USER] [--no-systemd] [--keep-data] [--keep-rules]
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
KEEP_DATA=0
KEEP_RULES=0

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
        --keep-data)
            KEEP_DATA=1
            shift
            ;;
        --keep-rules)
            KEEP_RULES=1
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
    die "ejecuta la desinstalación como root: sudo ./uninstall.sh"
fi
[[ -n "$PYTHON_BIN" ]] || PYTHON_BIN="$(command -v python3 || true)"

if [[ -z "$TARGET_USER" ]]; then
    if [[ "$TEST_MODE" == "1" ]]; then
        TARGET_USER="$(id -un)"
    else
        die "no se pudo determinar el usuario destino; ejecuta con sudo desde tu usuario o pasa --user USUARIO"
    fi
fi

if [[ -z "$CONFIG_DIR" ]] && id "$TARGET_USER" >/dev/null 2>&1; then
    TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
    if [[ -n "$TARGET_HOME" ]]; then
        CONFIG_DIR="$TARGET_HOME/.config/opensnitch"
    fi
fi

if [[ -z "$PLUGIN_DIR" ]]; then
    if [[ -n "$PYTHON_BIN" ]]; then
        PLUGIN_DIR="$("$PYTHON_BIN" - <<'PY' 2>/dev/null || true
import os
try:
    import opensnitch
except Exception:
    raise SystemExit(0)
print(os.path.join(os.path.dirname(opensnitch.__file__), "plugins", "traffic"))
PY
)"
    fi
    if [[ -z "$PLUGIN_DIR" ]]; then
        for candidate in /usr/lib/python3*/site-packages/opensnitch/plugins/traffic \
                         /usr/local/lib/python3*/site-packages/opensnitch/plugins/traffic; do
            if [[ -d "$candidate" ]]; then
                PLUGIN_DIR="$candidate"
                break
            fi
        done
    fi
fi

log "deteniendo y desactivando el servicio"
if [[ "$NO_SYSTEMD" != "1" && "$TEST_MODE" != "1" ]]; then
    systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
fi
if [[ -f "$UNIT_PATH" || -L "$UNIT_PATH" ]]; then
    rm -f "$UNIT_PATH"
    if [[ "$NO_SYSTEMD" != "1" && "$TEST_MODE" != "1" ]]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl reset-failed "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
fi

if [[ -d "$LIB_DIR" ]]; then
    log "eliminando colector y librería: $LIB_DIR"
    rm -rf "$LIB_DIR"
fi

if [[ -n "$PLUGIN_DIR" && -d "$PLUGIN_DIR" ]]; then
    log "eliminando plugin de la interfaz: $PLUGIN_DIR"
    rm -rf "$PLUGIN_DIR"
fi

if [[ -n "$CONFIG_DIR" && -d "$CONFIG_DIR" ]]; then
    if [[ -f "$CONFIG_DIR/actions/traffic.json" ]]; then
        log "eliminando acción de usuario: $CONFIG_DIR/actions/traffic.json"
        rm -f "$CONFIG_DIR/actions/traffic.json"
    fi
    SETTINGS_FILE="$CONFIG_DIR/settings.conf"
    if [[ -f "$SETTINGS_FILE" ]] && [[ -n "$PYTHON_BIN" ]]; then
        "$PYTHON_BIN" "$REPO_DIR/scripts/opensnitch_settings.py" remove traffic --file "$SETTINGS_FILE"
        if [[ ! -s "$SETTINGS_FILE" ]]; then
            rm -f "$SETTINGS_FILE"
        elif [[ $EUID -eq 0 ]]; then
            TARGET_GROUP="$(id -gn "$TARGET_USER" 2>/dev/null || echo root)"
            chown "$TARGET_USER:$TARGET_GROUP" "$SETTINGS_FILE" 2>/dev/null || true
        fi
    fi
fi

if [[ "$KEEP_RULES" != "1" && -d "$RULES_DIR" ]]; then
    removed_rules=0
    shopt -s nullglob
    for rule_file in "$RULES_DIR"/050-ui-deny-*.json "$RULES_DIR"/060-ui-allow-*.json; do
        rm -f "$rule_file"
        removed_rules=$((removed_rules + 1))
    done
    shopt -u nullglob
    if [[ $removed_rules -gt 0 ]]; then
        log "eliminadas $removed_rules reglas gestionadas por la interfaz en $RULES_DIR"
    fi
else
    if [[ "$KEEP_RULES" == "1" ]]; then
        log "--keep-rules: se conservan las reglas 050-ui-deny-* y 060-ui-allow-*"
    fi
fi

if [[ "$KEEP_DATA" == "1" ]]; then
    log "--keep-data: se conserva el historial en $DATA_DIR"
elif [[ -d "$DATA_DIR" ]]; then
    log "eliminando datos e historial: $DATA_DIR"
    rm -rf "$DATA_DIR"
fi

log "desinstalación completada."
log "Reinicia la interfaz de OpenSnitch si sigue abierta para que desaparezca el botón 'Consumo'."
if [[ "$KEEP_RULES" != "1" && -d "$RULES_DIR" ]]; then
    log "El daemon recarga $RULES_DIR automáticamente (live reload)."
fi
