# opensnitch-traffic

Complemento instalable/desinstalable para **OpenSnitch** que muestra consumo de
datos en tiempo real por aplicación y total, histórico diario/mensual/rango
personalizado, y permite bloquear/desbloquear aplicaciones desde la interfaz
principal.

Preserva el perfil deny-by-default existente de OpenSnitch y se puede quitar
volver a poner repetidamente (incluso tras un formateo) sin romper la UI ni las
reglas del perfil.

## ¿Qué hace?

- **Tiempo real / hoy / mes / rango personalizado:** tarjetas con totales de
  descarga, subida y velocidad actual por aplicación y en conjunto.
- **Tabla por aplicación:** descarga, subida, total, velocidad, estado
  (permitida / bloqueada por UI / bloqueada por perfil) y acción por fila
  (Bloquear / Permitir / Desbloquear).
- **Detalle diario:** desglose por día de cada aplicación seleccionada.
- **Bloqueo/desbloqueo desde la UI:** crea reglas OpenSnitch propias
  `050-ui-deny-*` (denegar) y `060-ui-allow-*` (permitir), gestionadas por esta
  interfaz, con confirmación y aviso para procesos críticos (OpenSnitch,
  Proton VPN, NetworkManager, WireGuard, intérpretes compartidos...).
- **Instalación/desinstalación limpia:** `./install.sh` / `./uninstall.sh`,
  idempotentes, con cleanup de reglas y datos.

## Arquitectura

- Colector root (systemd `opensnitch-trafficd.service`): backend `nethogs` por
  defecto, backend eBPF/BCC opcional. Mide bytes TX/RX por ejecutable y
  persiste en SQLite (`/var/lib/opensnitch-traffic/usage.sqlite`).
- Librería compartida `common/opensnitch_traffic`: esquema SQLite y consultas.
- Plugin PyQt5 `plugin/traffic/`: tipo `main-dialog`, acción JSON `traffic`.
  Se integra como una pestaña **"Consumo"** en la ventana principal de OpenSnitch
  (junto a Events, Nodes, Rules, Hosts, ...).
- Las reglas de bloqueo se envían al daemon vía notificaciones OpenSnitch
  (`CHANGE_RULE`/`DELETE_RULE`) y se persisten bajo `/etc/opensnitchd/rules`.

## Requisitos

- Arch/CachyOS con OpenSnitch 1.7.2 (PyQt5, Python 3.14).
- `nethogs` (recomendado) o `python-bcc` + backend eBPF.
- Root para el colector y la instalación (`sudo`).

## Instalación

```bash
git clone <tu-repo>
cd opensnitch-traffic
sudo ./install.sh
```

`install.sh` copia el colector y la librería a `/usr/local/lib/opensnitch-traffic`,
el plugin a `/usr/lib/python3.14/site-packages/opensnitch/plugins/traffic/`,
registra la acción JSON y el plugin en `~/.config/opensnitch/settings.conf`,
instala la unidad systemd y arranca el servicio.

Reinicia `opensnitch-ui` para ver la pestaña **Consumo** en la ventana principal.

## Uso

1. Abre OpenSnitch y ve a la pestaña **Consumo** (junto a Events, Nodes, Rules...).
2. Selecciona **Tiempo real**, **Hoy**, **Mes**, **Ayer** o **Personalizado** con
   dos fechas.
3. En la tabla de aplicaciones, pulsa la celda **Acción** de una fila para
   bloquear, permitir o desbloquear esa aplicación (o usa los botones
   **Bloquear/Permitir** y **Ver reglas** debajo de la tabla).
4. Las columnas se redimensionan arrastrando el borde del encabezado; no se
   auto-ajustan mientras cambian los datos en tiempo real.

Las reglas creadas se aplican solo a **conexiones nuevas**; las abiertas no se
cortan hasta que se cierren.

## Desinstalación

```bash
sudo ./uninstall.sh
```

Detiene y elimina el servicio systemd, el colector, el plugin, la acción y el
registro de plugins, borra las reglas `050-ui-deny-*`/`060-ui-allow-*` y los
datos SQLite. Usa `--keep-data` / `--keep-rules` para conservar historial o
reglas.

## Despliegue repetible / tras formateo

El repositorio es autocontenido. Tras reinstalar el sistema:

```bash
git clone <tu-repo>
cd opensnitch-traffic
sudo ./install.sh
```

OpenSnitch recarga automáticamente las reglas de `/etc/opensnitchd/rules`
(live reload). No es necesario tocar el perfil existente.

## Verificación

Tests sin root:

```bash
python3 -m unittest discover -s tests
```

La instalación con privilegios (`sudo ./install.sh`) y la prueba dentro de
OpenSnitch requiere `sudo`; el colector escribe en `/var/lib/opensnitch-traffic`
y las reglas van a `/etc/opensnitchd/rules`.

## Notas

- **Atribución de VPN**: el tráfico que una app manda por un túnel VPN de
  espacio de usuario (OpenVPN, Windscribe, ProtonVPN...) se cuenta dos veces
  por nethogs: en la app (payload sobre `tun0`) y en el proceso VPN (los
  mismos bytes encriptados). El colector resta el payload medido en los
  contadores del kernel de las interfaces `tun*`/`tap*` del proceso VPN, de
  modo que la VPN muestra solo su consumo propio (encapsulación, keepalives,
  control). Configurable con `--vpn-processes` (por defecto
  `openvpn,windscribe,protonvpn`) o desactivable con `--no-vpn-adjust`.
- El perfil deny-by-default previo se preserva intacto: este complemento solo
  añade sus propias reglas `050-ui-deny-*`/`060-ui-allow-*`, ordenadas antes de
  las reglas del perfil y de `900-deny-all`.
- El desinstalador elimina únicamente las reglas gestionadas por esta UI, no las
  reglas del perfil.
- No se crea remoto ni se hace push sin autorización explícita del usuario.
