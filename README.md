[English](README.en.md) · **Español**

<div align="center">

<img src="docs/logo.svg" alt="opensnitch-traffic" width="96" height="96">

# opensnitch-traffic

**Monitor de consumo de datos por aplicación y control de bloqueo/desbloqueo para [OpenSnitch](https://github.com/evilsocket/opensnitch).**

Descubre exactamente qué aplicación está usando tu ancho de banda — en tiempo real e históricamente —
y bloquéala o permítela directamente desde la ventana de OpenSnitch.

[![CI](https://github.com/andrikonbeat/opensnitch-traffic/actions/workflows/tests.yml/badge.svg)](https://github.com/andrikonbeat/opensnitch-traffic/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![OpenSnitch](https://img.shields.io/badge/OpenSnitch-1.7.x-orange.svg)](https://github.com/evilsocket/opensnitch)

</div>

---

<details>
<summary><strong>Índice</strong></summary>

- [¿Qué es esto?](#qué-es-esto)
- [Funcionalidades](#funcionalidades)
- [¿Cómo se ve?](#cómo-se-ve)
- [Arquitectura](#arquitectura)
- [Requisitos](#requisitos)
- [Instalación](#instalación)
- [Uso](#uso)
- [Desinstalación](#desinstalación)
- [Cómo funciona (notas)](#cómo-funciona-notas)
- [Solución de problemas](#solución-de-problemas)
- [Desarrollo](#desarrollo)
- [Contribuir](#contribuir)
- [Licencia](#licencia)

</details>

## ¿Qué es esto?

`opensnitch-traffic` es un complemento instalable / desinstalable para
**OpenSnitch**. Añade una pestaña **"Consumo"** a la ventana principal de
OpenSnitch que muestra:

- **Ancho de banda por aplicación en tiempo real e histórico** (descarga,
  subida, total y velocidad actual).
- **Tarjetas de resumen** para *Hoy*, *Este mes*, *Últimos 7 días* y
  *Velocidad actual*.
- **Una tabla por aplicación** con estado (permitida / bloqueada por la UI /
  bloqueada por el perfil) y una acción de un clic para **Bloquear / Permitir /
  Desbloquear**.
- **Bloquea o permite cualquier aplicación** desde la UI, creando reglas de
  OpenSnitch que este complemento gestiona (y limpia) por completo.

**Conserva tu perfil deny-by-default existente de OpenSnitch**, se puede quitar
y reinstalar limpiamente en cualquier momento (incluso tras una reinstalación
completa del sistema), y nunca modifica las reglas de tu perfil.

## Funcionalidades

| | Funcionalidad | Detalles |
|---|---|---|
| <img src="docs/icons/activity.svg" width="48" height="48" alt="Monitor"> | **Monitor&nbsp;en&nbsp;tiempo&nbsp;real** | Tasas RX/TX por aplicación en vivo: el colector muestrea cada segundo y la pestaña se refresca cada 2 segundos. |
| <img src="docs/icons/bar-chart.svg" width="48" height="48" alt="Resúmenes"> | **Resúmenes&nbsp;de&nbsp;consumo** | Tarjetas fijas: *Hoy*, *Este mes*, *Últimos 7 días*, *Velocidad actual*. |
| <img src="docs/icons/calendar.svg" width="48" height="48" alt="Rangos"> | **Rangos&nbsp;flexibles** | Filtra la tabla por *Tiempo real*, *Hoy*, *Ayer*, *Mes* o un rango *Personalizado* de fechas. |
| <img src="docs/icons/shield.svg" width="48" height="48" alt="Bloquear"> | **Bloquear&nbsp;/&nbsp;Permitir&nbsp;desde&nbsp;la&nbsp;UI** | Crea reglas gestionadas `050-ui-deny-*` / `060-ui-allow-*`; diálogo de confirmación + aviso de proceso crítico. |
| <img src="docs/icons/calculator.svg" width="48" height="48" alt="Contabilidad"> | **Contabilidad&nbsp;precisa** | Resta el payload del túnel VPN para que el proceso VPN muestre solo su propio overhead (sin doble conteo). |
| <img src="docs/icons/plug.svg" width="48" height="48" alt="Integración"> | **Integración&nbsp;profunda&nbsp;con&nbsp;OpenSnitch** | Se ejecuta como una pestaña nativa dentro de la ventana de OpenSnitch — sin ventana flotante separada. |
| <img src="docs/icons/refresh-cw.svg" width="48" height="48" alt="Idempotente"> | **Instalación&nbsp;/&nbsp;desinstalación&nbsp;idempotente** | `install.sh` / `uninstall.sh` repetibles con limpieza de reglas + datos. |
| <img src="docs/icons/shield-check.svg" width="48" height="48" alt="Seguro"> | **Seguro&nbsp;para&nbsp;el&nbsp;perfil** | Solo añade sus propias reglas; nunca toca tu perfil deny-by-default. |

## ¿Cómo se ve?

![Pestaña Consumo de opensnitch-traffic](docs/consumo.png)

*Pestaña **Consumo** con datos de ejemplo.*

La pestaña **Consumo** aparece junto a *Events*, *Nodes*, *Rules*, *Hosts*, etc.:

- Fila superior: cuatro tarjetas de resumen (Hoy · Este mes · Últimos 7 días ·
  Velocidad actual).
- Fila de controles: filtro **Mostrar** (Tiempo real · Hoy · Ayer · Mes ·
  Personalizado), selectores de fecha (en Personalizado), **Actualizar**, botón de
  acción (**Bloquear / Permitir / Desbloquear** según la aplicación seleccionada),
  **Reglas**, **Depend.**, **Conex.** y **Perf.**
- Tabla principal: una fila por aplicación (árbol expandible con sus subprocesos)
  y columnas de descarga / subida / total / velocidad / estado / acción. El ancho de
  las columnas se puede **redimensionar manualmente** y se mantiene estable mientras
  los datos se actualizan en tiempo real.

## Arquitectura

```mermaid
flowchart LR
    subgraph collector["Colector (root, systemd)"]
        C["opensnitch-trafficd"]
        N["nethogs / eBPF backend"]
        C --- N
    end
    subgraph store["Estado compartido"]
        DB[("SQLite<br/>/var/lib/opensnitch-traffic/usage.sqlite")]
    end
    subgraph ui["OpenSnitch UI (tu usuario)"]
        P["plugin traffic<br/>pestaña 'Consumo'"]
    end
    subgraph daemon["OpenSnitch daemon (root)"]
        D["opensnitchd"]
        R["/etc/opensnitchd/rules/"]
    end
    C -- escribe uso --> DB
    P -- lee uso (solo lectura) --> DB
    P -- CHANGE_RULE / DELETE_RULE --> D
    P -- lee reglas --> R
    D -- persiste reglas --> R
```

- **Colector** (`collector/opensnitch_trafficd.py`): un servicio systemd de root
  que mide los bytes TX/RX por ejecutable usando **nethogs** (predeterminado) o
  un backend **eBPF/BCC** opcional, y almacena agregados por minuto + por día en
  SQLite.
- **Biblioteca compartida** (`common/opensnitch_traffic/`): el esquema SQLite y
  los ayudantes de consulta usados tanto por el colector como por la UI.
- **Plugin de UI** (`plugin/traffic/`): un plugin de OpenSnitch en PyQt5 de tipo
  `main-dialog` que añade la pestaña **Consumo**, lee el consumo desde SQLite
  (solo lectura) y gestiona las reglas de bloqueo/permiso a través de la API de
  notificaciones de OpenSnitch.

## Requisitos

- **Linux** con [OpenSnitch](https://github.com/evilsocket/opensnitch) 1.7.x
  instalado y en ejecución (PyQt5 + Python 3).
- **`nethogs`** (recomendado) *o* `python-bcc` para el backend eBPF opcional.
- **root / sudo** para el servicio colector y la instalación.
- Probado en Arch / CachyOS; debería funcionar en cualquier distro con los mismos
  paquetes.

## Instalación

```bash
git clone https://github.com/andrikonbeat/opensnitch-traffic.git
cd opensnitch-traffic
sudo ./install.sh
```

`install.sh` hará lo siguiente:

1. Instala `nethogs` si falta (refrescando la base de paquetes en errores 404).
2. Copia el colector + la biblioteca compartida a `/usr/local/lib/opensnitch-traffic`.
3. Copia el plugin al directorio `plugins/traffic/` de OpenSnitch.
4. Registra la acción `traffic` y el plugin en `~/.config/opensnitch/settings.conf`.
5. Instala y arranca el servicio systemd `opensnitch-trafficd`.

Luego **reinicia `opensnitch-ui`** (ciérralo y ábrelo de nuevo) y la pestaña
**Consumo** aparecerá en la ventana principal.

### Opciones de instalación

| Flag | Efecto |
|---|---|
| `--user USER` | Registra el plugin para un usuario específico. |
| `--no-systemd` | Omite instalar/arrancar el servicio systemd. |
| `--skip-deps` | No intenta instalar `nethogs`. |

### Equipo nuevo o después de formatear

Para dejar el complemento funcionando en una máquina limpia:

1. Instalá primero [OpenSnitch](https://github.com/evilsocket/opensnitch) (el
   firewall) y comprobá que su interfaz abre y funciona. Este proyecto es un
   complemento: no reemplaza a OpenSnitch.
2. Asegurate de tener `git` y `python3` instalados (OpenSnitch ya usa Python 3
   y PyQt5).
3. Cloná e instalá:

   ```bash
   git clone https://github.com/andrikonbeat/opensnitch-traffic.git
   cd opensnitch-traffic
   sudo ./install.sh
   ```

4. Comprobá que el colector está activo:

   ```bash
   systemctl status opensnitch-trafficd
   journalctl -u opensnitch-trafficd -n 20
   ```

5. Cerrá y volvé a abrir `opensnitch-ui`: la pestaña **Consumo** aparece en la
   ventana principal.

`install.sh` intenta instalar `nethogs` automáticamente con `pacman`, `apt-get`,
`dnf` o `zypper`. Si tu distribución no usa systemd, agregá `--no-systemd`.

### Actualizar y reinstalar

```bash
cd opensnitch-traffic
git pull
sudo ./install.sh
```

Reinstalar es seguro e idempotente: no toca tus reglas de perfil ni las reglas
gestionadas `050-ui-deny-*` / `060-ui-allow-*`. Volvé a ejecutarlo también si una
actualización de OpenSnitch hace desaparecer la pestaña **Consumo** (el paquete
de OpenSnitch puede reemplazar su directorio de plugins).

### Copia de seguridad y restauración

| Qué | Dónde |
|---|---|
| Historial de consumo | `/var/lib/opensnitch-traffic/usage.sqlite` |
| Perfiles guardados | `~/.config/opensnitch-traffic/profiles.json` |
| Reglas de la interfaz | `/etc/opensnitchd/rules/050-ui-deny-*.json` y `060-ui-allow-*.json` |

Para conservar tu historial antes de formatear:

```bash
sudo systemctl stop opensnitch-trafficd
cp /var/lib/opensnitch-traffic/usage.sqlite ~/respaldo-usage.sqlite
sudo systemctl start opensnitch-trafficd
```

Para restaurarlo después de reinstalar:

```bash
sudo systemctl stop opensnitch-trafficd
sudo cp ~/respaldo-usage.sqlite /var/lib/opensnitch-traffic/usage.sqlite
sudo systemctl start opensnitch-trafficd
```

## Uso

1. Abre OpenSnitch y ve a la pestaña **Consumo**.
2. Elige un rango con **Mostrar**: *Tiempo real*, *Hoy*, *Ayer*, *Mes* o
   *Personalizado* (dos fechas). El filtro controla la **tabla**; las cuatro
   tarjetas de resumen se mantienen fijas.
3. En la tabla por aplicación, haz clic en la celda **Acción** de una fila — o
   selecciona la aplicación y usa **Bloquear/Permitir** — para bloquearla,
   permitirla o desbloquearla. Aparece un diálogo de confirmación, con un aviso
   adicional para procesos críticos (OpenSnitch, daemon de VPN, NetworkManager,
   WireGuard, intérpretes compartidos…).
4. **Ver reglas** lista todas las reglas de OpenSnitch que coinciden con la
   aplicación seleccionada.

> Las reglas solo afectan a **conexiones nuevas**; las conexiones ya abiertas no
> se cortan.

## Desinstalación

```bash
sudo ./uninstall.sh
```

Detiene y elimina el servicio systemd, el colector, el plugin, la acción y el
registro del plugin; elimina las reglas `050-ui-deny-*` / `060-ui-allow-*` y los
datos SQLite.

| Flag | Efecto |
|---|---|
| `--keep-data` | Conserva la base de datos del historial de uso. |
| `--keep-rules` | Conserva las reglas creadas por la UI. |
| `--no-systemd` | Omite los cambios en systemd. |

## Cómo funciona (notas)

### Atribución de VPN

El tráfico que una aplicación envía a través de un túnel VPN de espacio de
usuario (OpenVPN, Windscribe, ProtonVPN…) es contado **dos veces** por nethogs:
una vez en el socket de la aplicación (el payload sobre `tun0`) y una vez en el
proceso VPN (los mismos bytes, encriptados). El colector resta el payload medido
en los contadores del kernel `tun*`/`tap*` del proceso VPN, de modo que la VPN
muestra **solo su propio overhead** (encapsulación, keepalives, control).

- Configura con `--vpn-processes` (predeterminado `openvpn,windscribe,protonvpn`).
- Desactívalo con `--no-vpn-adjust`.

### Agrupamiento de dependencias

Los subprocesos auxiliares (`git-remote-http`, renderers de Chrome, hijos de
`npm`…) se reportan bajo el ejecutable de la aplicación principal que los
originó. El colector sube por la cadena de padres (PPid) de cada proceso hasta
chocar con un shell / init / padre no observable, de modo que las dependencias
quedan **encapsuladas bajo su aplicación** en vez de aparecer como filas
separadas. Desactívalo con `--no-app-grouping`.

La tabla de Consumo es un **árbol expandible**: desplezá una aplicación para
ver cada subproceso con su propio consumo (descarga/subida/total; en modo
en vivo, su velocidad). Seleccionar un subproceso actúa sobre la aplicación
dueña.

### Perfiles (listas de permitidos)

El botón **Perfiles** (pestaña Consumo) guarda el conjunto actual de
aplicaciones permitidas como un perfil con nombre, y te deja cambiar entre
perfiles. **Seguro por diseño**: activar un perfil solo ajusta las reglas de
permiso de la interfaz (`060-ui-allow-*`); la acción deny-by-default y las
reglas base de `/etc/opensnitchd/rules` (VPN, DNS, terminales) nunca se tocan,
así que cambiar de perfil nunca te deja sin internet. Se guardan en
`~/.config/opensnitch-traffic/profiles.json`.

### Monitor de conexiones

El botón **Conexiones** (pestaña Consumo) muestra qué aplicaciones intentan
conectarse (según el log de conexiones de OpenSnitch), agrupadas por aplicación
con los destinos que contactaron y si cada conexión fue permitida o bloqueada.
Desde ahí permitís o bloqueás cada app con un clic, sin usar las reglas crudas
de OpenSnitch. Necesita el daemon `opensnitchd` reportando conexiones.

### Mapa de dependencias

El botón **Dependencias** (pestaña Consumo) abre un mapa en vivo de las
aplicaciones y servicios en ejecución, agrupados por aplicación raíz, para
detectar de un vistazo qué app se sirve de qué subproceso/servicio. Lee
`/proc` desde la interfaz, así que funciona **sin** el daemon de OpenSnitch.

### Gestión de reglas

Las acciones de bloquear/permitir crean reglas de OpenSnitch denominadas
`050-ui-deny-<slug>` y `060-ui-allow-<slug>`, descritas como *"Managed by traffic
UI"*. Se ordenan antes que las reglas de perfil con prefijos `100` o mayores y
antes de `900-deny-all` (las reglas críticas del sistema con prefijos `000`-`013`,
como localhost o DNS, pueden ir antes), y el desinstalador elimina solo estas
reglas gestionadas — nunca tu perfil.

### Retención de datos

El colector conserva ~35 días de buckets por minuto y poda los datos más antiguos
automáticamente. La UI abre la base de datos **solo lectura**.

## Solución de problemas

| Síntoma | Solución |
|---|---|
| No aparece la pestaña **Consumo** | Reinicia `opensnitch-ui`; confirma que el plugin está en `[plugins] list` en `~/.config/opensnitch/settings.conf`. |
| El colector no se ejecuta | `systemctl status opensnitch-trafficd` y `journalctl -u opensnitch-trafficd`. |
| "nethogs is required" | `sudo pacman -Syu nethogs` (o el equivalente de tu distro), luego vuelve a ejecutar `install.sh`. |
| Tabla vacía | Asegúrate de que `opensnitch-trafficd` está activo y escribiendo en `/var/lib/opensnitch-traffic/usage.sqlite`. |

## Desarrollo

Ejecuta la suite de pruebas (no requiere root):

```bash
python3 -m unittest discover -s tests
```

Las pruebas de humo de la UI se ejecutan headless con `QT_QPA_PLATFORM=offscreen`
y se omiten automáticamente cuando OpenSnitch/PyQt5 no están disponibles. Los
scripts de instalación/desinstalación se prueban en un sandbox con
`OPENSNITCH_TRAFFIC_TEST=1`.

Consulta [CONTRIBUTING.md](CONTRIBUTING.md) para las directrices y
[CHANGELOG.md](CHANGELOG.md) para el historial de versiones.

## Contribuir

Las contribuciones, issues y peticiones de funcionalidad son bienvenidas. Por
favor lee primero [CONTRIBUTING.md](CONTRIBUTING.md).

## Licencia

Publicado bajo la **Licencia MIT** — consulta [LICENSE](LICENSE).

Este proyecto es un complemento independiente para OpenSnitch y no está afiliado
ni respaldado por el proyecto OpenSnitch.