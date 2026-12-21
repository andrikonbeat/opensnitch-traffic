# OpenSnitch traffic monitor — per-app usage, history and block/unblock

Feature branch: `feat/opensnitch-traffic`  
Delivery: local repository, install with `./install.sh` (sudo), remove with `./uninstall.sh`  
Tests: `python3 -m pytest -q` when available, otherwise `python3 -m unittest discover -s tests -v`

## Specs

- **S1 — Instalable, desinstalable y reutilizable.** Herramienta en repositorio propio, instalable con un comando y desinstalable limpiamente, reutilizable después de un formateo. Debe preservar el perfil OpenSnitch existente y poder quitar/poner la herramienta sin romper la UI ni las reglas del perfil. Petición literal: "dejar una herramienta utilizable por cualquier persona y me sirva a mi mismo cuando quiera quitarla o ponerla nuevamente o simplemente luego de un formateo de ordenador".
- **S2 — Colector de tráfico por aplicación.** Servicio root systemd que mide bytes enviados/recibidos por aplicación (ejecutable, comm, UID), TCP y UDP, excluyendo loopback por defecto, y persiste en SQLite agregados por minuto y por día. Debe sobrevivir reinicios y no depender de que la UI esté abierta. Petición literal: "me muestre el consumo en datos en tiempo real por aplicaciones y el consumo total asi como diario mensual y de una fecha a otra fecha establecida de forma custom".
- **S3 — Integración visual en OpenSnitch.** Plugin `main-dialog` que agrega un acceso visible ("Consumo") en la ventana principal de OpenSnitch y abre un panel Qt con: total de hoy, mes, rango seleccionado y velocidad actual; tabla por aplicación con descarga, subida, total y velocidad; filtros Tiempo real / Hoy / Ayer / Mes / rango personalizado con dos fechas; detalle diario por aplicación. Petición literal: "añadir a OpenSnitch que me muestre el consumo en datos en tiempo real por aplicaciones y el consumo total asi como diario mensual y de una fecha a otra fecha establecida de forma custom".
- **S4 — Bloquear y desbloquear desde la interfaz.** Desde cada fila de aplicación se puede bloquear o permitir/desbloquear creando o borrando reglas de OpenSnitch propias (`050-ui-deny-*` / `060-ui-allow-*`, marcadas como gestionadas por la UI), reutilizando las notificaciones de reglas de OpenSnitch, con confirmación y aviso para procesos críticos. Las reglas creadas por la UI se limpian al desinstalar. Petición literal: "el objetivo es ver que app me esta consumiendo los datos en el ordenador y bloquearla o desbloquearla de forma facil desde la propia interfaz".
- **S5 — Verificación y documentación.** Tests ejecutables sin root para capa SQLite, parser de colector, estado/construcción de reglas y helpers de la UI; validación de sintaxis de scripts; README en español con instalación, uso, desinstalación, dependencias, límites y recuperación tras formateo. Assumption: Arch/CachyOS con OpenSnitch 1.7.2 y PyQt5; la instalación final requiere `sudo`; no se crea remoto ni se hace push sin autorización explícita.

## Tasks

- **T1** — Scaffold del repo y capa SQLite compartida (`common/opensnitch_traffic`) con tests. Route: inline. Status: pending.
- **T2** — Colector root `collector/opensnitch_trafficd.py` (backend nethogs por defecto + backend eBPF BCC opcional), parser tests y unidad systemd. Route: inline. Status: pending.
- **T3** — Lógica de reglas/estado de apps del plugin (`plugin/traffic/rules.py`) con tests. Route: inline. Status: done.
- **T4** — Plugin/UI OpenSnitch (`plugin/traffic/traffic.py`, `traffic_dialog.py`) con tests de helpers y smoke test Qt. Route: inline. Status: done.
- **T5** — `install.sh`, `uninstall.sh`, `README.md`, verificación final y commits por unidad. Route: inline. Status: done.

## Log

- **L1** — Petición original (verbatim): "Investiga bien que quiero crear algo instalable y desinstalable para añadir a OpenSnitch que me muestre el consumo en datos en tiempo real por aplicaciones y el consumo total asi como diario mensual y de una fecha a otra fecha establecida de forma custom el objetivo es ver que app me esta consumiendo los datos en el ordenador y bloquearla o desbloquearla de forma facil desde la propia interfaz."
- **L2** — El usuario aprobó el diseño de UX y ordenó implementar (verbatim): "Perfecto crea un repo nuevo para trabajar esto y dejar una herramienta utilizable por cualquier persona y me sirva a mi mismo cuando quiera quitarla o ponerla nuevamente o simplemente luego de un formateo de ordenador. Comienza la implementacion."
- **L3** — Decisiones de implementación: repo local en `1- Active/opensnitch-traffic`; backend nethogs como default por exclusión de loopback y soporte TCP+UDP, con backend eBPF BCC opcional; lectura de reglas desde `/etc/opensnitchd/rules` (legible por el usuario) y envío de cambios vía `Nodes`/`Rules`/`ui_pb2.Notification`; integración visual con botón + acción de menú que abre diálogo propio para no romper el índice fijo de pestañas de `StatsDialog`. Sin `sudo` disponible en la sesión de desarrollo: la instalación real y prueba con privilegios queda documentada como paso del usuario.
- **L4** — T3 implementado: `plugin/traffic/traffic_rules.py` con estado de apps, nombres/slugs, procesos críticos, construcción de reglas proto-friendly, lectura de reglas DB+disk, clasificación y merge; 28 tests unitarios (helpers).
- **L5** — T4 implementado: `plugin/traffic/traffic.py` (plugin `Traffic`, botón/menú "Consumo") y `plugin/traffic/traffic_dialog.py` (diálogo Qt: tarjetas, filtros, tabla, detalle diario, bloqueo/desbloqueo con confirmación); smoke tests con `QT_QPA_PLATFORM=offscreen` y simulación contra la UI real de OpenSnitch (1.7.2): plugin cargado por `PluginsManager`, botón y menú creados, diálogo abre y renderiza datos reales. Tests: 32.
- **L6** — T5 implementado: `install.sh`/`uninstall.sh` idempotentes (sandboxed tests), `scripts/opensnitch_settings.py` para la lista `[plugins]` de settings.conf, `actions/traffic.json`, `README.md` en español, 92 tests en total OK. Instalación real requiere `sudo` (pendiente del usuario).
