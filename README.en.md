**English** · [Español](README.md)

<div align="center">

<img src="docs/logo.svg" alt="opensnitch-traffic" width="96" height="96">

# opensnitch-traffic

**Per-application data usage monitor and block/unblock control for [OpenSnitch](https://github.com/evilsocket/opensnitch).**

See exactly which app is using your bandwidth — in real time and historically —
and block or allow it directly from the OpenSnitch window.

[![CI](https://github.com/andrikonbeat/opensnitch-traffic/actions/workflows/tests.yml/badge.svg)](https://github.com/andrikonbeat/opensnitch-traffic/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![OpenSnitch](https://img.shields.io/badge/OpenSnitch-1.7.x-orange.svg)](https://github.com/evilsocket/opensnitch)

</div>

---

<details>
<summary><strong>Table of contents</strong></summary>

- [What is this?](#what-is-this)
- [Features](#features)
- [How it looks](#how-it-looks)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Uninstallation](#uninstallation)
- [How it works (notes)](#how-it-works-notes)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

</details>

## What is this?

`opensnitch-traffic` is an installable / removable add-on for **OpenSnitch**. It
adds a **"Consumo"** (Usage) tab to the main OpenSnitch window that shows:

- **Real-time and historical bandwidth per application** (download, upload,
  total and current speed).
- **Summary cards** for *Today*, *This month*, *Last 7 days* and *Current speed*.
- **A per-application table** with state (allowed / blocked by UI / blocked by
  profile) and a one-click **Block / Allow / Unblock** action.
- **Block or allow any app** from the UI, creating OpenSnitch rules that are
  fully managed (and cleaned up) by this add-on.

It **preserves your existing deny-by-default OpenSnitch profile**, can be
removed and reinstalled cleanly at any time (even after a full OS reinstall),
and never modifies your profile rules.

## Features

| | Feature | Details |
|---|---|---|
| <img src="docs/icons/activity.svg" width="32" height="32" alt="Monitor"> | **Real-time&nbsp;monitor** | Live per-app RX/TX rates: the collector samples every second and the tab refreshes every 2 seconds. |
| <img src="docs/icons/bar-chart.svg" width="32" height="32" alt="Summaries"> | **Usage&nbsp;summaries** | Fixed cards: *Today*, *This month*, *Last 7 days*, *Current speed*. |
| <img src="docs/icons/calendar.svg" width="32" height="32" alt="Ranges"> | **Flexible&nbsp;ranges** | Filter the table by *Real-time*, *Today*, *Yesterday*, *Month* or a *Custom* date range. |
| <img src="docs/icons/shield.svg" width="32" height="32" alt="Block"> | **Block&nbsp;/&nbsp;Allow&nbsp;from&nbsp;the&nbsp;UI** | Creates managed rules `050-ui-deny-*` / `060-ui-allow-*`; confirmation dialog + critical-process warning. |
| <img src="docs/icons/calculator.svg" width="32" height="32" alt="Accounting"> | **Accurate&nbsp;accounting** | Subtract VPN tunnel payload so the VPN process shows only its own overhead (no double counting). |
| <img src="docs/icons/plug.svg" width="32" height="32" alt="Integration"> | **Deep&nbsp;OpenSnitch&nbsp;integration** | Runs as a native tab inside the OpenSnitch window — no separate floating window. |
| <img src="docs/icons/refresh-cw.svg" width="32" height="32" alt="Idempotent"> | **Idempotent&nbsp;install&nbsp;/&nbsp;uninstall** | Repeatable `install.sh` / `uninstall.sh` with clean rule + data cleanup. |
| <img src="docs/icons/shield-check.svg" width="32" height="32" alt="Profile-safe"> | **Profile-safe** | Only adds its own rules; never touches your deny-by-default profile. |

## How it looks

![opensnitch-traffic Consumo tab](docs/consumo.png)

*The **Consumo** tab with sample data.*

The **Consumo** tab appears next to *Events*, *Nodes*, *Rules*, *Hosts*, etc.:

- Top row: four summary cards (Today · This month · Last 7 days · Current speed).
- Controls row: **Mostrar** (show) filter (Real-time · Today · Yesterday · Month ·
  Custom), date pickers (in Custom mode), **Actualizar** (refresh), the action
  button (**Block / Allow / Unblock** for the selected app), **Reglas** (rules),
  **Depend.** (dependency map), **Conex.** (connections) and **Perf.** (profiles).
- Main table: one row per application (expandable tree with its subprocesses)
  and download / upload / total / speed / state / action columns. Column widths are
  **manually resizable** and stay stable while data updates in real time.

## Architecture

```mermaid
flowchart LR
    subgraph collector["Collector (root, systemd)"]
        C["opensnitch-trafficd"]
        N["nethogs / eBPF backend"]
        C --- N
    end
    subgraph store["Shared state"]
        DB[("SQLite<br/>/var/lib/opensnitch-traffic/usage.sqlite")]
    end
    subgraph ui["OpenSnitch UI (your user)"]
        P["traffic plugin<br/>'Consumo' tab"]
    end
    subgraph daemon["OpenSnitch daemon (root)"]
        D["opensnitchd"]
        R["/etc/opensnitchd/rules/"]
    end
    C -- writes usage --> DB
    P -- reads usage (read-only) --> DB
    P -- CHANGE_RULE / DELETE_RULE --> D
    P -- reads rules --> R
    D -- persists rules --> R
```

- **Collector** (`collector/opensnitch_trafficd.py`): a root systemd service that
  measures per-executable TX/RX bytes using **nethogs** (default) or an optional
  **eBPF/BCC** backend, and stores minute + daily aggregates in SQLite.
- **Shared library** (`common/opensnitch_traffic/`): the SQLite schema and query
  helpers used by both the collector and the UI.
- **UI plugin** (`plugin/traffic/`): a PyQt5 OpenSnitch plugin of type
  `main-dialog` that adds the **Consumo** tab, reads usage from SQLite
  (read-only) and manages block/allow rules through OpenSnitch's notification
  API.

## Requirements

- **Linux** with [OpenSnitch](https://github.com/evilsocket/opensnitch) 1.7.x
  installed and running (PyQt5 + Python 3).
- **`nethogs`** (recommended) *or* `python-bcc` for the optional eBPF backend.
- **root / sudo** for the collector service and installation.
- Tested on Arch / CachyOS; should work on any distro with the same packages.

## Installation

```bash
git clone https://github.com/andrikonbeat/opensnitch-traffic.git
cd opensnitch-traffic
sudo ./install.sh
```

`install.sh` will:

1. Install `nethogs` if missing (refreshing the package DB on 404s).
2. Copy the collector + shared library to `/usr/local/lib/opensnitch-traffic`.
3. Copy the plugin into OpenSnitch's `plugins/traffic/` directory.
4. Register the `traffic` action and plugin in `~/.config/opensnitch/settings.conf`.
5. Install and start the `opensnitch-trafficd` systemd service.

Then **restart `opensnitch-ui`** (close and reopen it) and the **Consumo** tab
will appear in the main window.

### Install options

| Flag | Effect |
|---|---|
| `--user USER` | Register the plugin for a specific user. |
| `--no-systemd` | Skip installing/starting the systemd service. |
| `--skip-deps` | Do not try to install `nethogs`. |

### Fresh machine or after reinstalling your OS

To get the add-on working on a clean machine:

1. Install [OpenSnitch](https://github.com/evilsocket/opensnitch) (the firewall)
   first and check that its interface opens and works. This project is an
   add-on: it does not replace OpenSnitch.
2. Make sure `git` and `python3` are installed (OpenSnitch already uses Python 3
   and PyQt5).
3. Clone and install:

   ```bash
   git clone https://github.com/andrikonbeat/opensnitch-traffic.git
   cd opensnitch-traffic
   sudo ./install.sh
   ```

4. Check that the collector is running:

   ```bash
   systemctl status opensnitch-trafficd
   journalctl -u opensnitch-trafficd -n 20
   ```

5. Close and reopen `opensnitch-ui`: the **Consumo** tab appears in the main
   window.

`install.sh` tries to install `nethogs` automatically with `pacman`, `apt-get`,
`dnf` or `zypper`. If your distribution does not use systemd, add `--no-systemd`.

### Update and reinstall

```bash
cd opensnitch-traffic
git pull
sudo ./install.sh
```

Reinstalling is safe and idempotent: it never touches your profile rules or the
managed `050-ui-deny-*` / `060-ui-allow-*` rules. Run it again as well if an
OpenSnitch update makes the **Consumo** tab disappear (the OpenSnitch package
may replace its plugins directory).

### Backup and restore

| What | Where |
|---|---|
| Usage history | `/var/lib/opensnitch-traffic/usage.sqlite` |
| Saved profiles | `~/.config/opensnitch-traffic/profiles.json` |
| UI rules | `/etc/opensnitchd/rules/050-ui-deny-*.json` and `060-ui-allow-*.json` |

To keep your history before formatting:

```bash
sudo systemctl stop opensnitch-trafficd
cp /var/lib/opensnitch-traffic/usage.sqlite ~/usage-backup.sqlite
sudo systemctl start opensnitch-trafficd
```

To restore it after reinstalling:

```bash
sudo systemctl stop opensnitch-trafficd
sudo cp ~/usage-backup.sqlite /var/lib/opensnitch-traffic/usage.sqlite
sudo systemctl start opensnitch-trafficd
```

## Usage

1. Open OpenSnitch and go to the **Consumo** tab.
2. Choose a range with **Mostrar**: *Real-time*, *Today*, *Yesterday*, *Month*
   or *Custom* (two dates). The filter drives the **table**; the four summary
   cards stay fixed.
3. In the per-app table, click a row's **Acción** cell — or select the app and
   use **Block/Allow** — to block, allow or unblock it. A confirmation dialog
   appears, with an extra warning for critical processes (OpenSnitch, VPN
   daemons, NetworkManager, WireGuard, shared interpreters…).
4. **View rules** lists every OpenSnitch rule that matches the selected app.

> Rules only affect **new connections**; already-open connections are not cut.

## Uninstallation

```bash
sudo ./uninstall.sh
```

Stops and removes the systemd service, the collector, the plugin, the action and
the plugin registration; deletes the `050-ui-deny-*` / `060-ui-allow-*` rules and
the SQLite data.

| Flag | Effect |
|---|---|
| `--keep-data` | Keep the usage history database. |
| `--keep-rules` | Keep the rules created by the UI. |
| `--no-systemd` | Skip systemd changes. |

## How it works (notes)

### VPN attribution

Traffic an app sends through a userspace VPN tunnel (OpenVPN, Windscribe,
ProtonVPN…) is counted **twice** by nethogs: once on the app's socket (the
payload over `tun0`) and once on the VPN process (the same bytes, encrypted).
The collector subtracts the payload measured on the kernel `tun*`/`tap*`
counters from the VPN process, so the VPN shows **only its own overhead**
(encapsulation, keepalives, control).

- Configure with `--vpn-processes` (default `openvpn,windscribe,protonvpn`).
- Disable with `--no-vpn-adjust`.

### Dependency grouping

Helper subprocesses (`git-remote-http`, Chrome renderers, `npm` children, …)
are reported under the executable of the top-level application that spawned
them. The collector climbs each process's parent (PPid) chain until it hits a
shell / init / unobservable parent, so dependencies stay **encapsulated under
their application** instead of appearing as separate rows. Disable with
`--no-app-grouping`.

The Consumo table is an **expandable tree**: expand an application to see each
of its subprocesses with its own usage (download/upload/total; live mode shows
per-subprocess rates). Selecting a subprocess row acts on the owning
application.

### Profiles (allowlists)

The **Perfiles** button (Consumo tab) saves the current set of allowed
applications as a named profile and lets you switch between profiles. **Safe by
design**: activating a profile only reconciles the UI-managed allow rules
(`060-ui-allow-*`); the deny-by-default action and the base
`/etc/opensnitchd/rules` (VPN, DNS, terminals) are never touched, so switching
profiles can never lock you out. Profiles persist under
`~/.config/opensnitch-traffic/profiles.json`.

### Connection monitor

The **Conexiones** button (Consumo tab) shows which applications are trying to
connect (from OpenSnitch's connection log), grouped per app with the
destinations they contacted and whether each connection was allowed or denied.
Allow/block each app with one click from there, without touching raw OpenSnitch
rules. Requires the opensnitchd daemon to be reporting connections.

### Dependency map

The **Dependencias** button (Consumo tab) opens a live map of the running
applications and services, grouped by application root, so you can spot at a
glance which app uses which subprocess/service. It reads `/proc` from the UI,
so it works **without** the OpenSnitch daemon.

### Rule management

Block/allow actions create OpenSnitch rules named `050-ui-deny-<slug>` and
`060-ui-allow-<slug>`, described as *"Managed by traffic UI"*. They are prefixed
`050`/`060`, so they are ordered before profile rules with prefixes `100` or
higher and before `900-deny-all` (critical system rules with prefixes `000`-`013`,
such as localhost or DNS, may come first), and the uninstaller removes only
these managed rules — never your profile.

### Data retention

The collector keeps ~35 days of minute-level buckets and prunes older data
automatically. The UI opens the database **read-only**.

## Troubleshooting

| Symptom | Fix |
|---|---|
| No **Consumo** tab | Restart `opensnitch-ui`; confirm the plugin is in `[plugins] list` in `~/.config/opensnitch/settings.conf`. |
| Collector not running | `systemctl status opensnitch-trafficd` and `journalctl -u opensnitch-trafficd`. |
| "nethogs is required" | `sudo pacman -Syu nethogs` (or your distro's equivalent), then re-run `install.sh`. |
| Empty table | Make sure `opensnitch-trafficd` is active and writing to `/var/lib/opensnitch-traffic/usage.sqlite`. |

## Development

Run the test suite (no root required):

```bash
python3 -m unittest discover -s tests
```

The UI smoke tests run headless with `QT_QPA_PLATFORM=offscreen` and skip
automatically when OpenSnitch/PyQt5 are unavailable. The install/uninstall
scripts are exercised in a sandbox with `OPENSNITCH_TRAFFIC_TEST=1`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and
[CHANGELOG.md](CHANGELOG.md) for the release history.

## Contributing

Contributions, issues and feature requests are welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md) first.

## License

Released under the **MIT License** — see [LICENSE](LICENSE).

This project is an independent add-on for OpenSnitch and is not affiliated with
or endorsed by the OpenSnitch project.