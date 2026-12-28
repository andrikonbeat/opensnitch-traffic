# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Allowlist profiles.** New "Perfiles" button in the Consumo tab lets you
  save the current set of allowed applications as a named profile and switch
  between profiles. Safe by design: activating a profile only reconciles the
  UI-managed allow rules (`060-ui-allow-*`); the deny-by-default action and the
  base `/etc/opensnitchd/rules` (VPN, DNS, terminals) are never touched, so
  switching can never lock you out. Profiles persist under
  `~/.config/opensnitch-traffic/profiles.json`.
- **Connection monitor.** New "Conexiones" button in the Consumo tab shows
  which applications are trying to connect (read from OpenSnitch's connection
  log), grouped per app with the destinations they contacted and whether each
  connection was allowed or denied. One-click allow/block per application,
  reusing the friendly rule mechanism instead of raw OpenSnitch rules. Requires
  the opensnitchd daemon to be reporting connections.
- **Dependency map.** New "Dependencias" button in the Consumo tab opens a
  live map of the running applications and the services/subprocesses they use,
  grouped by application root. It reads `/proc` from the UI (process names and
  parent links are world-readable), so it works **without** the opensnitchd
  daemon. First layer of the dependency map; the network layer (which app
  connects through which service) arrives with daemon-based connection
  monitoring.
- **Expandable per-subprocess usage tree.** The Consumo table is now a tree:
  expand an application to see each of its subprocesses with its own
  download/upload/total usage (live mode shows per-subprocess rates). The
  collector stores per-process rows attributed to their owning application,
  and the database gains an `app` column (with an automatic migration for
  existing databases). Selecting a subprocess row acts on the owning
  application; expanded rows stay expanded across refreshes.
- **Dependency grouping via the process tree.** Helper subprocesses
  (`git-remote-http`, Chrome renderers, `npm` children, …) are now reported
  under the executable of the top-level application that owns them. The
  collector climbs each process's parent (PPid) chain until it reaches a
  shell / init / unobservable parent, so dependencies stay "encapsulated"
  under their application instead of appearing as separate rows. Disable with
  `--no-app-grouping`.

### Changed

- **README presentation.** Custom SVG icons replace emojis in the feature table
  and the warning dialog; the header now has a project logo, a collapsible table
  of contents and a real dark-mode screenshot of the **Consumo** tab
  (`docs/consumo.png`). Feature icons live in their own table column so wrapped
text stays aligned with the feature title, and the architecture diagram now
renders correct labels and paths.
- **Application row labels.** Application rows are named after the owning
  application executable, not whichever subprocess `comm` sorts last in the
  group (e.g. `git` no longer appears as `git-remote-https`).

### Fixed

- **Dependency map no longer duplicates processes.** Each process is shown
  exactly once: apps launched from a shell or services started by init are no
  longer both nested under their technical parent and repeated as their own
  root.
- **Short-lived processes keep their own name.** When a process disappears
  before `/proc` can be read, the collector falls back to the executable name
  reported by nethogs instead of lumping unrelated apps under `unknown`.
- **VPN tunnel payload is subtracted once in total.** With several VPN
  processes active at the same time, the tun/tap payload is split
  proportionally across them instead of being subtracted from each one.
- **Byte formatting at unit boundaries.** Values that rounded up to
  `1024.00 KiB` now render as `1.00 MiB` (and the equivalent GiB/TiB
  boundaries).
- **Fresh-install preparation.** The systemd unit installed by `install.sh`
  now uses the effective install/data directories (also when overridden with
  `TRAFFIC_LIB_DIR` / `TRAFFIC_DATA_DIR`), and `--skip-deps` warns when
  `nethogs` is missing. The README now covers fresh-machine installation,
  update/reinstall and backup/restore of the usage history.
- **Correct application names.** nethogs sometimes reports the *full command
  line* instead of the executable for some processes (Chrome renderers,
  `npm ...`, helpers). Those entries used to be stored verbatim, producing one
  garbage row per subprocess. The collector now cleans the process identifier
  (keeping the real executable) so names are correct.

## [1.0.0] - 2026-12-23

Initial public release.

### Added

- **Real-time per-application bandwidth monitor** integrated as a native
  **"Consumo"** tab in the OpenSnitch main window (no separate floating window).
- **Summary cards** for *Today*, *This month*, *Last 7 days* and *Current speed*.
- **Range filters** for the table: *Real-time*, *Today*, *Yesterday*, *Month* and
  a *Custom* date range. The filter drives the table only; the summary cards stay
  fixed.
- **Per-application table** with download / upload / total / speed / state /
  action columns. Column widths are manually resizable and stable during
  real-time updates.
- **Block / Allow / Unblock from the UI**, creating managed OpenSnitch rules
  `050-ui-deny-*` / `060-ui-allow-*` with a confirmation dialog and a
  critical-process warning (OpenSnitch, VPN daemons, NetworkManager, WireGuard,
  shared interpreters).
- **Root collector service** (`opensnitch-trafficd`) using **nethogs** (default)
  or an optional **eBPF/BCC** backend, persisting minute + daily aggregates in
  SQLite with ~35-day retention.
- **VPN attribution correction**: subtracts the `tun*`/`tap*` tunnel payload from
  VPN client processes so they report only their own overhead (configurable via
  `--vpn-processes`, disable with `--no-vpn-adjust`).
- **Idempotent `install.sh` / `uninstall.sh`** with sandboxed tests, clean rule
  and data cleanup, and package-DB refresh on nethogs download 404s.
- **OpenSnitch plugin registration** via an action JSON and the
  `~/.config/opensnitch/settings.conf` `[plugins]` list.
- Hardening of the OpenSnitch `StatsDialog` internals so the extra tab cannot
  crash the UI, plus a PyQt exception hook that logs instead of aborting.

### Security

- The UI opens the usage database **read-only**.
- The add-on never modifies the user's deny-by-default OpenSnitch profile; it
  only manages its own `050-ui-deny-*` / `060-ui-allow-*` rules.

[Unreleased]: https://github.com/andrikonbeat/opensnitch-traffic/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/andrikonbeat/opensnitch-traffic/releases/tag/v1.0.0
