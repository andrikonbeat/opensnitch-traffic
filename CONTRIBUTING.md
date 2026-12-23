# Contributing to opensnitch-traffic

Thanks for your interest in contributing! This document explains how to get set
up and what we expect from contributions.

## Code of conduct

Be respectful and constructive. We are all here to make OpenSnitch usage
monitoring better.

## How can I contribute?

- **Reporting bugs**: open an issue using the *Bug report* template. Include your
  distro, OpenSnitch version, and the collector logs.
- **Suggesting features**: open an issue using the *Feature request* template.
- **Improving docs**: typo fixes, clearer wording and examples are always welcome.
- **Code**: pick an open issue or propose your idea first in an issue so we can
  align on the approach before you invest effort.

## Development setup

```bash
git clone https://github.com/andrikonbeat/opensnitch-traffic.git
cd opensnitch-traffic
python3 -m unittest discover -s tests
```

Requirements for the full test suite:

- Python 3.8+
- PyQt5 (for the UI smoke tests; they are skipped automatically if unavailable)
- OpenSnitch installed (for the UI integration tests; skipped if unavailable)

The install/uninstall scripts are tested in a sandbox with
`OPENSNITCH_TRAFFIC_TEST=1`, so you do **not** need root to run the tests.

## Project layout

```
collector/      Root systemd collector (nethogs / eBPF backends)
common/         Shared SQLite schema + query library
plugin/traffic/ PyQt5 OpenSnitch plugin (the "Consumo" tab)
scripts/        Helper scripts (settings.conf plugin registration)
systemd/        systemd unit for the collector
actions/        OpenSnitch action JSON for the plugin
tests/          Unit + smoke tests (no root required)
```

## Coding guidelines

- Keep the collector and the UI decoupled through the shared SQLite library.
- Never write to the user's OpenSnitch profile rules; only manage the
  `050-ui-deny-*` / `060-ui-allow-*` rules this add-on owns.
- Prefer small, focused changes with a matching test.
- Follow the existing code style; there is no formal linter yet, so match the
  surrounding code.

## Pull request process

1. Fork the repo and create a branch from `main`.
2. Make your change, add/update tests, and keep the suite green.
3. Update the README / CHANGELOG if behavior or installation changes.
4. Open a pull request using the template. A maintainer will review it.

## License

By contributing, you agree that your contributions will be licensed under the
[MIT License](LICENSE).
