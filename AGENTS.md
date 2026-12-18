<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Obtuse Networking LLC -->
# AGENTS.md: pbrd

Instructions for AI agents (and people) working on pbrd. This file gives the same rules
as `docs/CONTRIBUTING.md`, plus what an agent needs to find its way.

pbrd is policy-based routing for OpenBSD pf: the administrator's pf.conf tags traffic
into classes, and a perl daemon decides which uplinks each class uses, by link state,
gateway, probe loss/rtt/jitter, utilisation and errors, and keeps pf tables current.

**Version:** see `lib/PBR/Version.pm`.

## Where things are

| What | Where |
|---|---|
| What pbrd is, a first configuration | `README.md` |
| How it works and why; findings R1…, decisions D1… cited in comments | `docs/DESIGN.md` |
| Settings, in full | `docs/pbr.conf.5`, `etc/pbr.conf.sample` |
| Programs | `docs/pbrd.8`, `docs/pbrctl.8` |
| Installing | `docs/INSTALL.md` |
| Pull requests, design rules, style | `docs/CONTRIBUTING.md` |
| Reporting vulnerabilities | `docs/SECURITY.md` |
| OpenBSD port | `packages/openbsd/net/pbrd` |

Read `docs/DESIGN.md` before changing behaviour.

## Layout

```
sbin/pbrd          daemon: route monitor, probes, health cycle, decisions, state kills
sbin/pbrctl        check, generate, apply, show
lib/PBR/
  Config.pm        pbr.conf parser and validation
  Facts.pm         ifconfig / route output -> uplink state
  Monitor.pm       route -n monitor filter, link-up hold
  Health.pm        conditions, ping/fping/netstat parsers, window metrics, hysteresis
  Probe.pm         probe processes (ping bursts or fping)
  Policy.pm        decide(): usable uplinks, modes, fallback, weighted shares
  BestPath.pm      best-path choice with margin, min-diff and hold
  PF.pm            table names and the generated pf include
  Control.pm       runs commands: tables, handle routes, include, state kills
  States.pm        pfctl -vvss/-vvsr parsing, which states to kill
  State.pm         pbrd's state file (D29), read by pbrctl show and contrib
  Version.pm       the version
rc.d/pbrd          rc.d(8) script
contrib/           collectd-pbr: pbrd's metrics for collectd's Exec plugin (D30);
                   installed in share/pbrd
tests/unit/        prove tests; captured OpenBSD output in tests/unit/data/
tools/             release.sh, sbom.sh
packages/openbsd/  the port
```

## Working rules

- `make test` must pass before a commit. Pure modules (Config, Facts, Health, Policy,
  BestPath, PF, States) take text in and return data; test them with captured output.
- Commands are run as argument lists (`Control::out`, `Control::change`), never through
  a shell. Names that reach the pf include or a command line are validated in Config.
- Keep the man pages, `etc/pbr.conf.sample` and `docs/DESIGN.md` in step with the code
  in the same commit. Man page text lines are at most 80 bytes (`tests/unit/man.t`).
- Examples use example.com, RFC 1918 and ULA addresses for private networks, and the
  documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32,
  3fff::/20) for the Internet.
- Every file carries the SPDX header (`tests/unit/license.t`).
- Releases: `make release VERSION=x.y.z` (tools/release.sh). It makes the tarball once;
  the port's distinfo and the GitHub release use that same file.
