#!/usr/bin/env python3
"""uci_lint — static checks for OpenWrt wireless configuration.

Reads `/etc/config` style UCI files, builds a model of radios and
interfaces, and reports configuration a device will happily accept but that
will not behave the way the operator expects: an interface pointing at a
radio that does not exist, a channel outside the country's set, a 160 MHz
channel width on a 2.4 GHz radio, two AP interfaces broadcasting the same
SSID on the same radio.

Standard library only.

Exit codes: 0 = no errors, 1 = at least one error, 2 = input could not be read.

The regulatory table below is a deliberately small sample. Real deployments
need the regulator's published table and the driver's own limits; this is
enough to demonstrate the check, not to certify a device.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

# --------------------------------------------------------------------------
# model
# --------------------------------------------------------------------------

SECTION_RE = re.compile(r"^config\s+(\S+)(?:\s+(['\"])(.+?)\2)?\s*$")
OPTION_RE = re.compile(r"^(option|list)\s+(\S+)\s+(.*)$")


def _unquote(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    return v


@dataclass
class Section:
    type: str
    name: str
    path: str
    line: int
    options: dict[str, str] = field(default_factory=dict)
    lists: dict[str, list[str]] = field(default_factory=dict)

    def opt(self, key: str, default: str | None = None) -> str | None:
        return self.options.get(key, default)

    def label(self) -> str:
        return f"{self.type} '{self.name}'" if self.name else self.type


@dataclass
class Finding:
    rule: str
    severity: str          # "error" | "warn"
    path: str
    line: int
    section: str
    message: str

    def render(self) -> str:
        return (f"{self.path}:{self.line}  {self.severity:<5}  {self.rule}  "
                f"{self.section}: {self.message}")


def parse_uci(path: str, text: str) -> list[Section]:
    """Parse UCI text. Comments and blank lines are skipped; anything that is
    not `config` or `option`/`list` is ignored rather than guessed at."""
    sections: list[Section] = []
    current: Section | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = SECTION_RE.match(line)
        if m:
            current = Section(type=m.group(1), name=m.group(3) or "",
                              path=path, line=lineno)
            sections.append(current)
            continue
        m = OPTION_RE.match(line)
        if m and current is not None:
            kind, key, value = m.group(1), m.group(2), _unquote(m.group(3))
            if kind == "list":
                current.lists.setdefault(key, []).append(value)
            else:
                current.options[key] = value
    return sections


# --------------------------------------------------------------------------
# regulatory sample table
# --------------------------------------------------------------------------

REGULATORY: dict[str, dict[str, list[tuple[int, int]]]] = {
    "US": {"2g": [(1, 11)], "5g": [(36, 64), (100, 144), (149, 165)], "6g": [(1, 233)]},
    "CN": {"2g": [(1, 13)], "5g": [(36, 64), (149, 165)], "6g": []},
    "GB": {"2g": [(1, 13)], "5g": [(36, 64), (100, 144)], "6g": []},
    "JP": {"2g": [(1, 14)], "5g": [(36, 64), (100, 144)], "6g": []},
    "DE": {"2g": [(1, 13)], "5g": [(36, 64), (100, 144)], "6g": []},
}

BAND_ALIASES = {"2g": "2g", "2.4g": "2g", "24g": "2g",
                "5g": "5g", "5ghz": "5g", "6g": "6g", "6ghz": "6g"}


def channel_number(sec: Section) -> int | None:
    ch = sec.opt("channel")
    if not ch or not ch.strip().isdigit():
        return None
    return int(ch)


def band_of(sec: Section) -> str | None:
    raw = sec.opt("band")
    if raw:
        return BAND_ALIASES.get(raw.strip().lower(), raw.strip().lower())
    ch = channel_number(sec)
    if ch is None:
        return None
    if ch <= 14:
        return "2g"
    return "6g" if ch > 200 else "5g"


def channel_allowed(country: str, band: str, channel: int) -> bool:
    ranges = REGULATORY.get(country, {}).get(band, [])
    return any(lo <= channel <= hi for lo, hi in ranges)


# --------------------------------------------------------------------------
# rules
# --------------------------------------------------------------------------

def lint(sections: list[Section], networks: dict[str, Section] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    networks = networks or {}

    devices = [s for s in sections if s.type == "wifi-device"]
    ifaces = [s for s in sections if s.type == "wifi-iface"]
    device_by_name = {s.name: s for s in devices}

    def add(rule, severity, sec, message):
        findings.append(Finding(rule, severity, sec.path, sec.line, sec.label(), message))

    # --- interfaces must point at a radio that exists and is enabled ------
    for it in ifaces:
        dev_name = it.opt("device")
        if not dev_name:
            add("W001", "error", it, "no `device` option — this interface is not attached to any radio")
            continue
        dev = device_by_name.get(dev_name)
        if dev is None:
            add("W001", "error", it,
                f"references wifi-device '{dev_name}', which is not defined in any file read")
            continue

        if dev.opt("disabled") == "1":
            add("W002", "error", it,
                f"references wifi-device '{dev_name}', which is disabled — the interface will never come up")

        # --- interface-level completeness ---------------------------------
        mode = it.opt("mode", "ap")
        if mode == "ap":
            if not it.opt("ssid"):
                add("W006", "error", it, "mode 'ap' with no `ssid` — the radio would advertise nothing")
            enc = it.opt("encryption")
            if not enc or enc.strip().lower() == "none":
                add("W007", "warn", it,
                    "mode 'ap' with no encryption — clients associate, but anyone nearby can join")
        if mode == "mesh":
            if not it.opt("mesh_id"):
                add("W008", "error", it, "mode 'mesh' with no `mesh_id` — peers cannot find each other")

        # --- network attachment (only when the network file was supplied) --
        net = it.opt("network")
        if networks and net and net not in networks:
            add("W011", "warn", it,
                f"`network '{net}'` is not defined in the network configuration provided")

    # --- radios: country, channel, channel width --------------------------
    for dev in devices:
        country = (dev.opt("country") or "").strip().upper()
        band = band_of(dev)
        ch = channel_number(dev)

        if ch is not None and not country:
            sev = "warn" if band == "2g" else "error"
            add("W003", sev, dev,
                f"channel {ch} set with no `country` — there is no regulatory set to check it against")

        if ch is not None and country:
            if country not in REGULATORY:
                add("W003", "warn", dev,
                    f"country '{country}' is not in the sample table — channel {ch} was not checked")
            elif not channel_allowed(country, band or "", ch):
                add("W004", "error", dev,
                    f"channel {ch} is outside the {band} set for {country} in the sample table")

        htmode = (dev.opt("htmode") or "").upper()
        if "160" in htmode and band != "5g":
            add("W005", "error", dev,
                f"htmode {htmode} needs 160 MHz, which only exists in the 5 GHz band; this radio is on {band}")
        if "320" in htmode and band != "6g":
            add("W005", "error", dev,
                f"htmode {htmode} needs 320 MHz, which only exists in the 6 GHz band; this radio is on {band}")
        if band == "6g" and country and country not in ("US", "CA", "GB"):
            add("W005", "warn", dev,
                f"6 GHz configured under country '{country}', which does not authorise it in the sample table")

    # --- the same SSID twice on one radio ---------------------------------
    by_device: dict[str, list[Section]] = {}
    for it in ifaces:
        if it.opt("mode", "ap") == "ap" and it.opt("device"):
            by_device.setdefault(it.opt("device"), []).append(it)
    for dev_name, group in by_device.items():
        seen: dict[str, Section] = {}
        for it in group:
            ssid = it.opt("ssid") or ""
            if not ssid:
                continue
            if ssid in seen:
                add("W009", "warn", it,
                    f"SSID '{ssid}' is also advertised by {seen[ssid].name or 'another interface'} "
                    f"on the same radio — clients see two BSSes they cannot tell apart")
            else:
                seen[ssid] = it

    # --- two radios parked on the same channel ----------------------------
    seen_channel: dict[tuple[str, int], Section] = {}
    for dev in devices:
        ch = channel_number(dev)
        band = band_of(dev)
        if ch is None or band is None:
            continue
        key = (band, ch)
        if key in seen_channel:
            add("W010", "warn", dev,
                f"{band} channel {ch} is also used by {seen_channel[key].name} — "
                f"co-located radios on one channel interfere with each other")
        else:
            seen_channel[key] = dev

    findings.sort(key=lambda f: (f.path, f.line, f.rule))
    return findings


# --------------------------------------------------------------------------
# input + CLI
# --------------------------------------------------------------------------

def read_inputs(paths: list[str]) -> dict[str, str]:
    """A directory contributes its `wireless` and `network` files; explicit
    files are read as given. Missing files are an input error, not a finding."""
    out: dict[str, str] = {}
    for p in paths:
        path = Path(p)
        if path.is_dir():
            for name in ("wireless", "network"):
                f = path / name
                if f.is_file():
                    out[f.name] = f.read_text(encoding="utf-8", errors="replace")
        elif path.is_file():
            out[path.name] = path.read_text(encoding="utf-8", errors="replace")
        else:
            raise FileNotFoundError(p)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Static checks for OpenWrt wireless configuration.")
    ap.add_argument("paths", nargs="+",
                    help="UCI files, or a directory containing wireless and network")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 on warnings too (default: errors only)")
    args = ap.parse_args(argv)

    try:
        files = read_inputs(args.paths)
    except FileNotFoundError as exc:
        print(f"uci_lint: cannot read {exc}", file=sys.stderr)
        return 2

    if not files:
        print("uci_lint: no `wireless` or `network` file found in the paths given",
              file=sys.stderr)
        return 2

    sections: list[Section] = []
    for name, text in files.items():
        sections.extend(parse_uci(name, text))

    networks = {s.name: s for s in sections if s.type in ("interface", "network")}
    findings = lint(sections, networks)

    errors = [f for f in findings if f.severity == "error"]
    warns = [f for f in findings if f.severity == "warn"]

    if args.json:
        print(json.dumps({
            "files": sorted(files),
            "sections": len(sections),
            "errors": len(errors),
            "warnings": len(warns),
            "findings": [
                {"rule": f.rule, "severity": f.severity, "path": f.path,
                 "line": f.line, "section": f.section, "message": f.message}
                for f in findings
            ],
        }, indent=2))
    else:
        for path in sorted(files):
            print(f"{path}: {files[path].count(chr(10)) + 1} lines")
        print()
        if not findings:
            print("no findings")
        for f in findings:
            print(f.render())
        print()
        print(f"{len(errors)} error(s), {len(warns)} warning(s)")

    if errors:
        return 1
    if args.strict and warns:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
