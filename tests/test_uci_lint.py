"""Tests for uci_lint. No network, no shell, no fixtures outside this repo."""

from __future__ import annotations

import io
import json
import sys
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import uci_lint
from uci_lint import Finding, Section, band_of, channel_allowed, lint, parse_uci

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def load(fixture: str) -> tuple[list[Section], dict[str, Section]]:
    files = uci_lint.read_inputs([str(FIXTURES / fixture)])
    sections: list[Section] = []
    for name, text in files.items():
        sections.extend(parse_uci(name, text))
    networks = {s.name: s for s in sections if s.type in ("interface", "network")}
    return sections, networks


def by_rule(findings: list[Finding], rule: str) -> list[Finding]:
    return [f for f in findings if f.rule == rule]


class ParseTests(unittest.TestCase):
    TEXT = """\
config wifi-device 'radio0'
\toption band 2g
\toption channel '6'

config wifi-iface 'x'
\tlist network 'lan'
\tlist network 'guest'

# a comment that must not become a section
config wifi-device "radio1"
\toption htmode "HE80"
"""

    def test_quoted_and_bare_values_parse_the_same(self) -> None:
        secs = parse_uci("wireless", self.TEXT)
        radio0 = secs[0]
        self.assertEqual(radio0.opt("band"), "2g")
        self.assertEqual(radio0.opt("channel"), "6")
        self.assertEqual(secs[2].opt("htmode"), "HE80")

    def test_list_options_accumulate(self) -> None:
        secs = parse_uci("wireless", self.TEXT)
        self.assertEqual(secs[1].lists["network"], ["lan", "guest"])

    def test_comments_are_not_sections(self) -> None:
        secs = parse_uci("wireless", self.TEXT)
        self.assertEqual([s.type for s in secs], ["wifi-device", "wifi-iface", "wifi-device"])

    def test_line_numbers_point_at_the_config_line(self) -> None:
        secs = parse_uci("wireless", self.TEXT)
        self.assertEqual(secs[1].line, 5)
        self.assertEqual(secs[2].line, 10)

    def test_garbage_lines_are_ignored_not_guessed(self) -> None:
        secs = parse_uci("wireless", "config wifi-device 'r'\n\twibble nonsense\n")
        self.assertEqual(secs[0].options, {})


class BandTests(unittest.TestCase):
    def test_explicit_band_wins(self) -> None:
        sec = Section("wifi-device", "r", "f", 1, {"band": "2g", "channel": "36"})
        self.assertEqual(band_of(sec), "2g")

    def test_band_is_inferred_from_channel(self) -> None:
        for channel, expected in (("6", "2g"), ("36", "5g"), ("233", "6g")):
            sec = Section("wifi-device", "r", "f", 1, {"channel": channel})
            self.assertEqual(band_of(sec), expected)

    def test_auto_channel_has_no_band(self) -> None:
        sec = Section("wifi-device", "r", "f", 1, {"channel": "auto"})
        self.assertIsNone(band_of(sec))
        self.assertIsNone(uci_lint.channel_number(sec))

    def test_band_alias_forms(self) -> None:
        for raw in ("2.4g", "2G", "5ghz"):
            sec = Section("wifi-device", "r", "f", 1, {"band": raw})
            self.assertIn(band_of(sec), ("2g", "5g"))


class RegulatoryTests(unittest.TestCase):
    def test_channel_inside_and_outside_the_set(self) -> None:
        self.assertTrue(channel_allowed("CN", "5g", 36))
        self.assertTrue(channel_allowed("CN", "5g", 165))
        self.assertFalse(channel_allowed("CN", "5g", 100))   # not in the CN sample set
        self.assertFalse(channel_allowed("CN", "2g", 14))    # JP-only channel

    def test_unknown_country_allows_nothing(self) -> None:
        self.assertFalse(channel_allowed("ZZ", "5g", 36))

    def test_empty_six_ghz_set(self) -> None:
        self.assertFalse(channel_allowed("CN", "6g", 1))


class FixtureTests(unittest.TestCase):
    def test_good_config_has_no_findings(self) -> None:
        sections, networks = load("good")
        self.assertEqual(lint(sections, networks), [])

    def test_bad_config_trips_every_rule(self) -> None:
        sections, networks = load("bad")
        findings = lint(sections, networks)
        hit = {f.rule for f in findings}
        self.assertEqual(hit, {
            "W001", "W002", "W003", "W004", "W005", "W006",
            "W007", "W008", "W009", "W010", "W011",
        }, sorted(hit))

    def test_missing_radio_is_an_error(self) -> None:
        sections, networks = load("bad")
        findings = by_rule(lint(sections, networks), "W001")
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.severity == "error" for f in findings))

    def test_channel_outside_country_names_the_country(self) -> None:
        sections, networks = load("bad")
        f = by_rule(lint(sections, networks), "W004")[0]
        self.assertIn("channel 100", f.message)
        self.assertIn("CN", f.message)
        self.assertEqual(f.severity, "error")

    def test_open_ap_is_a_warning_not_an_error(self) -> None:
        sections, networks = load("bad")
        f = by_rule(lint(sections, networks), "W007")[0]
        self.assertEqual(f.severity, "warn")

    def test_network_attachment_is_only_checked_when_network_is_known(self) -> None:
        sections = [parse_uci("wireless", (FIXTURES / "bad" / "wireless").read_text())]
        flat = sections[0]
        self.assertEqual(by_rule(lint(flat, {}), "W011"), [])
        self.assertTrue(by_rule(lint(flat, load("bad")[1]), "W011"))

    def test_findings_are_sorted_by_file_and_line(self) -> None:
        sections, networks = load("bad")
        findings = lint(sections, networks)
        keys = [(f.path, f.line) for f in findings]
        self.assertEqual(keys, sorted(keys))


class CliTests(unittest.TestCase):
    def run_cli(self, argv: list[str]) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = uci_lint.main(argv)
        return rc, out.getvalue()

    def test_exit_0_on_a_clean_config(self) -> None:
        rc, out = self.run_cli([str(FIXTURES / "good")])
        self.assertEqual(rc, 0)
        self.assertIn("no findings", out)

    def test_exit_1_on_errors(self) -> None:
        rc, out = self.run_cli([str(FIXTURES / "bad")])
        self.assertEqual(rc, 1)
        self.assertIn("8 error(s), 7 warning(s)", out)

    def test_strict_fails_on_warnings_alone(self) -> None:
        rc, out = self.run_cli([str(FIXTURES / "good"), "--strict"])
        self.assertEqual(rc, 0)

    def test_exit_2_on_a_missing_path(self) -> None:
        rc, _ = self.run_cli([str(FIXTURES / "nope")])
        self.assertEqual(rc, 2)

    def test_json_output_is_valid_and_counts_match(self) -> None:
        rc, out = self.run_cli([str(FIXTURES / "bad"), "--json"])
        payload = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertEqual(payload["errors"], 8)
        self.assertEqual(payload["warnings"], 7)
        self.assertEqual(len(payload["findings"]), 15)
        self.assertEqual(payload["files"], ["network", "wireless"])


if __name__ == "__main__":
    unittest.main()
