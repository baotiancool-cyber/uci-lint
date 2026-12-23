# uci_lint

Static checks for OpenWrt wireless configuration.

A router will accept almost any `/etc/config/wireless` you give it. An
interface pointed at a radio that does not exist, a 160 MHz channel width on
a 2.4 GHz radio, two BSSes advertising the same SSID on one radio — none of
these are rejected. They come up, half-work, and produce a bug report three
weeks later that starts with "some clients can't connect".

This tool reads the configuration before the device does and says what will
go wrong. Standard library only.

## What it catches

```
$ python3 uci_lint.py fixtures/bad
wireless:3  error  W005  wifi-device 'radio0': htmode HE160 needs 160 MHz, which only exists in the 5 GHz band; this radio is on 2g
wireless:10  error  W003  wifi-device 'radio1': channel 100 set with no `country` — there is no regulatory set to check it against
wireless:16  warn   W010  wifi-device 'radio2': 2g channel 6 is also used by radio0 — co-located radios on one channel interfere with each other
wireless:23  error  W004  wifi-device 'radio3': channel 100 is outside the 5g set for CN in the sample table
wireless:23  warn   W010  wifi-device 'radio3': 5g channel 100 is also used by radio1 — co-located radios on one channel interfere with each other
wireless:29  warn   W005  wifi-device 'radio4': 6 GHz configured under country 'CN', which does not authorise it in the sample table
wireless:34  error  W001  wifi-iface 'orphan': references wifi-device 'radio9', which is not defined in any file read
wireless:39  error  W001  wifi-iface 'unattached': no `device` option — this interface is not attached to any radio
wireless:43  error  W002  wifi-iface 'on_disabled': references wifi-device 'radio2', which is disabled — the interface will never come up
wireless:43  warn   W007  wifi-iface 'on_disabled': mode 'ap' with no encryption — clients associate, but anyone nearby can join
wireless:49  error  W006  wifi-iface 'no_ssid': mode 'ap' with no `ssid` — the radio would advertise nothing
wireless:49  warn   W007  wifi-iface 'no_ssid': mode 'ap' with no encryption — clients associate, but anyone nearby can join
wireless:59  warn   W009  wifi-iface 'dup_b': SSID 'same-ssid' is also advertised by dup_a on the same radio — clients see two BSSes they cannot tell apart
wireless:59  warn   W011  wifi-iface 'dup_b': `network 'guest'` is not defined in the network configuration provided
wireless:66  error  W008  wifi-iface 'meshish': mode 'mesh' with no `mesh_id` — peers cannot find each other

8 error(s), 7 warning(s)
```

Every message names the section, the line, and what happens if it ships
unfixed. A rule that only says "invalid" makes the reader re-derive the
problem, which is the thing a linter exists to save.

## Rules

| Rule | Severity | Checks |
|---|---|---|
| W001 | error | `wifi-iface` has no `device`, or references a `wifi-device` that is not defined |
| W002 | error | `wifi-iface` references a radio with `disabled '1'` |
| W003 | error / warn | a channel is set with no `country` (error on 5 GHz, warn on 2.4 GHz) |
| W004 | error | channel is outside the country's set |
| W005 | error / warn | channel width needs a band this radio is not on; 6 GHz under a country that does not authorise it |
| W006 | error | `mode 'ap'` with no `ssid` |
| W007 | warn | `mode 'ap'` with no encryption |
| W008 | error | `mode 'mesh'` with no `mesh_id` |
| W009 | warn | the same SSID advertised twice on one radio |
| W010 | warn | two radios parked on the same channel |
| W011 | warn | `network` option not defined in the network file, when one was supplied |

W011 only fires when a `network` file is among the inputs — a linter that
invents a finding because it was not given the file is worse than one that
stays quiet.

## Usage

```
python3 uci_lint.py /etc/config                 # reads wireless and network
python3 uci_lint.py path/to/wireless            # single file
python3 uci_lint.py fixtures/bad --json         # machine-readable
python3 uci_lint.py fixtures/good --strict      # warnings fail the run too
```

Exit codes: `0` no errors · `1` at least one error (or a warning under
`--strict`) · `2` input could not be read.

`--json` emits `files`, `sections`, `errors`, `warnings` and a `findings`
array — one object per finding with rule, severity, path, line, section and
message. That shape is what a CI job needs to annotate a diff.

## Why not just validate with `uci`?

`uci` tells you whether a file is *well-formed*. That is a different question.
Every configuration in `fixtures/bad` parses cleanly; the device would load it
and boot. The failures here are about meaning — a reference to a missing
radio, a channel the country does not allow — which no schema check can see.

## Known limits

- **The regulatory table is a sample, not a citation.** Five countries, a
  handful of ranges, hard-coded in the file. It exists so the check can be
  demonstrated. A real deployment needs the regulator's published table and
  the driver's own limits, and the tool should say which table it used — this
  one does, in W003 and W004 messages.
- **Not a complete UCI parser.** Quoted values, bare values, `option`, `list`
  and comments are handled; `config` sections without a name, included
  fragments and multi-line continuations are not. Unrecognised lines are
  ignored rather than guessed at, so a file that parses is not proof of a
  file that was fully understood.
- **No channel-width geometry.** W005 knows 160 MHz belongs to 5 GHz and 320
  to 6 GHz; it does not know that channel 149 has only 60 MHz above it and
  therefore cannot host a 160 MHz block. That check needs the per-channel
  width map, which is a bigger table than this demo carries.
- **DFS is not modelled.** 52–64 are where radar lives; a config pinned there
  without a fallback list is legal in most countries and still a bad idea
  for a fixed CPE. That is an operational judgement, not a syntax error, and
  it is left out rather than guessed at.
- **One device at a time.** Nothing here compares two configurations to each
  other, so "this radio got worse since last Tuesday" is out of scope by
  construction.

## Tests

```
python3 -m unittest discover -s tests -v     # 24 tests, no dependencies
```

Fixtures double as documentation: `fixtures/good` is a clean two-radio
configuration, `fixtures/bad` is one where every rule fires. One test asserts
the *set* of rules hit by the bad fixture equals the table above, so adding a
rule without a fixture fails the suite.
