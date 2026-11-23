# pocketfuzz

Network fuzzer for testing your own devices. It replays a recorded session with one message
changed per case, probes the target, and saves the last cases when the target fails.

Written for Flipper One (`app/`). The engine needs Python 3.11+ and nothing else.

> Only test devices you own or may test. A campaign can crash or reset the target.

## Status

- Engine and CLI work. The tests run them against a deliberately buggy local server.
- The Flipper One app hasn't run on hardware yet. Its tests use a stand-in for `flipctl`.
- Inline mode (Flipper One between two devices) is researched, not built:
  [docs/inline-mode.md](docs/inline-mode.md).

## Try it

```sh
python3 testserver/supervisor.py --bugs C --port 54321   # own terminal; bug C "reboots" for 3 s
python3 -m pocketfuzz run testserver/tlv-session.json 127.0.0.1:54321 --seed 1 --timeout 0.1 --max-findings 1
python3 -m pocketfuzz show runs/<date-time>/findings/001-service-died
python3 -m pocketfuzz replay runs/<date-time>/findings/001-service-died
```

Each command has `--help`.

## Sessions

`send` messages go to the target and get changed. `recv` marks where the client waits for an answer.

- JSON with hex payloads, like `testserver/tlv-session.json`.
- Classic pcap (not pcapng), IPv4: the first conversation to the target's port that has client data
  and was captured whole.

## Findings

A case comes from the session, the seed and the case number, so it can be made again. The target is
probed after a replay that went wrong, every `--probe-every` cases, and at the end of a
`--max-cases` run. Probes: `session` (the default; replays the unchanged session), `connect` (TCP
only) and `http` (`GET /`, wants an answer starting with `HTTP/`).

| Probe saw | Finding |
|---|---|
| connection refused | service died, host alive |
| no answer | host gone |
| connected, no proper reply | service hangs |

A refusal counts at once. Anything else counts once the probes have failed for `--down-after`
seconds. A finding holds the last cases (newest last) and the session. `replay` sends the newest
case (`--all`: all of them) and checks that the target fails the same way. A failure that shows up
late can land on a later case; `--probe-every 1` narrows it down.

## On Flipper One

1. Copy the repo to `~/pocketfuzz` (or set `POCKETFUZZ_HOME`) and `app/fuzzer.fap.py` to `~/Apps`.
2. Add a plan per target to `~/pocketfuzz/campaigns/`:

   ```json
   {"name": "Camera RTSP", "session": "../sessions/camera.pcap", "target": "192.168.1.40:554"}
   ```

   `session` is relative to the plan. Keep JSON sessions outside `campaigns/`, since every JSON file
   there is read as a plan. Optional keys: `probe` and the campaign settings of `run`, with
   underscores (`seed`, `rate`, `max_findings`, …).
3. Pick a plan and confirm the target. Back sends the app to the background, and the campaign keeps
   running. Findings can be replayed once it has ended.

Runs go to `~/pocketfuzz/runs/`.

## Limits

- Black-box, no coverage feedback: it finds shallow bugs (parsers, length fields, state handling).
- Many changed messages make the target wait for more bytes, so set `--timeout` as low as the target
  allows.
- Targets are IP addresses, IPv4 or IPv6 (link-local with its interface: `[fe80::1%eth0]:80`).
  Damaged conversations in a capture are skipped. Data lost at the very end of a capture can't be
  noticed.

## Tests

`python3 -m unittest discover -s tests -t .`

MIT license.
