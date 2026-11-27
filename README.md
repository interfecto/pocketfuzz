# pocketfuzz

Network fuzzer for testing your own devices. It replays a recorded session with one message
changed per case, probes the target, and saves the last cases when the target fails.

Written for Flipper One (`app/`). The engine needs Python 3.11+ and nothing else.

> Only test devices you own or may test. A campaign can crash or reset the target.

## Status

- Engine and CLI work. The tests run them against a deliberately buggy local server.
- The Flipper One app hasn't run on hardware yet. Its tests use a stand-in for `flipctl`.
- Inline mode (Flipper One between two devices, changing the target's packets on the way) works on
  a stock Linux kernel in network namespaces: relay, campaign, findings. It hasn't run on Flipper
  One yet. See [docs/inline-mode.md](docs/inline-mode.md).
- What to run first on a device: [docs/device-test.md](docs/device-test.md).

## Try it

```sh
python3 testserver/supervisor.py --bugs C --port 54321   # own terminal; bug C "reboots" for 3 s
python3 -m pocketfuzz run testserver/tlv-session.json 127.0.0.1:54321 --seed 1 --timeout 0.1 --max-findings 1
python3 -m pocketfuzz show runs/<date-time>/findings/001-service-died
python3 -m pocketfuzz replay runs/<date-time>/findings/001-service-died
```

Each command has `--help`.

## Inline mode

Instead of replaying a session, pocketfuzz can change a target's live traffic. The device goes
between the target and whatever talks to it, bridges its two Ethernet ports, and changes one packet
in N on its way to the target:

```sh
python3 -m pocketfuzz inline end0 end1 192.168.1.40:554 --address 192.168.1.250/24
```

- `--address` is a free address in the target's network. The device takes it on the bridge, so that
  its probes reach the target. It probes once a second and changes at most 10 packets in between
  (`--probe-interval`, `--probe-every`). Nothing is changed before the first probe has passed.
  The target can't be an IPv6 link-local address.
- `--every 0` changes nothing: the campaign only bridges the ports and probes.
- Without `--session`, the probe opens a TCP connection. With it, the probe replays that session.
  A UDP target needs one, with a request and its answer.
- A change keeps the payload's length. Only unfragmented TCP and UDP packets are changed, on
  untagged links; everything else passes as it is.
- Linux only, with `ip` (iproute2) and `nft` (nftables). It needs root for the bridge and the
  packet queue: it starts its relay through `sudo -n` unless it is root already.
- The two ports are bridged until the campaign ends, so the device's own connections over them
  stop: start it from the panel, a serial console or Wi-Fi. If the campaign dies, the relay ends
  too and sets the network back.
- A finding holds the last changed packets (`--keep`, 20). The one that broke the target is among
  them if the target failed before the next probe; it isn't always the very last. `replay` sends a
  changed payload alone, on a new connection (`--all`: each of them).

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

   A plan for inline mode has `inline`, the address the device takes on the bridge, and needs no
   session:

   ```json
   {"name": "Camera, live", "target": "192.168.1.40:554", "inline": "192.168.1.250/24", "every": 20}
   ```

   Optional there: `session` (for the session probe), `transport` (`udp`), `ports` (default
   `["end0", "end1"]`) and `every` (default 10).
3. Pick a plan and confirm the target. Back sends the app to the background, and the campaign keeps
   running. Findings can be replayed once it has ended (those of an inline plan only with `replay`
   on the command line).

Runs go to `~/pocketfuzz/runs/`.

## Limits

- Black-box, no coverage feedback: it finds shallow bugs (parsers, length fields, state handling).
- Many changed messages make the target wait for more bytes, so set `--timeout` as low as the target
  allows.
- Targets are IP addresses, IPv4 or IPv6 (link-local with its interface: `[fe80::1%eth0]:80`).
  Damaged conversations in a capture are skipped. Data lost at the very end of a capture can't be
  noticed, nor what came before a capture that began after the connection did.

## Tests

`python3 -m unittest discover -s tests -t .`

The 17 lab tests of inline mode are skipped there: they need root and network namespaces of their
own, so they run in a throwaway container, `tests/inline-lab.sh` (Docker), or on the device
([docs/device-test.md](docs/device-test.md)).

MIT license.
