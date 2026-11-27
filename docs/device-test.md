# First run on a device

Nothing here has run on Flipper One or another RK3576 board yet. These are the steps for the first
session with one, in order, each with what should happen. The expected results come from the runs
on a stock Linux kernel (`docs/inline-mode.md`, sections 7 and 8) and from Flipper's sources.

You need:

- the device with Flipper OS, and this repository copied to `~/pocketfuzz`;
- a shell on it that doesn't go over its two Ethernet ports: a serial console, or SSH over Wi-Fi.
  Inline mode bridges the ports, and a session over one of them ends there;
- for step 6, two devices of your own that talk to each other over Ethernet, and two cables.

If a step fails, stop there. Its output and the files it names are what a bug report needs.

## 1. What the device has

```sh
python3 --version      # 3.11 or newer; step 4 needs 3.12
lsmod | grep -c br_netfilter    # note it: it decides the last line of step 4
sudo -n true && echo "sudo ok"
ip -V && nft -v
uname -r
zgrep -E "CONFIG_(BRIDGE|BRIDGE_NETFILTER|NF_TABLES|NF_TABLES_INET|NFT_QUEUE|NETFILTER_NETLINK_QUEUE)=" /proc/config.gz
sudo modprobe -a bridge br_netfilter nf_tables nft_queue nfnetlink_queue && echo "modules ok"
nmcli -g GENERAL.STATE device show end0
nmcli -g GENERAL.STATE device show end1
```

Expected: every `CONFIG_` line ends in `=y` or `=m`, "sudo ok" and "modules ok" appear, and each
port's state is a number and a word, like `100 (connected)` or `30 (disconnected)`. Without
`/proc/config.gz`, read `/boot/config-$(uname -r)` instead.

## 2. The tests

```sh
cd ~/pocketfuzz
python3 -m unittest discover -s tests -t .
```

Expected: `OK (skipped=17)` after one to two minutes. They use 127.0.0.1 only.

## 3. A campaign from the command line

The "Try it" block of the README: the buggy test server in one shell, `pocketfuzz run` in another.
Expected: `FINDING 1: service died, host alive (case …) -> …`, then `finding 1: the target came
back after …` with a little over 3 s, and `replay` says `reproduced: service died, host alive`.

## 4. Inline mode on the device's kernel, without cables

The inline lab makes three network namespaces of its own (`pf-a`, `pf-f`, `pf-t`), joins them with
virtual cables, and deletes them again. It doesn't use `end0` and `end1`.

```sh
sudo env POCKETFUZZ_INLINE_LAB=1 PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_relay_lab tests.test_inline_lab
sudo modprobe -r br_netfilter    # only if step 1 counted 0 and showed CONFIG_BRIDGE_NETFILTER=m
```

Expected: `Ran 17 tests`, `OK`, in under a minute. This is the device's own kernel doing all of
inline mode: the bridge, the queue, changed packets with a correct checksum, the three kinds of
finding, and the clean-up. `ip netns list` shows none of the three namespaces afterwards.

The lab needs Python 3.12 or newer (Flipper OS has 3.13). The second line undoes step 1's
`modprobe`, so it is only for a br_netfilter that is a module (`=m`) and wasn't loaded before
(the count of 0). The other modules of step 1 may stay loaded.

## 5. The app

1. Copy `app/fuzzer.fap.py` to `~/Apps`.
2. Put a plan for the test server into `~/pocketfuzz/campaigns/tlv.json`, and start the server
   with bug C as in step 3:

   ```json
   {"name": "TLV test", "session": "../testserver/tlv-session.json", "target": "127.0.0.1:54321",
    "seed": 1, "timeout": 0.1, "max_findings": 1}
   ```

3. Open Fuzzer on the panel. Expected: the plan in the list, the warning with the target's
   address, then the status screen with the case count rising. After the finding and the
   target's return 3 s later: "max findings" as the state, the finding under Findings with its
   "Back After", and Replay says "reproduced".
4. Back while a campaign runs sends the app to the background; the campaign goes on.

## 6. Inline mode between two devices

Put the device between the two others: one cable from each into `end0` and `end1`. Pick the one to
test as the target, and an address in its network that nothing else uses.

First with nothing changed:

```sh
cd ~/pocketfuzz
python3 -m pocketfuzz inline end0 end1 <target>:<port> --address <free address>/<prefix> --every 0
```

Expected:

- `fuzzing … inline between end0 and end1, no packet changed`, then `probe: ok` within a few
  seconds. `no link on …` means a cable or a port is down; `probe: unreachable` that nothing
  answers at the target's address; `probe: refused` that nothing listens on the port.
- The two devices keep talking as before. In another shell, `ip -br link show pf-br0` shows the
  bridge, and `sudo nft list table inet pocketfuzz` its one rule.
- Ctrl-C prints `stopped (stopped)`. Afterwards the bridge and the table are gone, and
  NetworkManager has both ports again: within some seconds, both
  `nmcli -g GENERAL.STATE device show` lines read as in step 1.

Then with changes, as often as the target's traffic bears (`--every 20` changes one packet in 20):

```sh
python3 -m pocketfuzz inline end0 end1 <target>:<port> --address <free address>/<prefix> --every 20
```

Expected: `cases` rises in the `cases …` lines while the two devices talk. If the target fails, a
`FINDING` line names the folder with the changed packets; `python3 -m pocketfuzz show <folder>`
prints the last one.

The same from the panel: a plan with `"inline": "<free address>/<prefix>"` (README, "On Flipper
One") shows as "inline" in the list, and its warning names the two ports.

## What to note down

- `uname -r`, and the output of step 1.
- The time the lab takes in step 4, and any test that fails.
- How long the bridge takes to come up in step 6 (from the start to `probe: ok`).
- Whether the two devices notice the device between them: lost packets, slower traffic.
- `runs/<date-time>/events.jsonl` and `relay.log` of every inline run that went wrong.

If the relay is killed with `kill -9`, the bridge and the rule stay, and the two devices keep
talking through them unchanged. The next inline run clears both and gives the ports back to
NetworkManager first; so does a reboot. Without either: `sudo nmcli device set end0 managed yes`
(and `end1`), `sudo ip link del pf-br0`, `sudo nft delete table inet pocketfuzz`.
