# Inline mode: research (checked 2026-11-23)

The question: can Flipper One sit between two devices on `end0` and `end1`, pass their traffic
through untouched, and hand only the target's packets to the fuzzer to change? The facts below were
read in the sources on GitHub, and the designs and the recommendation build on them. Nothing was
built or run, and nothing was tested on hardware, because I don't have any yet. Section 7 adds the
prototype of design B, tested on a stock Linux kernel (2026-11-25), and section 8 the campaign
around it (2026-11-27). `docs/device-test.md` lists what to run on a device.

Repos and commits read:

- `flipperdevices/flipperone-linux-build-scripts`, branch `dev`, commit `1f8a286642c3` (2026-11-20)
- `flipperdevices/flipper-linux-kernel`, branch `flipper-devel`, commit `18a9b252c750` (2026-11-23)
- `flipperdevices/flipctl-slint`, branch `dev`, commit `258e19a1ead6` (2026-11-20)
- `python/cpython`, branch `3.13`, `Modules/socketmodule.c`

How sure each fact is: **source** (read in the code or config), **deduced** (follows from the
source, not seen in a built image), **to test** (needs the board).

## 1. The kernel Flipper OS builds

| Fact | How sure | Where |
|---|---|---|
| The mainline kernel is Flipper's fork, version 7.4-rc4 | source | flipper-linux-kernel `Makefile` |
| Its config is `configs/minconfig-mainline`, with every file in `configs/linux/` merged on top, then `make olddefconfig` | source | build scripts `build-kernel-mainline.sh` |
| A Rockchip BSP 6.1 kernel is built too (`rockchip_linux_defconfig` plus `configs/linux-bsp/`); the image installs every kernel package that was built. Which one a board boots by default isn't stated | source | `build-kernel-bsp.sh`, `debian-rk3576-img.yaml` |
| Set: `CONFIG_BRIDGE=m`, `CONFIG_BRIDGE_NETFILTER=m`, `CONFIG_NETFILTER=y`, `CONFIG_PACKET=y` | source | `minconfig-mainline` |
| Set: `CONFIG_NF_TABLES=m`, `CONFIG_NF_TABLES_INET=y`, `CONFIG_NFT_QUEUE=m`, `CONFIG_NETFILTER_NETLINK_QUEUE=m`, `CONFIG_NETFILTER_XT_TARGET_NFQUEUE=m` | source | `configs/linux/nft` |
| **Not set anywhere: `CONFIG_NF_TABLES_BRIDGE`** (nf_tables for the bridge family). It has no default and nothing selects it, so `olddefconfig` leaves it off | deduced | `net/bridge/netfilter/Kconfig`, all config files above |
| The BSP fragment `configs/linux-bsp/nft` doesn't set it either; `rockchip_linux_defconfig` wasn't checked | source | `configs/linux-bsp/nft` |

## 2. What the kernel code supports

| Fact | How sure | Where |
|---|---|---|
| `nft ... queue` is accepted in the bridge family: `nft_queue_validate` allows `NFPROTO_BRIDGE` next to IPv4, IPv6 and inet | source | `net/netfilter/nft_queue.c` |
| nfnetlink_queue handles bridged packets: it sends the L2 header (`NFQA_L2HDR`) and VLAN tag for `PF_BRIDGE`, and checks at reinjection that both bridge ports still exist | source | `net/netfilter/nfnetlink_queue.c` |
| `queue ... bypass` lets packets through when no program listens on the queue, and the queue flag `NFQA_CFG_F_FAIL_OPEN` lets them through when the queue is full | source | `nft_queue.c`, `nfnetlink_queue.c` |
| With br_netfilter loaded, bridged IP packets also pass the IPv4/IPv6 hooks (`NF_INET_FORWARD`), where an `inet` table can queue them; reinjection checks the physical in and out ports for this case | source | `net/bridge/br_netfilter_hooks.c`, `nfnetlink_queue.c` |
| br_netfilter turns on `bridge-nf-call-iptables` when it loads | source | `br_netfilter_hooks.c` (`brnf->call_iptables = 1`) |

So with the mainline config as it is today, the bridge family can't be used for this, but **bridge +
br_netfilter + an `inet`-family forward chain** should work (deduced; to test, and the BSP kernel's
config wasn't checked).

## 3. The device side

| Fact | How sure | Where |
|---|---|---|
| The image installs `nftables`, `iptables`, `iproute2`, `tcpdump` and Debian's `python3` | source | `debian-rk3576-ospack.yaml` |
| The user `user` has passwordless sudo: `user ALL=(ALL) NOPASSWD: ALL` | source | `overlays/configs/sudoers.d/user` |
| Flipper's own Ethernet Tester does its root work in a helper started as `sudo -n python3 -`, with the helper's code fed on stdin (so sudo doesn't log it whole) and one JSON line per result on stdout. It uses `AF_PACKET` sockets on both ports | source | flipctl-slint `apps/Test Tools/ethernet-tester.fap.py` |
| NetworkManager brings `end0` up as a DHCP client on carrier ("Router WAN", `autoconnect=true`); in router mode it is the NAT uplink for `br-lan` | source | `overlays/configs/NetworkManager/system-connections/router-wan.nmconnection` |
| CPython's `socket` module has `AF_NETLINK` and `AF_PACKET` on Linux but no `NETLINK_NETFILTER` (12) and no `PACKET_ADD_MEMBERSHIP`, so those come from the Linux headers as literals | source | `Modules/socketmodule.c` |

## 4. Three ways to build it

**A. Bridge + bridge-family queue.** `br0` over `end0`/`end1`, and a `bridge` table that queues only
the target's traffic (`ip daddr T tcp dport P queue num 0 bypass`). The kernel forwards everything
else at line rate. Needs `CONFIG_NF_TABLES_BRIDGE=m` in Flipper's `configs/linux/nft`, a one-line
change to their build scripts.

**B. Bridge + br_netfilter + inet queue.** The same, but the queue rule sits in an `inet` table's
forward chain, which bridged IP traffic reaches through br_netfilter. Should work with today's
mainline config. Costs: while br_netfilter is loaded, all bridged IPv4/IPv6 passes the IP hooks
(conntrack and any other rules on the device see it), only IP traffic can be queued, and
br_netfilter is the older mechanism the kernel describes `NF_CONNTRACK_BRIDGE` as replacing. The
helper would unload it, or set the sysctl back, when the session ends.

**C. Userspace bridge over two `AF_PACKET` sockets.** No kernel bridge and no nftables. Both ports
go promiscuous, and the helper copies every frame from one to the other, changing the target's.
Depends only on `CONFIG_PACKET=y`. Costs: every frame passes through Python (fine for a camera or a
PLC, not for gigabit traffic), the link is down whenever the helper is, and GRO has to be turned off
on both ports, or the socket sees merged frames larger than the MTU that can't be sent on (general
Linux behaviour, not read in this kernel; to test).

In all three, the root work would run in a helper started like the Ethernet Tester's (`sudo -n
python3 -`), and the change to a packet would keep its length (so TCP sequence numbers stay right)
and recompute the TCP or UDP checksum. NetworkManager has to let go of the ports for the session
(`nmcli device set end0 managed no`, set back at the end).

## 5. Recommendation

Build **B** first. It should run on the mainline kernel Flipper OS builds, the kernel keeps
forwarding everything that isn't the target's, and with `bypass` the target's packets should still
pass if the fuzzer dies. Its userspace part (the nfnetlink_queue protocol over `AF_NETLINK`,
standard library only, an estimated 150 lines) should be the same for **A**, so moving to A later,
once Flipper enables `CONFIG_NF_TABLES_BRIDGE=m`, drops the br_netfilter step and changes the nft
table family. Keep **C** as the fallback if br_netfilter misbehaves on the hardware.

## 6. To test first on hardware

1. `uname -r` and `/boot/config-*`: which kernel boots, and whether `NF_TABLES_BRIDGE`,
   `BRIDGE_NETFILTER`, `NFT_QUEUE` and `NETFILTER_NETLINK_QUEUE` are as above.
2. `sudo modprobe -a br_netfilter nfnetlink_queue nft_queue` loads all three.
3. With `end0` and `end1` in `br0` and NetworkManager off them, two devices still talk through it.
4. An `inet` forward rule with `queue num 0 bypass` for one flow, and a listener that accepts every
   packet unchanged: the flow still works, the rest of the traffic isn't queued, and stopping the
   listener leaves the link up.
5. The same listener changing one byte (checksum recomputed): the target receives it changed.
6. Everything set back afterwards: br_netfilter unloaded, `br0` gone, NetworkManager managing `end0`
   again.

## 7. The prototype, tested in a container (2026-11-25)

Built: `pocketfuzz/nfqueue.py`, the queue protocol over `AF_NETLINK` (standard library only), and
`pocketfuzz/relay.py` (named `inline.py` until section 8), the helper for design B: bridge, rule,
the change and the checksum, and the clean-up. It runs as root: `python3 -m pocketfuzz.relay end0
end1 <address:port> [--udp] [--seed N] [--every N]`, and prints one JSON line per event.

The lab is `tests/test_relay_lab.py`, started by `tests/inline-lab.sh`. Docker Desktop's Linux
VM runs kernel 6.10.14-linuxkit with everything built in: `BRIDGE`, `BRIDGE_NETFILTER`,
`NF_TABLES_INET`, `NFT_QUEUE`, `NETFILTER_NETLINK_QUEUE`, and `NF_TABLES_BRIDGE` as well. A
throwaway container without a network holds three network namespaces joined by veth cables: `pf-a`
is the device that talks (10.9.0.1), `pf-f` is Flipper One with its ports `end0` and `end1`, and
`pf-t` is the target (10.9.0.2). The tools are Debian 13's iproute2 6.15, nftables 1.1.3 and
Python 3.13.

| Check (section 6) | Result |
|---|---|
| 3. Two devices talk through the bridge | passes: with `--every 0`, the target gets the bytes unchanged and its echo comes back |
| 4. Only the target's flow is queued, and the link survives the listener | a flow to another port queues 0 packets, and so does a broadcast to the target's port; after a SIGKILL of the helper, the target's flow passes unchanged (`bypass`) |
| 5. A changed payload arrives, with the checksum recomputed | TCP and UDP: the target gets exactly the changed bytes the helper reported. With the checksum fix switched off, neither arrives |
| 6. Everything set back | the table and the bridge are gone, `end0` has no master, the namespace-wide switch is as before, exit code 0 |
| More: 1 MB over TCP | intact with `--every 0`; with `--every 1`, 725 of 728 segments changed and all accepted (the target's `TcpInCsumErrors` stayed 0) |

What the lab showed:

- nftables 1.1.3 refuses `queue num 0 bypass; } }` on one line. The rule now says
  `queue flags bypass to 0`, one statement per line.
- The bridge's own `nf_call_iptables` (or `nf_call_ip6tables`) is enough. The namespace-wide
  `bridge-nf-call-iptables` stays as it is, so the helper changes nothing for other bridges; the
  lab sets it to 0. When the helper loads br_netfilter itself, it sets the namespace-wide switches
  to 0, because loading turns them on.
- The rule takes unicast only (`meta pkttype host`). Without that, a target written as a subnet
  broadcast address had its datagram changed for every device on the link.
- A new bridge loses its very first frame, with or without the helper. Since section 8 the helper
  says `ready` only once both ports forward, and the first frame arrives.
- Without `NETLINK_NO_ENOBUFS`, a burst that overflowed the socket left it congested: no packet
  reached the helper any more, even on a new connection, and all passed unchanged. With it, the
  packets that don't fit pass (fail-open) and the next ones arrive. The first 1 MB run with the
  default buffer, before the fix, saw 97 of about 728 packets, probably for the same reason.
- The queue hands over single segments with a complete checksum, because it is set up without
  `F_GSO`. Every changed segment carried at most 1,448 bytes.
- A slow reader of the helper's events holds up the target's traffic: the helper waits to print,
  and the packets wait in the queue.
- IPv6 packets with extension headers, IP fragments, and anything other than TCP and UDP pass
  unchanged. So does VLAN-tagged traffic: inline mode is for untagged links.
- Like any Linux bridge, it doesn't forward link-local group frames such as 802.1X (EAPOL), so a
  port that needs 802.1X won't come up through it.

## 8. The inline campaign (2026-11-27)

Built around the helper, which is now called the relay:

- `pocketfuzz/relay.py`, the root side. New: it takes `allow N` on its input (change N more
  packets, then pass everything) and ends when its input closes, so it never outlives the program
  that started it. `--address` gives the device an address of its own on the bridge, with a route
  to the target alone through it, and none to the target's network, which would draw the device's
  other traffic onto the bridge. It says `ready` only once both ports forward (a port without a
  link is an error after 10 s), and it first clears what a killed run left behind: the bridge, the
  rule, and the ports it had taken from NetworkManager, which it notes in a file in `/run`.
- `pocketfuzz/inline.py`, the campaign. It starts the relay held (through `sudo -n` unless it is
  root), probes the target every `probe_interval` seconds from the bridge address, and after each
  good probe allows the relay up to `probe_every` more changes. Before a probe it takes that
  back, so nothing changes while the target is probed. A confirmed failure becomes a
  finding with the last changed packets, by the same code as a replaying campaign (`Run` in
  `pocketfuzz/campaign.py`). While the target is down or the campaign is paused, the relay passes
  everything unchanged.
- `python3 -m pocketfuzz inline end0 end1 <address:port> --address <address/prefix>`, plans with
  `"inline": "<address/prefix>"`, and the app, which lists such a plan as inline, warns that the
  ports are bridged and shows its findings.

The lab (`tests/inline-lab.sh`) now runs 17 tests: 13 on the relay (`tests/test_relay_lab.py`) and
4 on the campaign through its command line (`tests/test_inline_lab.py`). In three of those, a peer
in `pf-a` sends a message to a service in `pf-t` every 50 ms, and the service fails for two seconds
whenever a message arrives changed; the fourth is Ctrl-C on a quiet link. The lab's two ports are now called `pf-end0` and `pf-end1`, so
that it can run on a device as well: NetworkManager answers from every namespace, and there it
would speak for the real `end0` and `end1`. For the same reason the relay now asks NetworkManager
whether it manages a port before it takes the port from it.

| Check | Result |
|---|---|
| The service's port closes (TCP, connect probe) | two findings "service died", each back after about 2 s; fuzzing went on in between |
| The service stops answering (UDP, session probe) | two findings "hang" |
| The host's link drops with the port still open (TCP, connect probe) | two findings "host gone" |
| Each finding's cases | changed copies of the peer's message, and at least one of them is one the service got |
| The device's own probes | reach the target from the bridge address, by the route through the bridge, and aren't queued or changed |
| `--hold`, `allow 1` | held, the target gets the bytes unchanged; after `allow 1` one packet is changed, and the next passes again |
| The relay's input closes | it stops by itself, exit code 0, and everything is set back |
| A run after a SIGKILL | starts, changes packets, and leaves nothing behind |
| A port without a link, or one that doesn't exist | `no link on pf-end1` after 10 s, or `ip`'s own complaint; exit code 1, everything set back |
| Ctrl-C on the command line (with `--every 0`) | "stopped", exit code 0, nothing in the relay's log, everything set back |

The whole test suite also passes on Linux, where the device runs it, on Debian 13 with Python 3.13
(arm64), the lab tests among them.

What the lab showed this time:

- Probing right after each change misses a device that takes a moment to fail. With the link
  dropping some milliseconds after the changed message, the first version saw ten failures as
  healthy, because its probe had come first. The campaign now probes on a fixed interval.
- A finding's trigger isn't always its last case: more packets are changed between the one that
  breaks the target and the probe that notices. The relay may change at most `probe_every` (10)
  packets after a good probe, and never more than a finding keeps (`keep`, 20). So a target that
  fails before the next probe has its trigger in the finding. One that takes longer to fail can
  have it further back (`--keep` saves more).
- A service that reads on after it comes back meets the changed packets that queued up while it
  was down, and fails again. The lab's services forget what came meanwhile, as a device that
  restarts does.
- The command line now prints each event at once. Through a pipe, Python held the lines back until
  the end.
- `replay` sends an inline finding's changed payload alone, on a new connection. That reproduces a
  failure only if the target doesn't need the conversation before it.

Still waiting for the board: items 1 and 2 of section 6 (which kernel boots, loading the modules),
NetworkManager handing the ports over and back, real Ethernet ports with their offloads, the speed
on the RK3576, and the app's inline plans on the panel. `docs/device-test.md` has the steps.
