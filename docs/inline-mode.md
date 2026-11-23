# Inline mode: research (checked 2026-11-23)

The question: can Flipper One sit between two devices on `end0` and `end1`, pass their traffic
through untouched, and hand only the target's packets to the fuzzer to change? The facts below were
read in the sources on GitHub, and the designs and the recommendation build on them. Nothing was
built or run, and nothing was tested on hardware, because I don't have any yet.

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
