---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Sharing a host"
description: "Sharing a host with other routing daemons, firewalls and VPNs."
created: 2026-09-12
updated: 2026-12-04
order: 110
---

The daemon is built to run next to Tailscale, NetBird, ZeroTier, an SD-WAN
agent, or anything else that owns interfaces and routes on the same host, and
the reconciler's ownership rules make that true rather than a hope. `cap.egress`
follows the same rules in the host's packet filter, see below.
[Routing](routing.md) describes what the reconciler installs.

## Routes on Linux

On Linux the reconciler reads back only the routes in its own table that carry
its own `rt_proto`. Of those, it keeps the unicast routes out of its own tun and
the unreachable holds and throw routes it installs, which name no device, though
an IPv6 one reads back as `dev lo`. A delete list therefore never contains
another writer's route. `RTM_DELROUTE` carries `rtm_protocol` as well, so the
kernel refuses too.

The reconciler writes routes only into its own table. Its policy rules carry the
same protocol as `FRA_PROTOCOL`, and it reads back and removes only those. It
never touches another writer's routes or rules.

systemd-networkd removes every policy rule it did not ask for whenever it
configures a link, on resume, on a `.network` change and on its own restart. The
reconciler's route monitor also listens for rule notifications, and another
program's delete of a rule carrying its protocol wakes it, so the pass after the
250 millisecond settle puts the rule back and warns that another writer deleted
it, as [watching it](routing.md#watching-it) gives. A delete of one of its hold
routes is put back the same way, with no warning. A rule another writer adds or
deletes for itself wakes nothing. `ManageForeignRoutingPolicyRules=no` in
`networkd.conf` keeps networkd from removing the rules at all. The NixOS module
sets it to `false`, by `mkDefault`, wherever `systemd.network.enable` is on, as
nixpkgs' wg-quick module does for its own rules, and a host that sets it itself
keeps its own value.

Installing is where a router daemon usually takes over from its neighbors, and
this one does not. It asks for the route exclusively, and a key something else
already holds is left alone and reported once. A replace compares neither the
protocol nor the route type, so it would take the route from the writer that
holds it.

At startup, before its first pass, the reconciler logs
`kernel is sharing its table with another routing protocol` when another
protocol writes its table. The warning's `fix` attribute says to give the
reconciler a table of its own. The check counts unicast routes only.

The reconciler writes its rules in 2 blocks, 5100 to 5190 and 5400 to 5490, on
either side of Tailscale's 5210 to 5270, which Tailscale uses at its default
base of 5200, as [routing](routing.md#policy-rules-on-linux) lists them. With
[`cap.table.sourced`](routing.md#sourced-routing-on-linux) it also writes 1 IPv6
rule ahead of the second block, at 5399, which sends an unmarked lookup arriving
on the tun to 5410, past the sourced rules at 5401 to 5404. It stands while 5410
does and the tun is up.
[Where a lookup ends](routing.md#where-a-lookup-ends-on-linux) gives where each
lookup ends while no rule of another program is in the policy database. While a
node is down, and after a stop, the reconciler holds the rules of the down set
at 32764 and 32765, just ahead of main at 32766, unless
`ranet3 disable reconciler` stopped it, as
[the overlay while a node is down](routing.md#the-overlay-while-a-node-is-down)
gives. Another program's rule ahead of 32764 answers first, as
[another program's rules](#another-programs-rules) gives.

### The underlay's mark

Every underlay socket on Linux carries the mark 0x72 where the process may set
it, so a lookup of RANet3's own ESP and IKE bound to no device ends at row L1 or
L2 and never follows the mesh's table into its tun. The endpoint resolver marks
its query to a nameserver outside `overlay` too, where the process may set the
mark, a nameserver in a subnet another node announces among them, so where
`cap.table` is written the query ends at row L1 or L2 and never waits on a
session that only the name it asks for can dial. A nameserver on the host
itself, such as systemd-resolved's `127.0.0.53`, takes the query at row L1, and
its own query upstream carries no mark, so it can wait on such a session. Its
query to a nameserver inside the overlay carries no mark, whatever zone
`/etc/resolv.conf` writes after the address, and where `cap.table` is written
ends as any other program's does, rows L1 to L5. A link-local nameserver lies
outside the overlay, since [`overlay`](configuration-reference.md#top-level)
refuses a link-local prefix, so its query carries the mark where the process may
set it. An IPv6 one ends by main's route out of the link its zone names, and an
IPv4 one at row L2 by main's route for it. The mark is a constant, with no key
to set it. Setting it takes `CAP_NET_ADMIN` or `CAP_NET_RAW`. A process that
holds neither logs `underlay sockets stay unmarked` once, at info, and sends its
underlay datagrams and its resolver queries unmarked, which end as an unmarked
lookup does in [where a lookup ends](routing.md#where-a-lookup-ends-on-linux).
Without `CAP_NET_ADMIN` no rule reads the mark either: a node with `cap.table`
refuses to start, since the reconciler cannot set `promote_secondaries` on the
tun, and a node without it writes no rule at all.

Other programs mark packets too, and their rules select a value of the mark read
under a mask. Under each mask these programs read at their defaults, 0x72 reads
as 0, as an unmarked packet's mark does, but under Cilium's 0xfffffeff, where it
reads as 0x72, a value none of Cilium's rules selects:

- Kubernetes: kube-proxy masquerades a packet carrying 0x4000, its
  `masqueradeBit` of 14
  ([defaults.go](https://github.com/kubernetes/kubernetes/blob/master/pkg/proxy/apis/config/v1alpha1/defaults.go)),
  and the kubelet's drop mark is 0x8000, its `iptablesDropBit` of 15
  ([defaults.go](https://github.com/kubernetes/kubernetes/blob/master/pkg/kubelet/apis/config/v1beta1/defaults.go)).
- Cilium reads three masks
  ([mark.go](https://github.com/cilium/cilium/blob/main/pkg/datapath/linux/linux_defaults/mark.go)):
  0x0f00, its `MagicMarkHostMask`, under which its rules select 0x200 for
  traffic to its proxy and 0xa00 and 0xb00 for traffic from it. It reads 0x0e00,
  its `MagicMarkProxyMask`, for 0xa00 and 0x800, and 0xfffffeff, its
  `MagicMarkProxyNoIDMask`, for 0xa00 on the proxy's replies. Its rule
  `fwmark 0x200/0xf00 lookup 2004` sends a lookup marked for its L7 proxy to a
  table whose default delivers on the host itself
  ([routes.go](https://github.com/cilium/cilium/blob/main/pkg/proxy/routes.go),
  the rule as [cilium/cilium#32932](https://github.com/cilium/cilium/pull/32932)
  quotes it).
- Tailscale reads 0xff0000, its `LinuxFwmarkMask`
  ([linuxfw.go](https://github.com/tailscale/tailscale/blob/main/tsconst/linuxfw.go)).
- The CNI portmap plugin masquerades a packet carrying 0x2000, its `markMasqBit`
  of 13
  ([main.go](https://github.com/containernetworking/plugins/blob/main/plugins/meta/portmap/main.go)).
- mwan3 reads 0x3f00, its `mmx_mask`
  ([common.sh](https://github.com/openwrt/packages/blob/master/net/mwan3/files/lib/mwan3/common.sh)).
- The Amazon VPC CNI plugin marks connections with 0x80, its
  `AWS_VPC_K8S_CNI_CONNMARK`
  ([network.go](https://github.com/aws/amazon-vpc-cni-k8s/blob/master/pkg/networkutils/network.go)).
- Calico reads 0xffff0000, Felix's `IptablesMarkMask`
  ([Felix configuration](https://docs.tigera.io/calico/latest/reference/felix/configuration)).

A program set to another mask, or one that selects by an inverted mark, can
still meet 0x72, as [another program's rules](#another-programs-rules) gives.

### Another program's rules

The reconciler leaves another program's rules alone, and they share the policy
database with its own. The kernel walks the rules in priority order, and a rule
of another program that the walk meets before the rule of RANet3's that would
answer a lookup it selects changes where the lookup ends:

- A lookup of another table ends at that table's longest match, unless the
  rule's own `suppress_prefixlength` skips that match, the match is a throw, or
  the table holds nothing for the destination, and the walk then goes on.
- A rule whose action is `unreachable`, `blackhole` or `prohibit` refuses the
  lookup.
- A `goto` jumps to the first rule at its target priority and goes on from
  there, and one whose target holds no rule is passed over.

A rule selects a marked lookup too unless it selects by mark. One selecting
another mark, such as Tailscale's `0x80000/0xff0000`, leaves 0x72 out, and one
selecting by an inverted mark, such as wg-quick's `not fwmark 0xca6c`, takes it.
The gotos at 5100 and 5400 jump to the first rule at 5190 and 5490, so another
program's rule at 5101 to 5189 or 5401 to 5489 meets only unmarked lookups, and
one at 5190 or 5490 added before the reconciler's `nop` is the rule the `goto`
lands on. The kernel puts a new rule after those already at its priority, so
another program's rule comes ahead of RANet3's at the same priority whenever it
was added first, such as before the reconciler adds its own at a start. A rule
added with no priority goes to the second rule's priority less one, 5099 while
no rule sits between local's and 5100.

Measured layouts, each in a network namespace holding the reconciler's rules and
table, with the host's own addresses at row L1 ahead of every one:

- **Tailscale at its default base** puts its rules at 5210 to 5270, after 5110
  and before 5410. A lookup of table 52 at 5270 leaves an overlay destination
  5110 answers to 5110, a live one into the tun and a held one refused, and
  takes every other destination table 52 covers, one 5110 passes on as row L5
  gives and a marked one among them, ahead of main's routes longer than /0 at
  5410.
- **Tailscale on OpenWrt with mwan3** moves its rules to 1310 to 1370, ahead of
  5100. A lookup of table 52 ahead of 5100 takes every destination table 52
  covers, an overlay destination live or held and a marked one among them, so
  while Tailscale uses an exit node, that exit's default takes them all. The
  reconciler reports each overlay prefix taken, as below.
- **A full tunnel of wg-quick** adds 2 rules with no priority, so added after
  the reconciler's, with no rule between local's and 5100, they go to 5099 and
  5098: `lookup main suppress_prefixlength 0` at 5098 and
  `not fwmark 0xca6c lookup 51820` at 5099. A route of main longer than /0 that
  covers the destination answers at 5098. WireGuard's table, which holds a
  default, takes every other lookup at 5099 but one carrying WireGuard's own
  mark, an overlay destination live or held and one marked 0x72 among them.
  Added before the reconciler's, with no rule but the kernel's own, they go to
  32765 and 32764, and 5110 answers every overlay destination ahead of them.

The reconciler takes no lookup back from another program's rule, and reports one
that takes it. After each pass that applies without error, among the passes
[when a pass runs](routing.md#when-a-pass-runs) lists, it asks the kernel where
3 kinds of lookup end, on the socket it writes with:

- An unmarked lookup of one address of each overlay prefix it holds: the first
  address after the prefix's network address outside every prefix `cap.table`
  assigns and every [carve-out](antispoof.md#carve-outs), or where those leave
  none, the first that lies in no carve-out and that no assigned address equals,
  or the one address of a full length prefix, and none where carve-outs and the
  addresses `cap.table` assigns take every address of the prefix. The prefix is
  taken when the answer is anything but a route out of the tun, from any table,
  or the refusal of an unreachable route, the hold's among them.
- An unmarked lookup inside each carve-out of an overlay prefix it holds. The
  addresses it may ask are those after the carve-out's network address, or the
  one address of a /32 or /128 carve-out. It asks at the first of them that no
  link of the host holds. Where the host's links hold every one of them, it asks
  at the first of them, a held address, even where the network address itself is
  unheld, as in a /31 or /127 whose second address alone is assigned. Besides
  the answers above, the host's own route there leaves by a live hop on a link
  the carve-out is carved for, as the link's connected route in main, at the
  carve-out's prefix with no gateway, or the local route of the asked address on
  a link that holds it, and any other answer takes the carve-out. One address
  stands for each prefix and each carve-out, so a rule or route that takes only
  part of either goes unseen, and on macOS, which keeps one table and answers a
  neighbor by its host route, any unicast route out of the carve-out's own link
  reads as the host's own.
- A lookup marked 0x72 for each send of a live session, in both families: toward
  the address the session sends its underlay to, from the source and out of the
  interface its datagrams carry where they carry one. A session a peer opened
  sends from the address and interface its peer's datagram reached, a session
  sending on a socket connected to its peer from the address that socket is
  bound to, with the interface of its pin where it has one, and an unpinned
  session to a link-local peer out of the interface the peer's zone names
  ([the underlay socket](design/limits.md#the-underlay-socket),
  [sockets connected to 1 peer](platforms.md#sockets-connected-to-1-peer)).
  Sends carrying the same address, source and interface are asked once. A lookup
  naming an interface no device holds when the pass names it is answered
  `a refusal (no such device)`, which is `ENODEV`, and nothing is asked, unless
  its send goes on an IPv6 socket connected to the peer, whose lookup is asked
  ([ip6_datagram_send_ctl](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/ipv6/datagram.c#L855),
  [ip_route_output_key_hash_rcu](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/ipv4/route.c#L2804),
  [udpv6_sendmsg](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/ipv6/udp.c#L1683)).
  The lookup is taken when the answer is a route out of the tun, from any table
  but local. Another program's table answering it out of another device is not
  reported, since RANet3's underlay inside another tunnel is a setup that works.

The reconciler reports a lookup when it becomes taken, when a taken one's answer
changes and when it stops being taken, in the log, `status --long`, JSON
`kernel.taken`, 2 gauges and the `kernel.taken` event, as
[watching it](routing.md#watching-it) lists. The check has these limits:

- It asks 1 address of each prefix, so a rule that takes only part of a prefix
  is reported only where that part holds the address, and another program's
  unreachable route at that address reads as the hold.
- It asks the addresses live sessions send to, so a rule that takes the underlay
  toward a peer no session reaches is not reported.
- The reconciler sends an overlay lookup its destination, and an underlay lookup
  its destination, the mark and the source and interface its send carries, and
  nothing else. The kernel fills in the rest
  ([inet_rtm_getroute](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/ipv4/route.c#L3319),
  [inet6_rtm_getroute](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/ipv6/route.c#L6232)),
  so a rule selecting by anything else a send carries, such as its ports, meets
  the lookup as those functions decide, and may take traffic the check never
  asks about.
- It asks what the sends carried when the pass ran, so a send that moves between
  a pin, a connected socket and neither is asked anew at the next pass, and the
  lookup it left is reported as no longer asked where it was taken.
- A route is judged by the first next hop the kernel's answer names, so another
  hop of a multipath route is not read. Which hop comes first is the kernel's
  ([fib_add_multipath](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/ipv4/fib_semantics.c#L1709),
  [rt6_fill_node](https://github.com/torvalds/linux/blob/940de590b839f71d6dc846160534bf202401b8b7/net/ipv6/route.c#L5902)).
- Another program's rule wakes no pass, so a rule added between passes is
  reported by the next periodic pass, `cap.table.reconcile` later at most.
- macOS has no policy rules and no mark, so it asks the overlay's lookups alone,
  as a socket bound to no interface meets the one table. The prefix is taken
  when the answer is anything but a route out of the utun or the hold's own
  reject on `lo0` at the prefix, such as another program's longer route inside
  it, and the answer names that route as `route -n get` does. The underlay's
  lookups are not asked, since its datagrams name the interface the selection
  answers, which never holds the utun.

### A BGP speaker on the same host

A BGP speaker such as BIRD or FRR beside RANet3 often reaches a multihop
neighbor by main's default alone. Its sessions are unmarked lookups, so 5410
skips main's default for them. Where the mesh's longest match for the neighbor
is a route longer than /7 for IPv4 or /15 for IPv6, 5420 sends the session into
the tun, as row L8 of
[where a lookup ends](routing.md#where-a-lookup-ends-on-linux) gives. Where the
speaker's source lies in this node's own prefixes, 5430 sends it to the mesh's
route of any length, its default among them, as row L11 gives. The session then
rides the mesh and fails with the mesh's route, even though main reaches the
neighbor. Where the mesh's longest match is a hold, 5420 refuses the session
instead, as row L9 gives, and where it is a throw, the lookup goes on past 5420
and 5430 to main at 32766, as row L10 gives, and main reaches the neighbor.

A rule `from <its sources> lookup main` between the reconciler's 2 blocks, at a
priority from 5191 to 5398, ahead of the rule `cap.table.sourced` writes at
5399, keeps those sessions on main:

```sh
ip -4 rule add priority 5300 from 192.0.2.1 lookup main
ip -6 rule add priority 5300 from 2001:db8::1 lookup main
```

It comes after 5110, so a destination inside `overlay` still reads the mesh's
table, a live one into the tun and a held one refused, and before 5410 to 5430,
so main's longest match, its default among them, answers every other lookup from
those sources that main holds a route for. Such a lookup then ends in main
whatever the mesh's table holds for it, a subnet another node announces outside
the overlay among them. The reconciler writes only the rules it derives from the
config, so this one is the host's own, written by `ip rule` or networkd's
`[RoutingPolicyRule]`.

### Exit mode beside other programs

[Exit mode](routing.md#exit-mode-on-linux) adds 5405, 5435 and 5440 to the
second block. Each layout below was measured in network namespaces holding the
reconciler's rules and table with `cap.exit.forward` naming a bridge, a LAN host
behind another link it leaves out, and an internet host beyond the uplink, in
both families and in 3 states: the mesh's defaults live, the defaults retracted,
and after the daemon was killed with `SIGKILL`. In the last 2 the mesh's table
holds no default, so 5440 finds none and the lookup goes on to main, as
[limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) declares.
After `SIGKILL` the rules stay, the tun goes with the process, and a held
overlay destination is refused by its hold.

- **Tailscale using an exit node.** Tailscale 1.104.2 writes its rules at 5210
  to 5270 and holds in table 52 a default through its tun, with throws for the
  loopback, the uplink's network and over IPv6 `fe80::/64`. Its rule at 5270
  comes ahead of 5440, so in every state table 52's default takes the host's own
  traffic, the bridge's and the LAN's into Tailscale's tun. An overlay
  destination still reaches the mesh at 5110. Tailscale's own sockets, marked
  `0x80000/0xff0000`, leave by main at 5210. The node's underlay skips 5110 to
  5190 and then meets 5270, so it leaves by Tailscale's tun, but toward the
  uplink's own network, which table 52 throws. This is a case RANet3 cannot
  hold: while Tailscale uses an exit node, RANet3's sessions to a peer beyond
  the uplink's network ride inside Tailscale's tunnel and fail with it, and the
  host's traffic follows Tailscale's exit rather than the mesh's. Removing
  `cap.exit` leaves the host's traffic to Tailscale's exit alone, and the
  underlay leaves Tailscale's tunnel only while Tailscale uses no exit node, as
  [Tailscale at its default base](#another-programs-rules) measures.
- **A firewall restoring the conntrack mark with the full mask,**
  `meta mark set ct mark` in a route chain at output with no save. The
  underlay's datagram leaves the chain with mark 0 and is routed again from the
  uplink's address with `iif lo`, which 5405 sends by main, so the underlay's
  datagrams, UDP as IKE's and an IP protocol with no port as ESP's, reach the
  far side by the uplink in every state and never enter RANet3's own tun.
- **kube-proxy and Cilium.** kube-proxy's masquerade reads `0x4000` and Cilium's
  rule at 9 reads `0x200/0xf00`, and neither reads a bit of 0x72. The underlay
  leaves by the uplink in every state, the masquerade counts no packet of
  RANet3's, and the host's own traffic and the bridge's follow the mode.
- **Docker 29.9.1.** Its `DOCKER-FORWARD` chain accepts whatever enters by its
  bridge, so with `forward` naming the bridge the bridge's IPv4 flow enters the
  tun masqueraded to the tun's address by Docker's own
  `oifname != "docker0" masquerade`, under either `FORWARD` policy. Docker sets
  `ip filter`'s policy to `drop` where forwarding was off before it started, and
  that policy drops every other forwarded IPv4 packet, a LAN's among them,
  before it leaves, whatever the mode. A link `forward` names other than
  Docker's bridge then needs an accept in `DOCKER-USER`, as
  [Docker's packet filtering](https://docs.docker.com/engine/network/packet-filtering-firewalls/)
  describes. Docker leaves `ip6 filter`'s policy at `accept` and writes no IPv6
  masquerade, so a container's IPv6 flow enters the tun from its own address,
  which the tun read drops unless this node announces the bridge's network.

5435 selects the networks of each link `forward` leaves out, as
[exit mode](routing.md#exit-mode-on-linux) lists, so a `fib` expression's
reverse path check of a reply to one finds main's route, as row E2 of
[where a lookup ends](routing.md#where-a-lookup-ends-on-linux) gives. A strict
`fib` chain's IPv4 check finds the mesh and drops the reply to a network routed
beyond such a link, to a network 5435 leaves out for overlapping the overlay,
and to the hosts of a network 5435 leaves out for overlapping this node's own
prefixes that lie outside those prefixes. The hosts inside this node's own
prefixes reach the mesh through 5430 both ways, and their replies pass. Naming
the link in `forward` serves only traffic the owned-source rule passes,
masqueraded to the tun's address or announced, as
[what forwarded traffic meets](#what-forwarded-traffic-meets) states. For the
rest, keep the chain's IPv4 check off that traffic.

### The kill switch beside other programs

Under `cap.exit.fallback = "none"`
[the kill switch](routing.md#the-kill-switch-on-linux) adds 5445 and 5450 to the
second block and writes three chains in `inet ranet3`. At priority 2147483646,
`fallback` filters at `postrouting`, `output` at `output` and `routed` at
`forward`. The routed chain checks forwarded packets before postrouting source
translation, so later masquerade cannot pass a packet from an own prefix on an
unlisted link to a public destination.

- **A firewall's author.** A chain at 2147483647 at postrouting sees only what
  the switch passed and can drop or count, since a filter chain
  [routes nothing again](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nft_chain_filter.c?id=940de590b839f71d6dc846160534bf202401b8b7#n15)
  and a route chain
  [hooks output alone](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nft_chain_route.c?id=940de590b839f71d6dc846160534bf202401b8b7#n138).
  At output the switch's chain reads the link of the packet's first route
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/ip_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n120),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/output_core.c?id=940de590b839f71d6dc846160534bf202401b8b7#n116))
  whatever priority a route chain or NAT there runs at. A route chain that marks
  or rewrites a packet at output, NAT at output, and a filter chain marking at
  `raw`, `mangle` or `filter` all run before the postrouting chain, which judges
  the link the packet leaves by after them
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/ip_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n437),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/ip6_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n248)).
  Output's fib line passes a packet whose destination `fib daddr type` reads
  local
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/netfilter/nft_fib_ipv4.c?id=940de590b839f71d6dc846160534bf202401b8b7#n58),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/netfilter/nft_fib_ipv6.c?id=940de590b839f71d6dc846160534bf202401b8b7#n89)),
  whatever gave the packet that destination, NAT at output or a route chain
  rewriting it, and postrouting judges that packet by the link the reroute at
  output gives it
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/netfilter.c?id=940de590b839f71d6dc846160534bf202401b8b7#n49),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/netfilter.c?id=940de590b839f71d6dc846160534bf202401b8b7#n44)).
  The labs measured three such layouts in both families. A send beyond the LAN
  that a route chain at output marked into a table holding a local default on
  `lo`, its destination not read local, met output's drop. A send bound to the
  uplink that NAT at output sent to 127.0.0.1 or ::1, or to an address the host
  held on another link, passed output's fib line, left by the uplink and met
  postrouting's drop. One bound to the uplink that NAT at output sent to the
  uplink's own address left by `lo` and was delivered. A kernel tunnel's outer
  packet meets output's lines by the link of its first route and postrouting's
  with the tunnel as its input link, so one first routed into the tun or `lo`
  that a route chain at output routes beyond the LAN passes output's `oifname`
  line, and postrouting's forwarded line where the tunnel is outside `forwarded`
  and `fib daddr type` does not read its destination local. Each is as
  [limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) declares.
  Each of these layouts, a socket's own mark, route chains marking, overwriting
  and clearing the mark at mangle, at 400 and at 2147483647, filter chains
  marking at filter, at mangle and at raw, restores of the connection's mark
  guarded and unguarded, NAT at output after the tun and to the uplink's own
  address, was measured in both families with the mesh's defaults present,
  retracted and after `SIGKILL`, and no packet of the host's own reached the
  internet host by the uplink.
- **Tailscale and other VPNs.** Tailscale marks its own sockets `0x80000`, which
  its rule at 5210 sends to main, a kernel WireGuard with a `fwmark` marks its
  own, and the host's own IPsec sends its ESP by the uplink. The mark line
  passes RANet3's mark 0x72 alone, so it passes none of them. Each, and a kernel
  tunnel's outer packet, GRE, IPIP, SIT or WireGuard, meets output with no input
  link
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/ip_output.c?id=940de590b839f71d6dc846160534bf202401b8b7#n120),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/output_core.c?id=940de590b839f71d6dc846160534bf202401b8b7#n116)),
  so output's lines judge it as the host's own, and their drop takes one beyond
  the LAN unless another line of [the list](routing.md#the-kill-switch-on-linux)
  passes it. The tunnel lab, with the host opening every flow and `inbound`
  empty, measured no outer packet of GRE in IPv4 or of WireGuard in either
  family reaching the internet host, with the mesh's defaults present, retracted
  and after `SIGKILL`.
- **A firewall restoring the conntrack mark with the full mask,**
  `meta mark set ct mark` or `CONNMARK --restore-mark` at output. It sets
  RANet3's own IKE and ESP to mark 0, so routing sends them into the tun or to
  5450, and the chains' drop takes what leaves by the uplink beyond the LAN
  unless another line passes it. Under the switch RANet3 then loses its underlay
  to each peer beyond the LAN whose packets no other line passes, and no exit
  can be reached by it. A restore that leaves 0x72 alone keeps it: one guarded
  on an unmarked packet, `meta mark 0 meta mark set ct mark`, or one under a
  mask holding none of 0x72's bits,
  `CONNMARK --restore-mark --nfmask 0xff00 --ctmask 0xff00`.
- **kube-proxy and Cilium.** The chains' mark line passes RANet3's underlay only
  while its mark reads 0x72 exactly, so with any other bit set on it the
  underlay meets the other lines, and their drop beyond the LAN unless another
  line passes it. kube-proxy's `0x4000` and Cilium's `0x200/0xf00` go on the
  packets their rules select, which RANet3's underlay is not, so the mark line
  passes it. A pod's traffic forwarded from a link `forward` leaves out keeps
  its routes and passes the chain's forwarded line toward a destination
  `fib daddr type` does not read local
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/netfilter/nft_fib_ipv4.c?id=940de590b839f71d6dc846160534bf202401b8b7#n58),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/netfilter/nft_fib_ipv6.c?id=940de590b839f71d6dc846160534bf202401b8b7#n89)),
  and one `forward` names follows the switch as the host's own.
- **Docker.** A bridge `forward` names follows the switch as the host's own: its
  containers' lookups meet 5410, 5440, 5445 and 5450 as the host's do, and what
  leaves by a link outside the mesh meets the chains, where the forwarded line
  does not pass it and the drop takes it unless another line passes it. A bridge
  `forward` leaves out keeps the routes it had and passes the chain's forwarded
  line whatever the state, toward a destination `fib daddr type` does not read
  local
  ([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/netfilter/nft_fib_ipv4.c?id=940de590b839f71d6dc846160534bf202401b8b7#n58),
  [IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/netfilter/nft_fib_ipv6.c?id=940de590b839f71d6dc846160534bf202401b8b7#n89)).

A reverse path check, rp_filter's strict mode or NixOS's strict and loose fib
chains, passes under the switch as it does without it: the replies of a flow
from a link `forward` leaves out, of a listed service and of the underlay.

## Routes on macOS

On macOS there are no tables and no `rt_proto`, so ownership is by interface and
by shape: a route out of its own utun whose gateway is a link address naming
that interface. The guarantee holds while nothing else writes routes out of
RANet3's utun. Tailscale's `100.64.0.0/10` on its own utun has exactly the shape
described above, so a reconciler pointed at that interface would adopt and
withdraw it.

The way RANet3 creates its device keeps that from happening. It asks for the
next free utun unit, or for the unit `link.tun` names. Creating a named unit
fails while another tunnel holds it, so the device is never one another tunnel
is already using.

Other tools install interface-scoped routes too. A macOS host running Tailscale
carries a scoped `255.255.255.255` entry with a link gateway and `RTF_STATIC`.
The reconciler leaves `255.255.255.255/32` out of every dump by destination and
never installs it.

Any other scoped route of the reconciler's shape out of its own utun is read
back as its own. A pass withdraws it when the mesh does not select it. macOS
keeps no source with a route, so a source-specific route another program wrote
there is withdrawn and installed again.

The reconciler installs 4 kinds of route scoped to the utun, which answer a
socket bound to neither the utun nor an address on it only where
[where a lookup ends on macOS](routing.md#where-a-lookup-ends-on-macos) gives.

- A source-specific route. Interface scope is the only thing on this platform
  that draws the distinction a source prefix draws.
- An unreachable hold but an overlay prefix's. macOS has 1 forwarding table, and
  an unscoped hold would shadow every other way to its prefix. An overlay
  prefix's hold is there to shadow them, and goes on `lo0`, as below.
- A route outside the overlay inside another program's or the host's unscoped
  route longer than `/0` out of another interface, a member of the zero-free
  cover among them, and the pieces outside the overlay of one there that holds a
  prefix of the overlay. Linux answers by such a route of `main` ahead of the
  mesh's table, and macOS by its one longest match, so the mesh's route, if left
  unscoped, would take that route's traffic, as
  [where a lookup ends](routing.md#where-a-lookup-ends-on-macos) gives.
- A route that would carry the host's own traffic, in mode off or in a family
  [`cap.exit`](configuration-reference.md#capexit) leaves out. Such a route is
  one that [counts as a default](routing.md#routes-that-count-as-a-default).

Under `cap.exit` without `via`, in each family the tun holds an overlay address
of, every route outside the first 3 kinds is installed unscoped, so the Mac's
own traffic takes the mesh's exit without every program binding first. In mode 3
the reconciler declines every route that counts as a default but its steered
defaults, as [routing](routing.md#the-zero-free-cover-on-macos) describes.

Tailscale makes the same split on the same host. Its exit-node default is scoped
to its utun, and its `100.64.0.0/10` is not.

An unscoped `0.0.0.0/0` or `::/0` out of the utun would collide with the host's
own default. Under `cap.exit`, in a family the mode covers, the reconciler
installs a route holding its family's zero address as the members of the
zero-free cover it contains, as
[routing](routing.md#the-zero-free-cover-on-macos) describes, with which `/0` a
Mac takes. [Exit nodes](exit-nodes.md#what-to-advertise) says why an exit
advertises the `/0` only.

The daemon writes nothing outside its utun but reject routes on `lo0`, unscoped,
via `127.0.0.1` or `::1`: the hold of each overlay prefix, and under
`fallback = "none"` the 18 rejects of
[the kill switch on macOS](routing.md#the-kill-switch-on-macos). It owns a route
of that shape at those keys alone, whoever wrote it, and since
`route add -reject` writes the same shape, one of another program's at another
key is never touched. Another program's route at a reject's key, such as another
VPN's `128.0.0.0/1`, is reported and never removed, and the switch does not read
back while it stands. Another program's route inside a reject's key is longer
than the reject and carries its traffic, as Tailscale's own routes do, each
longer than the rejects, which
[limits](design/limits.md#the-kill-switch-on-macos) declares. A datagram it
sends without a pin names the interface the selection answers from the host's
routes, so another VPN's full tunnel or a second uplink's route carries it as it
carries any other program's traffic. One sent from a pin names the address the
peer reached as its source and leaves by the interface the kernel takes for that
address, as [routing](routing.md#the-underlays-interface-on-macos) describes.

What a scoped route does not give you is automatic use of an exit-announced
address. An unbound socket whose longest unscoped match leaves by another
interface passes a scoped route over, so Safari, curl and ssh keep the address
of whatever interface the host was already using outside the mesh's unscoped
routes, as [where a lookup ends](routing.md#where-a-lookup-ends-on-macos) gives.
macOS has no `ip rule`: outside the mesh's unscoped routes, selecting a scoped
route means `bind()` to an address on the tun or `IP_BOUND_IF` to the tun
itself, per application, and RANet3 provides neither. `cap.exit` takes the
host's own traffic into the mesh unscoped instead, as above.

There is a second-order effect too. On an IPv4-only network the mesh address can
be the host's only global IPv6 address. The host's own source address selection
([RFC 6724 section 5](https://www.rfc-editor.org/rfc/rfc6724.html#section-5))
picks the source for traffic outside the mesh, and RANet3 takes no part in it. A
packet the host sends from the mesh address dies at the first BCP 38 filter, and
nothing on the host shows why.

An install that collides with a route another program holds is reported once and
left alone. macOS has no route replace, and the collision does not resolve
itself. The route stays in the diff, and every pass attempts the install again
without another report. A collision at a member of the zero-free cover keeps
that family's whole cover out, as
[routing](routing.md#the-zero-free-cover-on-macos) describes.

The `kernel routes reconciled` line leaves such a route out of `added`. `status`
and the scrape count it as skipped, the scrape as
`ranet3_kernel_routes_skipped`. A pass that moved nothing logs no
`kernel routes reconciled` line at all.

## Addresses and the tun

Only an address this process added is ever removed, and one already on the link
belongs to whoever put it there. An address the link already holds at another
prefix length is left alone and reported as
`kernel is leaving an address another writer holds`. An address the reconciler
added is removed only while the link still holds it at the length it was added
with.

The reconciler owns an address only on evidence that its own request made the
entry, and deletes it only when a read right before the delete shows the entry
is still that one. Otherwise it leaves the address and logs
`kernel assigned an address it cannot prove it created, so it never removes it`
or `kernel is leaving an address it cannot prove is still the one it added`. On
Linux it creates an address with `NLM_F_EXCL`, so the kernel refuses one already
at the prefix with `EEXIST`. It watches the address notifications, joined before
the add, until the delete, and a delete of the prefix or a notification the
kernel dropped ends the claim. For IPv4 it also keeps the creation stamp the
kernel echoes to its own request, and any notification naming the prefix but its
own creation's ends the claim, so another writer's delete and add of the prefix
is seen however soon it follows. The kernel echoes an IPv6 creation to nobody
and posts the end of its duplicate address detection later, so for IPv6 the
exclusive add is the evidence. The kernel keys an IPv6 entry on a link by its
address alone and posts a delete for every removal of one, so while no delete
names the prefix the entry is the one the add made, and another writer's change
to it leaves it the reconciler's.

macOS has no exclusive assignment. `SIOCAIFADDR` and `SIOCAIFADDR_IN6` rewrite
an entry already at the address, at any length, and answer as for a new one. The
reconciler refuses an address a listing made right before the ioctl shows. For
IPv4 it also opens a socket on the kernel's address events before that listing
and reads it again right before the ioctl, refusing an address another writer
assigned since. It owns the address only when the ioctl's own
`KEV_INET_NEW_ADDR`, alone and with no event missed by any socket meanwhile,
proves the entry new. It keeps the socket until the delete, which it skips once
an event names the address or any event was missed. `SIOCAIFADDR_IN6` posts no
event for an entry it makes or rewrites, only `KEV_INET6_NEW_USER_ADDR` once
duplicate address detection ends. So for IPv6 the reconciler opens the socket
first, reads it, and lists the utun last, right before the ioctl, refusing an
address that listing shows. Another writer's assignment between that listing and
the ioctl is still rewritten unseen, so nothing proves an IPv6 entry new. The
reconciler owns an IPv6 address only on a utun the daemon created and holds
open, whose addresses are its own and go away with it, and only when no event
named the address from the opening through the ioctl and none was missed. It
keeps the socket until the delete, which it skips once a delete of the address
or a missed event shows, and the end of duplicate address detection leaves the
entry its own. On any other device it owns no IPv6 address, logs
`kernel assigned an address it cannot prove it created, so it never removes it`
with the address, and leaves it there until the device goes.

What remains is the gap between one read of the kernel and the next write. On
Linux another writer's delete and add of the prefix between the last read of the
notifications and the delete goes unseen. On macOS another writer's assignment
between the last read and the ioctl is rewritten to the reconciler's length. For
IPv4 the ioctl's own events show it, so the reconciler does not own the entry.
For IPv6 nothing shows it, so an assignment between the listing and the ioctl,
one call apart, is rewritten, and owned only on the daemon's own utun, which no
other writer has a reason to configure. That stays so until macOS offers an
exclusive IPv6 assignment or an event posted as the ioctl makes an entry.
Another writer's delete and assignment of the address between the last read of
its events and the delete goes unseen.

Only a tun the operator created outlives the process. An instance killed
outright leaves its addresses on such a device. The next instance finds them
already there and treats them as another writer's, so it keeps them even at a
clean shutdown. The routes the killed instance left carry the protocol marker,
and the next instance takes them back as its own.

On Linux the reconciler turns on `promote_secondaries` for the tun at start.
When a primary IPv4 address comes off the tun, the kernel promotes the next
address of that subnet instead of removing it too. A tun with no IPv4 address
loses every IPv4 route through it, another writer's among them.

Under the default name the device itself is only ever created: a `ranet3` that
already exists is refused rather than joined, so it never takes a device another
tunnel is using.

## The packet filter

`cap.egress` writes into the packet filter, where the same 3 rules hold. It
writes its chains in the nftables table `inet ranet3`, which the antispoof
filter and the kill switch share, [below](#the-nftables-table): a nat chain at
postrouting, a filter chain at forward, `forward`, with
[IPv6's chain](exit-nodes.md#the-nftables-chains) beside it, and for each family
it translates, the advertised ones and both beside an egress segment, the set it
counts each source's flows in for
[each source's share](exit-nodes.md#each-sources-share-of-the-flows), the set of
the sources whose class is `none`, and the timeout objects of the flows it
translates. A family's limit line counts in that family's set of flows: IPv4's
in `forward` and IPv6's in `forward6`, the regular chain `forward`'s first line
goes to. The table's name and its chains', sets' and objects' names are the
whole of its ownership claim, as `rt_proto` is the reconciler's. It writes only
those and reads them back as
[refusing to advertise](exit-nodes.md#refusing-to-advertise) lists, so a rule
another writer puts in one of its chains or edits there, or a table it sets
dormant, which changes what the chain does to a packet, is undone by the next
pass, as is a source another writer adds to or takes from a set of untranslated
sources. A catchall element is the element a lookup in a set falls back to where
it finds no other. The next pass also undoes one that another writer adds and
that widens such a set, and an expression another writer puts on one of the
set's elements. It does not read back the sets' counts.

The chains and timeout objects an earlier version wrote in the table
`inet ranet3` are its own, as
[refusing to advertise](exit-nodes.md#refusing-to-advertise) names them, and a
chain of the table under any other name is another writer's. A pass writes,
replaces or deletes nothing but its own, beyond
[what goes of another writer's](#what-goes-of-another-writers). It replaces the
chains' rules in 1 transaction, so no packet is ever evaluated against half a
ruleset. When a chain, set or timeout object of the translator's reads back
otherwise than written and the difference is one nf_tables will not change in
place, the pass deletes it and makes it again in that transaction, except where
another writer holds it, as
[a writer's own that another writer holds](#a-writers-own-that-another-writer-holds)
gives. Where nf_tables refuses that transaction with `file exists`, the pass
sends it once more as [the nftables table](#the-nftables-table) gives. The
withdrawal of `cap.egress` removes nothing of another writer's beyond
[what goes of another writer's](#what-goes-of-another-writers).

Another writer's chain holds a family [not ready](exit-nodes.md#readiness) only
where a rule of it goes to or uses a chain, set or object of the translator's
that an earlier version wrote, or that reads back otherwise than written in a
difference nf_tables will not change in place. Where that is one an earlier
version wrote, the pass keeps it, and both families stay not ready with a reason
that names it and what holds it, as [the nftables table](#the-nftables-table)
gives. Where that is one the translator writes, the pass does with it what
[a writer's own that another writer holds](#a-writers-own-that-another-writer-holds)
gives. Where another writer's rule, in a chain the pass does not empty, uses a
set of flows read back under another share, nf_tables refuses the pass, since
that set differs in its comment. The family the object is in stays not ready,
both families for a chain they share, with the reason that section gives.

It removes its chains, sets and timeout objects at a shutdown whose tun went
with the mesh, and the table with them as
[the nftables table](#the-nftables-table) gives. At `ranet3 down` it keeps them
all, its nat chain with its rules among them, and writes in its forward hook's
chains the rules of a stopped translator, as
[down and up](exit-nodes.md#reloads-down-and-up) gives, and a shutdown ends the
same way where the tun outlives the mesh or that cannot be read, as
[the tun device](design/limits.md#the-tun-device) gives. What an earlier
instance left carries the same names and is adopted, then brought to what the
configuration now asks for, and a rule of a family the configuration no longer
covers goes with the first pass's rewrite of the chains.

Nothing here writes iptables. The 2 are separate registries in the kernel, an
`iptables-nft` rule is visible here as an ordinary nftables table, and the
conflicts everybody remembers between firewall managers are an iptables problem
this declines to join. A host still running legacy iptables is invisible to the
conflict report below for the same reason.

Other source translation at the same hook is reported rather than fought over.
Several nat postrouting chains coexist at `srcnat` priority, Docker's and
Tailscale's among them, and the first one to translate a connection
[keeps it](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nf_nat_core.c?id=940de590b839f71d6dc846160534bf202401b8b7#n929)
for that connection's lifetime. The translator's chain is at priority 99, 1
below `srcnat`, so it runs ahead of every chain at `srcnat` whatever order the
chains were made in. An operator who wants to translate a mesh flow itself
writes a chain below 99, or one at 99
[made after the translator's](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/core.c?id=940de590b839f71d6dc846160534bf202401b8b7#n147).
A flow such a chain translates leaves without this node's translation, its
timeouts and its count of translated flows, and the limit still counts it in its
source's [share](exit-nodes.md#each-sources-share-of-the-flows). Deleting a
neighbor's rule instead would break whatever installed it.

`status` and the log name the other chains instead and leave them alone. Their
rules and this one are usually disjoint, since this one matches on the mesh
device in both directions.

The scrape counts the other chains as `ranet3_egress_conflicts`. The report
covers nat postrouting chains at priority 99 or below, which can run ahead of
the translator's, in `ip` and `ip6` tables of the families it translates and in
`inet` tables, whose chains hook both families, another writer's nat chain in
the table `inet ranet3` among them. It leaves out chains past 99, which run
after it.

A class of `none` binds its flows to the source they carry in the translator's
chain, at priority 99, so a host's masquerade at `srcnat` or after leaves them
alone, and a chain below 99, or one at 99 made after the translator's, still
translates them, as [for every mesh flow above](#the-packet-filter).

The filter chain at forward, priority 0, runs beside the host's own filter
chains at that hook: a packet passes only where no chain drops it, so its
refusal of a flow past its source's
[share](exit-nodes.md#each-sources-share-of-the-flows), and its drop of a packet
no flow is tracked for out of the mesh under a class that translates or into it
under `return`, end that packet whatever the others say, though a chain after it
that holds a source's packets can let that source's flows past the share, as
[a rule that holds forwarded packets](#a-rule-that-holds-forwarded-packets)
gives. A packet a host rule exempts from connection tracking, such as a
`notrack` in a raw chain, counts as one no flow is tracked for, and leaves the
mesh only under a class of `none`.

The kernel settings an exit's traffic crosses stay the host's, but for the
connection tracking timeouts of the flows it translates. The translator writes
no routing rule and no sysctl, neither the mesh tun's nor an uplink's, so the
rules the reconciler derives and those of other programs, the host's routes,
`forwarding` and reverse path filtering decide where a packet goes. It reads
`net.netfilter.nf_conntrack_count` and `nf_conntrack_max` and writes neither.
Its timeout objects set the timeouts of its translated flows alone, and every
other connection keeps the host's. It asks the kernel where an exit's packets
would go and back instead. A family the answer does not carry out of the tun and
back again is [not ready](exit-nodes.md#readiness), and the reason names the
device's IPv4 `forwarding` at 0 or reverse path filtering, the larger of
`net.ipv4.conf.all.rp_filter` and the device's own, when either is set where the
lookup failed.

While the exit runs, `nft list ruleset` lists its ICMP timeout objects in a form
nft 1.1.7 does not load back, so a full listing saved then fails to load whole.
Save the ruleset table by table with `nft list table <family> <name>`, leaving
out the table `inet ranet3`, whose writers make their chains again on the pass a
load wakes.

[The antispoof filter](antispoof.md) writes its chains in the same table,
`inet ranet3`, on every Linux node: filter chain `entry` at postrouting,
priority `srcnat` + 10 (110), and with `overlay` filter chain `antispoof` at
prerouting, priority `raw` (-300). The same rules hold: it writes only its own
chains and sets and replaces them in 1 transaction.
[Its lifetime](antispoof.md#where-it-runs) says when its chains are taken over,
kept and removed. The conflict report above leaves its chains out, since they
are filter chains and translate nothing. Another base chain at the same hook,
such as a firewall's own raw chain, runs beside it: both see every packet, and
only a drop in either ends the hook. A firewall reload that flushes the whole
ruleset deletes the table with every writer's chains, and each puts its own back
on the pass the deletion wakes. When a chain or set of the filter's reads back
otherwise than written and the difference is one nf_tables will not change in
place, the pass deletes it and makes it again in 1 transaction, and no chain,
set or object of another writer's goes with it beyond
[what goes of another writer's](#what-goes-of-another-writers). Where a rule in
a chain that is not the filter's uses that set, or a rule or a map element of
another writer's goes to the filter's chain that reads back otherwise, the pass
does with it what
[a writer's own that another writer holds](#a-writers-own-that-another-writer-holds)
gives, and the filter reads [not ready](antispoof.md#readiness), with the reason
that section gives, until the first pass after that rule or element is gone.
Where nf_tables refuses one of the filter's transactions with `file exists`,
[the nftables table](#the-nftables-table) gives which it sends once more.

For a firewall's author, `entry` reads the source a packet leaves by the tun
with, after every source translation: each NAT chain at postrouting runs inside
NAT's own hook at 100, whatever priority it names, so the translator's at 99,
Docker's masquerade at `srcnat` and any other have run by 110. A container
masqueraded to the tun's address therefore enters the mesh, and one a bridge
forwards unmasqueraded does not. Another filter chain at 110 runs before or
after `entry` by the order the chains were made in, the later first, and neither
changes the source the other reads. A packet it drops meets no chain after it at
postrouting, [the kill switch](routing.md#the-kill-switch-on-linux)'s among
them.

`overlay` must not hold another overlay's space, such as Tailscale's
`100.64.0.0/10`: the antispoof filter would drop that program's peers' sources
arriving on its own interface. Tailscale's sources forwarded from `tailscale0`
into the tun are dropped by `entry` unless a masquerade gives them the tun's
address, since this node owns none of them.

### The exit's connection label

The exit's label is bit 127 of the connection label, the 128 bits the kernel
keeps on a connection entry for any program to set. What sets it and what its
stopped rules drop for it are on
[down and up](exit-nodes.md#reloads-down-and-up). No registry assigns the bits,
and a program numbering its labels from 0 reaches the highest last, so the
translator takes bit 127. Its rule sets that bit and keeps the others, as
[a rule's write of a label](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nft_ct.c?id=940de590b839f71d6dc846160534bf202401b8b7#n309)
does, and its drops read that bit alone. The bit is fixed in the build.

Another program that sets bit 127 on a connection of either family marks it as
one of the exit's, so while the exit is down, or after a shutdown that left its
stopped rules, the labelled drop
[down and up](exit-nodes.md#reloads-down-and-up) gives takes that connection's
packets as it takes the exit's flows', for as long as the connection's entry
lasts. A program that reads the bit for its own use finds it set on the exit's
flows. A program that clears the bit, or writes a connection's labels over
ctnetlink in fewer than 16 bytes, mask or not, since
[the kernel zeroes every word past the write's length](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nf_conntrack_labels.c?id=940de590b839f71d6dc846160534bf202401b8b7#n50),
or in 16 without a mask, as
[an update over ctnetlink without one does](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nf_conntrack_netlink.c?id=940de590b839f71d6dc846160534bf202401b8b7#n2155),
takes the mark off an exit's flow, whose replies then leave by the host's other
routes while the exit is down and the tun's routes are gone. The labels
extension every connection entry carries while the exit's rules are in place is
on [down and up](exit-nodes.md#reloads-down-and-up) with its cost.

### A rule that holds forwarded packets

Another program's rule can hold a packet forwarded out of the mesh after the
translator's chain `forward` and before the kernel confirms the packet's
connection at the end of postrouting
([IPv4](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nf_conntrack_proto.c?id=940de590b839f71d6dc846160534bf202401b8b7#n254),
[IPv6](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nf_conntrack_proto.c?id=940de590b839f71d6dc846160534bf202401b8b7#n411)).
A queue is one such rule when it hands each packet to a userspace reader, as an
inline intrusion prevention system does, at the forward hook after the
translator's chain `forward`, or at the postrouting hook at any priority below
the one at which the kernel confirms the connection. At the forward hook a chain
runs after the translator's where its priority is past 0, or at 0 where it was
[made before the translator's](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/core.c?id=940de590b839f71d6dc846160534bf202401b8b7#n147),
since at one priority the chains run by the order they were made in, the later
first. The `filter` table of iptables
[hooks forward at 0](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/netfilter/iptable_filter.c?id=940de590b839f71d6dc846160534bf202401b8b7#n28).
While such a rule holds the first packets of a source's flows, the source can
open flows past [its share](exit-nodes.md#each-sources-share-of-the-flows). A
first packet held there can drop out of
[the kernel's count](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nf_conncount.c?id=940de590b839f71d6dc846160534bf202401b8b7#n101)
of its source's flows. The flow it opens is admitted at the limit before the
hold, never meets the limit again, and stays open for its lifetime without being
counted. Measured with a queue at the forward hook whose reader held the first
packets, and with one whose reader answered each at once, flows got past the
share and stayed open, and with no such rule none did.

The kernel exit sets no total of its own. On such a host nothing RANet3 sets
bounds a source's flows below the maximum of the host's connection tracking
table, which RANet3 never sizes, so one source can fill that table. A rule that
leaves the packets arriving from the mesh's tun unheld leaves
[the share](exit-nodes.md#each-sources-share-of-the-flows) as it is on a host
with no such rule.

### The nftables table

On Linux the antispoof filter, kill switch and translator share `inet ranet3`,
each owning its chains and other objects by name. The translator alone also
holds [the source guard](exit-nodes.md#the-nftables-chains) in
`inet ranet3guard`, on a socket of its own:

| Writer                                                                                     | Chains                                                                                                                                                                | Sets and objects                                                                                                                                                                                                  |
| ------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [the antispoof filter](antispoof.md#where-it-runs), on every node                          | `entry`, filter at postrouting, priority 110, and with `overlay` `antispoof`, filter at prerouting, priority -300                                                     | the interval sets `carved4`, `carved6`, `owned4`, `owned6`, `none4` and `none6`                                                                                                                                   |
| [the kill switch](routing.md#the-kill-switch-on-linux), under `cap.exit.fallback = "none"` | `fallback`, filter at postrouting, `output`, filter at output, and `routed`, filter at forward, all at priority 2147483646                                            | the nine sets `forwarded`, `from4`, `from6`, `lan4`, `lan6`, `self4`, `self6`, `tcpports` and `udpports`                                                                                                          |
| [the translator](exit-nodes.md#the-nftables-chains), under `cap.egress`                    | `postrouting`, nat at postrouting, priority 99, `forward`, filter at forward, priority 0, the regular chain `forward6`, which `forward`'s first line sends IPv6 on to | for each family it translates the set `flows4` or `flows6`, the interval set `untranslated4` or `untranslated6` and 3 timeout objects, `udp4`, `tcp4` and `icmp4` in IPv4, and `udp6`, `tcp6` and `icmp6` in IPv6 |

Each writer reads back, rewrites and deletes only what its names give, beyond
[what goes of another writer's](#what-goes-of-another-writers). Another writer's
change to one of a writer's chains, a rule in one or one of its sets wakes that
writer alone, and a chain made, rewritten, renamed or deleted in the table wakes
the kill switch as well, whatever its name, since one of its own renamed away
carries the new name. No monitor reads the timeout objects, and the translator's
next read finds a change to one. A table message wakes every writer but its
sender, unless it is a `NEWTABLE` whose flags are 0, which makes the table or
clears its flags. One that deletes the table wakes them whatever it carries. A
flush of the whole ruleset deletes the table and another program setting it
dormant sets a flag on it, so each wakes every writer once, and the first write
of a writer's that the host takes after it, a pass or the translator's stop,
makes the table again or clears the flag, which wakes no other but the kill
switch for the chains it makes: the table it makes holds none of their chains,
and with the flag cleared it bypasses none. A writer's monitor that loses
notifications wakes that writer's pass at the loss, at each notification it
reads until its queue is empty, and at the read that finds it empty. No writer's
write wakes another writer's pass, but for the chain writes above that wake the
kill switch. Each writer makes the table where it is missing.

A writer's rewrite is the transaction that writes its chains and sets whole:
every write of the translator and of the kill switch, and every write of the
antispoof filter but its fill of its sets alone, which sends only the ranges
that changed. Where nf_tables refuses a rewrite with `file exists`, the writer
sends it once more with every named set of those it writes that the table holds
deleted and made again, the translator's sets of flows among them, whose counts
start again, and the pass's result is that second send's. A fill nf_tables
refuses is not sent again: the filter reads not ready with the fill's error, and
its next pass reads the sets against all they should hold and rewrites them.

The daemon counts its own writers. Each holds the table from its first write
that succeeds, or from the read that finds what an earlier instance of it left,
until its withdrawal, or until it ends without one. A withdrawal deletes only
its writer's chains, named sets and timeout objects. It never deletes the shared
table, even when its listing shows no other writer's content: another writer may
have added a chain after that listing. Once every writer withdraws, the table
remains empty for the next start to take over.

Each writer's pass also deletes what an earlier version of it wrote under the
names its own section lists, in the transaction that writes its own, and its
withdrawal deletes them with its own. Those sections are
[where it runs](antispoof.md#where-it-runs) for the antispoof filter,
[the kill switch on Linux](routing.md#the-kill-switch-on-linux) for the kill
switch and [refusing to advertise](exit-nodes.md#refusing-to-advertise) for the
translator. nf_tables deletes no chain that a rule of another chain or an
element of a named map goes to, and no set or object that a rule or an element
of a map uses. Where such a rule or element is another writer's and holds one of
those earlier names, the pass keeps that chain, emptied, or that set or object,
and writes the rest, and the writer names it as a fault until that goes and the
next pass deletes it: the antispoof filter in its readiness, the kill switch in
its `not holding` reason and the translator in the reason both families are not
ready. The fault names what holds it: the chain of a rule, a named map by its
name where its element goes to a chain, and a map alone where its element uses
an object. The pass and a withdrawal alike keep the writer's chain under an
earlier name emptied where it is a regular chain, and as it is where another
writer flagged it [binding](#what-goes-of-another-writers), since nf_tables
refuses its flush. A withdrawal deletes every set and object of the writer's,
whatever uses it, but for an [anonymous set](#what-goes-of-another-writers)
under one of its names, which it does not delete by name, since that set goes
with the rule that uses it. So while a rule or a map element of another writer's
uses a set or object the withdrawal deletes, the writer's own or an earlier
version's, nf_tables refuses the whole withdrawal and the writer's chains,
rules, sets and objects stay as they were.

A table another writer gave a flag other than dormant refuses every writer's
rewrite, and each writer names the flag beside the refusal: the translator in
the reason a family is not ready, beside the pass's error, the antispoof filter
in its readiness and the pass's error, which ends a start at its first pass, and
the kill switch in its `not holding` reason and the pass's error. The
translator's stop names the flag in its reason and its error both, down or at a
shutdown where the tun outlives the mesh or where whether it does cannot be
read. Where the table outlived the socket that set its `persist` flag, the
refusal is `operation not supported` and the reason names
`nft delete table inet ranet3`, which alone clears the flag and deletes every
writer's chains with the table. Where another program's open socket owns the
table, the refusal is `operation not permitted`, and the reason says what the
kernel does once that program closes the socket or stops, as the table flags of
[nft(8)](https://www.netfilter.org/projects/nftables/manpage.html) give: without
`persist` it deletes the table with the socket, and with `persist` it keeps the
table as in the case before, until `nft delete table inet ranet3`. No writer
deletes the table or makes it again over the flag. The translator's nat chain
needs Linux 5.2 or later, as [Linux](platforms.md#linux) gives. An `inet` nat
chain hooks NAT in both families, so on an exit that translates one family a
flow of the other that no chain translates gets the kernel's null binding, which
changes no address, and its port only where 2 flows would share a tuple, as on
any host with a NAT chain in that family.

An older RANet3 wrote the translator's chains in the tables `ip ranet3` and
`ip6 ranet3`, and the kill switch's in `inet ranet3_fallback`. Its clean stop
withdraws them, so they outlive an upgrade only where the older daemon was
killed or crashed, and the kill switch's also where it stopped for the mesh's
failure. No later instance writes or removes them. The old nat chain at priority
99 shows as a conflict in `status` on an exit that translates its family, while
the old forward chain and kill switch go on refusing and dropping by the
configuration they were written for. Delete them with
`nft delete table ip ranet3`, `nft delete table ip6 ranet3` and
`nft delete table inet ranet3_fallback`, or reboot.

#### What goes of another writer's

A writer's rewrite and its withdrawal empty or delete chains of its own. A rule
another writer put in one of those chains goes with it. That rule may go to a
chain the other writer flagged binding, or use an anonymous set. nf_tables ties
such a chain or set to the one rule that goes to it or uses it, and takes it out
with that rule, as
[nft_immediate.c](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nft_immediate.c?id=940de590b839f71d6dc846160534bf202401b8b7#n150)
does for a binding chain and
[nft_lookup.c](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nft_lookup.c?id=940de590b839f71d6dc846160534bf202401b8b7#n205)
rules use. Other writers' separate chains, sets and objects remain in the shared
table when a daemon writer withdraws.

#### A writer's own that another writer holds

A writer's rewrite deletes a chain, set or object of its own that reads back
otherwise than written in a difference nf_tables will not change in place, a
chain flagged binding aside, and makes it again in the same transaction. Where a
rule or a map element of another writer's goes to it or uses it, the rewrite
does one of two things while that rule or element stays:

- It keeps a set that differs in its size alone, where that size is at least the
  count of elements the writer fills the set with, an interval counting as one.
  The set keeps its name and that size, and the pass empties and fills it as it
  does every set it fills, so an element another writer added goes. Before Linux
  6.14 nf_tables counts each start and end the pass sends to an interval set
  against its size, two for most intervals, and refuses each pass that fills a
  kept set whose size is below the number of starts and ends sent. It keeps a
  timeout object that differs in its timeouts alone as it is. It writes its
  chains, rules and other sets and objects.
- It deletes any other, and nf_tables refuses the whole transaction of each pass
  that must delete it. A refused transaction
  [changes nothing](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/netfilter/nfnetlink.c?id=940de590b839f71d6dc846160534bf202401b8b7#n593),
  so the table holds what it held before that pass.

In both cases the writer names it and what holds it as a fault, as it names
[what an earlier version wrote](#the-nftables-table), until that rule or element
is gone and the next pass makes it again. The antispoof filter names it in its
readiness and the kill switch in its `not holding` reason. The translator names
it in the reason of the family it is in, and of both families for a chain they
share. Where the rewrite kept it and nf_tables took the pass, the writer's
chains and rules are written and in force, and the writer still reads not ready
or `not holding`, with what follows from that as
[the antispoof filter's readiness](antispoof.md#readiness),
[the translator's readiness](exit-nodes.md#readiness) and
[the kill switch](routing.md#the-kill-switch-on-linux) give. A second send after
`file exists`, which [the nftables table](#the-nftables-table) describes,
deletes such a set as it deletes every set of the writer's the table holds, so
nf_tables refuses it while that rule or element stays.

### pf on macOS

On macOS [the antispoof filter](antispoof.md#the-pf-anchor-on-macos) writes into
pf where `overlay` is written, through
[pfctl(8)](https://keith.github.io/xcode-man-pages/pfctl.8.html) alone, in the
grammar of [pf.conf(5)](https://keith.github.io/xcode-man-pages/pf.conf.5.html).
Apple's
[TN3165](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api)
says pf is not API, so a macOS release can change what pfctl prints or does, and
a pass that reads the anchor back otherwise than written reads not ready. The
same rules hold as for nftables: it writes only inside the anchor
`com.apple/ranet3`, a child of `com.apple` beside Apple's own, loads it whole or
its tables alone in 1 transaction each, and never runs `pfctl -e`, `pfctl -d`,
`pfctl -F` without `-a`, or `pfctl -f` without `-a`. It holds pf enabled by a
reference of its own, which leaves another program's reference and pf's running
state as they were when it gives its own back.

- The stock main ruleset in `/etc/pf.conf` calls `anchor "com.apple/*"`, and pf
  evaluates `com.apple`'s children in the order of their names. An operator's
  own rule for a source the anchor drops or passes, a block of part of an
  exemption among them, goes in the main ruleset ahead of the call, and a
  stateful rule of one's own that a flow over the mesh's utun can match keeps
  its states to their interface, with `set state-policy if-bound` in the main
  ruleset or `(if-bound)` on the rule, as
  [the limits](design/limits.md#the-antispoof-filter) give.
- `pfctl -F all` or another VPN's ruleset loaded over the stock one removes the
  call, and pf then evaluates no rule of the anchor. A call counts only where it
  evaluates the anchor for every packet into every interface in both families:
  `anchor "com.apple/*"`, which pfctl prints as `anchor "com.apple/*" all`, or
  the same with `in`. One that names `out`, an interface, `inet` or `inet6`, a
  protocol or an address leaves packets out of the anchor, and counts as none,
  and so does one inside an inline anchor's braces, such as
  `anchor in { anchor "com.apple/*" }`, which pf resolves relative to that
  inline anchor. A start with `overlay` written then refuses to run, as a Linux
  start refuses a filter its first pass does not read back, with
  `egress: the antispoof filter in pf anchor com.apple/ranet3 is not ready, since pf's main ruleset calls neither anchor "com.apple/*" all nor anchor "com.apple/*" in all at its own depth, so pf may evaluate no rule of com.apple/ranet3 for a packet in: a call that names out, an interface, a family, a protocol or an address leaves packets out of it, one inside an inline anchor's braces resolves relative to that anchor, pfctl -f /etc/pf.conf loads the stock ruleset again, and a ruleset loaded in its place needs that line`.
  A running filter that finds the call gone reads not ready with the same reason
  and keeps running. Either way the fix is the host's: load the stock ruleset
  again, or keep `anchor "com.apple/*"` with no qualifier in a ruleset of one's
  own, ahead of any `quick` pass meant to come after RANet3's drops. The daemon
  never edits the main ruleset.
- A `set skip` naming an interface outside the mesh, loaded with the main
  ruleset, makes pf pass every packet on it before any rule, a forged overlay
  source among them, and the start refuses the same way, with
  `pf skips en0, as a set skip loaded with the main ruleset asks, so pf evaluates no rule for a packet arriving there and a forged overlay source passes: pfctl -f /etc/pf.conf loads the stock ruleset again, which skips no interface`
  as the reason, naming every such interface. `pfctl -s Interfaces -v` lists
  whether an interface has a skip rule activated, as `man pfctl` on a Mac says,
  and prints `(skip)` after its name where it has one. A skip of the mesh's utun
  or `lo0`, as `set skip on lo0` asks, changes nothing the anchor drops.
- `pfctl -d` stops pf and ends every reference, the daemon's among them. The
  next pass, within 5 seconds, takes a new reference, which turns pf back on, as
  [readiness](antispoof.md#readiness) says with what the pass logs and how to
  turn the filter off.
- A crash leaves the anchor, its drops sparing a utun that went with the
  process, and the reference held. The next start takes both over on its own, or
  gives both back where it has no `overlay`, and
  [the anchor's lifetime](antispoof.md#the-pf-anchor-on-macos) gives the
  commands that clear them while RANet3 stays down.

## What forwarded traffic meets

A node that forwards for others routes a neighbor's packet by its destination,
and a mesh destination leads into the tun. The host's own kernel, a Docker
bridge, or a LAN behind a subnet router can put a packet into the tun this way.
The forwarding decision checks what the tun hands this node before the packet
enters the mesh, as [the antispoof filter](antispoof.md) checks what arrives on
the interfaces outside the mesh. A drop sends no answer and counts on the
`Transit` line, as [metrics](metrics.md#transit-counters) lists. On Linux the
antispoof filter's [entry chain](antispoof.md#the-entry-chain) meets such a
packet first, before the tun, and passes only a source this node owns, a reply,
a destination a `none` class takes, or an IPv6 link-local or multicast
destination, so the checks below read what it passed.

- A read from a source the table routes to another node or holds unreachable,
  through a route that does not count as a default, or from an overlay source
  this node does not own, is dropped and counted `forged`. A host beside a
  forwarding node cannot put another node's address into the mesh, though it can
  put that forwarding node's own.
- A read carrying an IPv6 routing header of type 0, 1 or 4, or a type the mesh
  does not recognize, is dropped and counted `routing_header`, and one addressed
  to this node's own SID is dropped and counted `sid`. A neighbor cannot steer
  through the mesh by writing a segment list of its own.
- Every IPv6 read whose walk ends at an inner IPv4 or IPv6 packet has that
  packet checked one level deep with the inner source and destination, whatever
  the read's destination. The mesh cannot tell another node's SID, an `End.DT46`
  that node would decapsulate, from any other address. The inner packet meets
  every check here, and one that is itself encapsulated is dropped and counted
  `nested`. [The limits](design/limits.md#transit) say what this costs a host's
  own tunnel.
- A read toward an exit's default, or under
  [`cap.exit.via`](routing.md#mode-3-on-linux) toward a destination outside the
  overlay that no entry covers, from a source this node does not own is dropped
  and counted `unowned_source`, the owned-source rule. Only this node's own
  traffic leaves the mesh through its exits. On every platform but Linux the
  rule takes more, as [the platforms](antispoof.md#platforms) say.

[Exit mode](routing.md#exit-mode-on-linux) sends what a link `cap.exit.forward`
names forwards into the tun toward the mesh's default, so the owned-source rule
decides it. A Docker bridge's IPv4 flows pass, masqueraded to the tun's address.
A LAN this node announces through `cap.route` or advertises through `cap.egress`
passes. Any other LAN's packets are dropped and counted `unowned_source`. On
Linux the [entry chain](antispoof.md#the-entry-chain) drops them before the tun,
toward any destination but a `none` class's, and counts them as `mesh_entry`. On
every other platform the read drops them toward the overlay and any subnet the
mesh routes as well, and counts them `unowned_source`.

On Linux replies to the mesh's overlay and to subnets the mesh routes are
untouched by the owned-source rule: an exit's egress replies, translated back by
the kernel, carry the internet's sources and are bound for a leaf's overlay
address, out of that rule's reach. On macOS the read's owned-source rule passes
every packet [the userspace exit](exit-nodes.md#the-exit-on-macos) lays toward
its leaves, since the exit built it from a destination its leaf sent to. A host
tunneling its LAN through the mesh announces the LAN's prefix, which makes its
sources this node's own, or carries the tunnel in UDP.
[The limits](design/limits.md#transit) say so.
