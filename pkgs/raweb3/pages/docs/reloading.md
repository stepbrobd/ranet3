---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Reloading"
description: "What a reload applies, how it can drop sessions, and what needs a restart."
created: 2026-09-12
updated: 2026-12-03
order: 70
---

`SIGHUP` re-reads the config file and evaluates its signed trust snapshot
against the snapshot in force. A reload applies an accepted trust document, the
peers dialed, `auth.aliases`, the prefixes originated, `cap.babel`,
`cap.segment`, the transform lists of `cap.crypto`, `link.listen`, `link.mtu`
and most of `cap.table`. A node joining or leaving the mesh then starts or stops
the dialers toward that node. On success, sessions follow the
[trust revocation](#sessions-the-trust-document-no-longer-admits) and
[`cap.crypto`](#capcrypto) rules. A changed border whose
[readback fails or times out](#prepublication-failures) closes the client and
drops all sessions. The document can change when a node joins.

## Asking for a reload

The `ranet3 reload` command asks for the same reload over the
[control socket](control-socket.md). Both re-read the file the daemon was
started with. When the daemon refuses the reload, `ranet3 reload` prints the
refusal and exits 1. After `SIGHUP`, a reload that fails goes to the log as the
warning `reload failed`, with the reason in `err`, and to the `err` of the
`daemon.reload` event. A `SIGHUP` that comes while the daemon starts is applied
once the node dials. While the start waits for the key or the trust document,
`ranet3 reload` reads the file again, as
[restarts and the network](service.md#restarts-and-the-network) describes. Once
the daemon has begun to stop, a `SIGHUP` applies nothing, at most logging the
refusal, and `ranet3 reload` is refused, as
[the control socket](control-socket.md#acting-on-a-running-node) says. On NixOS,
`systemctl reload ranet3` runs `ranet3 reload`, and on nix-darwin an activation
that leaves the job loaded as it was runs it, as
[running it as a service](service.md) describes.

## What a reload does with each key

The table lists every key of the configuration file. The
[configuration reference](configuration-reference.md) gives each key's default.
A key marked "refused when its effective value changes" can be written out as
its default, or reordered, without a restart. A refusal before border
application keeps the serving membership and configuration, but an ordered trust
load can already have changed the compromise list or its store image. For a
border readback failure, see
[prepublication failures](#prepublication-failures). See
[trust order](trust.md#order-and-refusals) for the trust effects.

| Key                                                            | Reload                                   | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| -------------------------------------------------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `node`                                                         | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `auth.key`                                                     | refused when the key changes             | A new path to a file holding the same key is applied.                                                                                                                                                                                                                                                                                                                                                                                                  |
| `auth.trust`                                                   | applied                                  | The path and signed candidate, selected against the stored snapshot as [trust](trust.md#signed-documents-and-running-nodes) describes.                                                                                                                                                                                                                                                                                                                 |
| `auth.authority`, `auth.revoked`                               | applied                                  | Eligible signers and compromised keys for the signed snapshot. The ordered loader checks authority and compromise changes against the held and offered snapshots. An empty authority list refuses at step 1. A refused reload can retain a step-9 compromise change.                                                                                                                                                                                   |
| `auth.aliases.remote`, `auth.aliases.local`                    | applied                                  | To the handshakes after the reload, without changing an existing session's peer. A changed border whose [readback fails or times out](#prepublication-failures) closes the client. An empty table and none are the same.                                                                                                                                                                                                                               |
| `link.port`                                                    | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `link.endpoints`                                               | refused                                  | Compared as a set, so a new order is no change.                                                                                                                                                                                                                                                                                                                                                                                                        |
| `link.listen`                                                  | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `link.tun`                                                     | refused                                  | Compared as written. Writing the default name where the file left it out is a change.                                                                                                                                                                                                                                                                                                                                                                  |
| `link.mtu`                                                     | applied                                  | An omitted `mtu` and `1400` are the same.                                                                                                                                                                                                                                                                                                                                                                                                              |
| `dial.all`, `dial.to`                                          | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.route.announce`                                           | applied                                  | Refused when it moves a mesh address of a family `cap.egress` translates, and off Linux when it announces a prefix that [counts as a default](routing.md#routes-that-count-as-a-default). A prefix it drops is retracted and held, as [routing](routing.md#retracted-routes) describes. On Linux a default it starts announcing makes the node an [exit](exit-nodes.md#an-exits-own-traffic) from the reconciler's next pass.                          |
| `cap.transit`, written or removed                              | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.babel` and every key under it                             | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.table`, written or removed                                | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.table.id`, `cap.table.proto`                              | refused when its effective value changes |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.table.reconcile`, `cap.table.grace`                       | applied                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.table.addresses`, `cap.table.localize`                    | applied                                  | Refused when it moves a mesh address of a family `cap.egress` translates.                                                                                                                                                                                                                                                                                                                                                                              |
| `cap.segment` and every key under it                           | applied                                  | Refused when it adds the first egress segment or removes the last.                                                                                                                                                                                                                                                                                                                                                                                     |
| `cap.crypto.ike`, `cap.crypto.esp` and every key under them    | applied                                  | To each exchange after it. An SA holding a transform they leave out is rekeyed or replaced, as [`cap.crypto`](#capcrypto) says.                                                                                                                                                                                                                                                                                                                        |
| `cap.crypto.replay`, `cap.crypto.rekey` and every key under it | refused when its effective value changes |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.egress`, written, removed, or any key under it            | refused when its effective value changes | A new order of `advertise` or `translate`, a class of `auto` from `0.0.0.0/0` or `::/0`, and `share` or `sweep` written as its default are no change.                                                                                                                                                                                                                                                                                                  |
| `overlay`, written or removed                                  | refused                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `overlay`, changed                                             | applied                                  | [The filter](antispoof.md#reloads) takes it in place, and the forwarding decision answers by the new overlay at once, every route judged again for whether it counts as a default. With `cap.table`, the reconciler's pass moves its rules at 5110 and its holds of the overlay. A new order is no change.                                                                                                                                             |
| `cap.antispoof` and every key under it                         | applied                                  | [The antispoof filter](antispoof.md#reloads) takes it in place.                                                                                                                                                                                                                                                                                                                                                                                        |
| `cap.exit`, written, removed, or `forward`                     | applied                                  | The reconciler's next pass adds or removes [exit mode's](routing.md#exit-mode-on-linux) rules, or on macOS moves the routes into [the zero-free cover](routing.md#the-zero-free-cover-on-macos) and back, with no restart. Refused on an exit, off Linux and macOS, on macOS for `forward` and `inbound`, and where `forward` names the tun or a default's link. A new order of `forward` is no change.                                                |
| `cap.exit.fallback`, `cap.exit.inbound`, `cap.exit.lan`        | applied                                  | The reconciler's next pass writes or deletes [the kill switch's](routing.md#the-kill-switch-on-linux) rules and chains, or on macOS [its rejects](routing.md#the-kill-switch-on-macos), or on Linux rewrites the switch's sets, in one pass. A reload to `"uplink"` or without `cap.exit` withdraws the switch. A new order or spelling of `inbound` that lists the same ports, or a new order of `lan`, is no change. Refused on macOS for `inbound`. |
| `cap.exit.via`, written, changed or removed                    | applied                                  | The dataplane swaps its steering table and moves the tun's MTU by the path's overhead, and the reconciler's next pass installs or withdraws [mode 3's](routing.md#mode-3-on-linux) steered defaults and, with `fallback` unwritten, the kill switch. Nothing restarts.                                                                                                                                                                                 |

Adding `cap.table.sourced` is subject to
[initial admission](routing.md#sourced-routing-on-linux). Key-only removal
withdraws the policy after read-back. When both old and new keys exist, a
different normalized sourced ID refuses the reload with
`config: cap.table.sourced id changed, restart to apply`. An omitted ID and an
equal explicit derived ID compare equal.

The [sourced mirror budget](design/limits.md#kernel-routes) is reserved from
configuration alone. An over-budget load or reload fails with
`cap.table.sourced mirror expansion` before kernel changes. A refused reload
keeps the previous configuration and running delivery, with no partial table.

## Sessions the trust document no longer admits

A reload closes with a Delete every session whose authenticated peer the
selected trust document no longer names, or whose node entry now holds another
key than the one that verified the session. A keyless node is not an eligible
peer.

The log line `peer <path>: <reason>, closing the session` and an
`ike.session.revoked` event say which and why. A refused or unverified offered
file is never published or swept against. A read of a partly written signed file
does not publish its membership.

A handshake that began under the old document is checked against the new one
when its session is installed. A revoked peer cannot slip in between the sweep
and the end of its handshake. The responder checks each handshake against the
document and the `auth.aliases` in force when it arrives. It refuses an
initiator that names this node itself, whatever the document says. It also
refuses one whose ID names a node and no endpoint, or an endpoint the document
lists in the other family than the one the request arrived in, and a request
whose IDr names an endpoint it does not answer as. A request arriving in a
family where `link.endpoints` holds none or more than 1 entry is refused unless
its IDr names one of them. [The trust document](trust.md#families) lists these
refusals, each with `AUTHENTICATION_FAILED`. The families the document lists
therefore decide which handshakes are taken. Once a reload moves a peer's
endpoint to the other family, its next handshake in the old family is refused.

A session this node dialed also ends when its dialer does, and taking the peer
out of `dial.to` stops that dialer. A session the peer opened against this node
is not closed just because `dial.to` stops, since nothing was dialing it. It
still follows [trust revocation](#sessions-the-trust-document-no-longer-admits)
and [`cap.crypto`](#capcrypto), and closes if the reload turns `link.listen` off
or a changed border's [readback fails or times out](#prepublication-failures).

A dialer stopped while its `IKE_AUTH` request is unanswered waits up to 2
seconds for the answer, and closes with a Delete the session that answer opened
on the peer. When no answer comes in that time it sends nothing more, and the
peer's session ends once its liveness check goes unanswered.

Revocation tests whether the document still names the peer node and still gives
that node the key the session was verified under, not which endpoint the peer
asserted.

Renumbering a peer's serial is an edit, not a revocation. Its session remains
subject to [trust revocation](#sessions-the-trust-document-no-longer-admits) and
[`cap.crypto`](#capcrypto), and a changed border whose
[readback fails or times out](#prepublication-failures) closes the client.
Renumbering this node's own endpoints refuses the reload, as
[checks against the trust document](#checks-against-the-trust-document)
describes.

## `cap.table`

A reload hands a changed `cap.table` to the running reconciler. It takes new
`addresses`, `localize` with the `cap.route` announcements it expands into,
`reconcile` and `grace`. The reconciler checks the block as it would at startup
and runs a pass at once. From then on the periodic pass runs every `reconcile`,
and an announced default outlives the last live session by `grace`. A reload
that moves `overlay` hands the reconciler the new overlay with its block too,
and its pass judges again which routes
[count as a default](routing.md#routes-that-count-as-a-default).

A reload also hands the reconciler changed `cap.route` announcements with its
block when `cap.table.sourced` is set, even when `localize` is off and the
announcements do not make this node an
[exit](exit-nodes.md#an-exits-own-traffic). Sourced protection for an announced
source is read back before the reload applies, or the reload is refused with the
previous configuration kept. A change that starts or stops making the node an
exit likewise updates the reconciler. On Linux, announcing a default makes the
node an exit from the next pass, which withholds every route that counts as a
default, including a learned one already installed. Once it stops making the
node an exit, that pass can install them again while a session is live. Every
other platform refuses a reload announcing a default, as
[the configuration reference](configuration-reference.md#caproute) gives.

On Linux that first pass derives the policy rules again, as
[routing](routing.md#policy-rules-on-linux) lists them, from the new overlay and
this node's own prefixes, deletes the ones it no longer derives and installs the
new ones. It takes off the tun each address it added that the block no longer
assigns. An address another writer put on the tun stays, named or not. The
mesh's own table holds each newly assigned address as this node's at once, and
gives back each one the block no longer assigns at once too, unless this node
still announces its host route. An address given back is held only while an
update this node built naming it reachable has yet to reach its estimated expiry
at a neighbor, as [routing](routing.md#retracted-routes) describes.

On Linux the tun keeps an IPv4 address throughout while the new block assigns
one, because Linux drops every IPv4 route through a device left with none,
another writer's included. A block that assigns none removes the last address
this node added, and the IPv4 routes through the tun go with it. A new prefix
length of an IPv4 address goes on before the old one comes off, and the
reconciler turns on `promote_secondaries` for the tun when it starts, so a new
address within the old one's subnet takes its place instead of leaving with it.
On macOS the old prefix length of an address comes off before the new one goes
on.

A reconciler stopped with `ranet3 disable reconciler` takes the block as well,
and installs it once it is started again. A running exit takes a new overlay or
a renumbered tun without dropping a session or withdrawing the mesh table from
the rest of the fleet. [Routing](routing.md) describes the reconciler.

A change to `cap.table.id` or `cap.table.proto` is refused by name, and so is
writing the block where there was none or taking it out. The reconciler reads
and writes its routes and rules in the table and under the protocol it started
with, so a restart applies them.

## `cap.babel`

A reload hands a changed `cap.babel` to the running speaker, every field of it:
`hello`, `update`, `quality`, `margin` and `cost`. The speaker keeps its
sequence number and the Hello history of every neighbor, computes each link cost
again and reruns route selection under the new cost and margin. It then sends
every neighbor a Hello with its IHU and its whole table at once, and runs its
timers on the new intervals from there. RFC 8966 sections 3.4.1 and 3.4.2 let a
node lengthen its Hello and IHU intervals only when it sends a Hello announcing
them at once. A neighbor expires a route at 3.5 times the last update interval
it heard (RFC 8966 Appendix B). Sending everything at once lets every neighbor
learn the new intervals before the old ones run out. A `cap.babel` that
describes the speaker already running, an omitted field written out as its
default for instance, changes nothing and sends nothing.

A changed `cost.extra` takes the same path. The speaker charges every running
neighbor the amount the new block selects for it, before selection reruns, so a
route through a neighbor whose amount rose moves at once, and the Hello it sends
carries the new receive cost in its IHU. A reload naming an organization with no
node in the new trust document, or a node it does not hold, is refused by name,
and so is one naming this node.

## `cap.segment` and `link.mtu`

A reload builds the tables a changed `cap.segment` describes, as a startup does,
and installs them: the segments this node answers for and its steering. A packet
already in flight is acted on under the table it met. The tun runs at `link.mtu`
less the header the longest steer list puts in front of a packet, and a reload
whose steering has a longer or a shorter longest list moves the tun with it. A
table whose longest list is longer than the one in force goes in after the tun
moves. Any other table goes in before the tun moves. Either way, the tun's MTU
plus the steering header in force stays within the larger of the old and the new
`link.mtu`. A steering stopped with `ranet3 disable steering` stays stopped with
the new table installed.

The families the translator translates are fixed at startup, and a node with an
egress segment translates both, whatever it advertises. A reload adding the
first egress segment is refused with
`config: cap.segment adds the first egress segment, restart to apply`, and one
removing the last with
`config: cap.segment removes the last egress segment, restart to apply`. A
reload moving an egress segment to another SID, adding a second or editing an
`allow` list applies, and the originated `/128` follows the SIDs. A reordered
`allow` list is no change.

A changed `link.mtu` moves the tun the same way. A read off the tun takes a
packet of up to 65535 bytes whatever `link.mtu` the node started with, so the
tun moves to any MTU its kernel takes. A running session whose budget is past a
lower `link.mtu` drops to it at once, and one whose search has settled searches
up toward a higher one, probing each size before its budget moves there. A
session made after the reload searches within the new `link.mtu` from its start,
and one under the floor stays there. [Path MTU](path-mtu.md) describes the
search.

## `link.listen`

Turning `link.listen` on starts the responder. Turning it off stops it
answering, closes every session this node answered with a Delete, as a shutdown
does, and wakes every dialer, so a peer this node also dials comes back at once
rather than after the reconnect delay. Turning `link.listen` off does not itself
close the sessions this node dialed. A changed border whose
[readback fails or times out](#prepublication-failures) closes the client and
drops all sessions. The daemon drops the handshakes it had queued for the
responder and queues none while it is off, so a responder started again later
answers only what arrives after it. A responder stopped with
`ranet3 disable responder` stays stopped across a reload.

## `cap.crypto`

A reload applies the lists of `cap.crypto.ike` and `cap.crypto.esp` in place.
Every exchange after it, a new handshake or a rekey of a live session, offers
and accepts what the new lists hold, and a new order changes which transform an
answering node takes. `cap.crypto.replay` and `cap.crypto.rekey` need a restart,
as [what a reload refuses](#what-a-reload-refuses) describes. The
`ranet3 sessions` command shows the transforms each session runs, and a reload
can be seen taking hold there. Its column for the Child SA names the cipher,
followed by the kex entry of the Child SA's own key exchanges where it ran any,
as the `suite` of an `ike.suite.unlisted` does, which the session records once a
reload left that entry out.

Each live session then checks its SAs against the new lists. An SA whose cipher
or kex entry they leave out is rekeyed under them, and the session records an
`ike.suite.unlisted` with `action=rekey`. The rekey starts after a delay drawn
up to `cap.crypto.rekey.jitter`, so 2 ends that reload the same lists at once
rarely rekey the SA together and refuse each other's rekey, as
[RFC 7296 section 2.8.1](https://www.rfc-editor.org/rfc/rfc7296.html#section-2.8.1)
asks. The delay ends no later than the SA's scheduled rekey, which keeps the
margin before its lifetime. When one reload leaves out a transform of both the
IKE SA and its Child SA, the IKE SA rekeys first, since the Child SA's keys come
from it. The Child SA draws its own delay once the IKE SA's rekey has ended, its
Delete of the replaced IKE SA included. A rekey already under way at the reload
runs under the lists it started with, and the forced rekeys wait for it. The
removed transform can stay in use for up to 2 delays, a rekey already under way,
the IKE SA's rekey with its Delete, and the Child SA's rekey. A Child SA that an
earlier reload already left out keeps the delay it drew then, and can rekey
before an IKE SA that a later reload left out. A reload that only adds
transforms or kex entries, a joined entry among them, starts no rekey.

A forced rekey the peer refuses is retried on the backoff of
`cap.crypto.rekey.retry` for as long as the lists leave the SA out. Once a later
reload lists it again, the SA goes back to its scheduled rekey, or to none where
its interval is 0. A forced rekey runs inside the SA's lifetime like any other:
an SA whose peer keeps refusing reaches its lifetime and closes the IKE SA, as
[the configuration reference](configuration-reference.md#capcryptorekey)
describes. An SA whose interval is 0 has no lifetime, and its forced rekey keeps
retrying while the lists leave it out.

An IKE SA whose PRF the lists leave out is not rekeyed, since a rekey keeps the
PRF. The session records an `ike.suite.unlisted` with `action=replace`, deletes
the IKE SA, which closes its Child SA, and ends, and the node that dialed it
dials again at once under the new lists. A node that only answered the session
wakes its own dialer of that peer, if one stood down behind the session. When
both ends replace the same IKE SA and their Deletes cross, each session still
ends for a new handshake, and each end dials again or wakes its dialer as above.
The Delete is the last request the session sends, and it has the 2 sends of
[the Delete that ends an IKE SA](design/limits.md#ike) from its first send. Past
the IKE SA's lifetime it goes out as that IKE SA's own Delete, and no second
Delete follows. When both sends go unanswered, the session still ends for a new
handshake, and its log line says the session ended before its Delete was
answered, with `peer unresponsive after 2 attempts`. A lost answer alone does
that: the peer answers no resend of a Delete it took.

A peer's offer the new lists refuse with `NO_PROPOSAL_CHOSEN` has the session
check its SAs as well. A peer's rekey of an SA the lists left out then starts
this end's own rekey or replacement of it.

## Events

A reload is recorded as a `daemon.reload` event that names the file in `path`.
Its `applied` lists the blocks the reload changed among `auth.aliases.local`,
`auth.aliases.remote`, `cap.antispoof`, `cap.babel`, `cap.crypto.esp.cipher`,
`cap.crypto.ike.cipher`, `cap.crypto.ike.kex`, `cap.crypto.ike.prf`, `cap.exit`,
`cap.route`, `cap.segment`, `cap.table`, `link.listen`, `link.mtu` and
`overlay`, comma separated, such as `applied=cap.table` for one that changed the
table. A reload that changed only the trust document or the peers dialed carries
no `applied`. A refused reload carries `err` instead. Where the device refused
the new tun MTU, it also names `tun mtu` in `stage` and carries in `tun_mtu` the
MTU the device reads back, the one in force, unless the device cannot answer.
`cap.route` is listed when `announce` changed. `cap.transit` is never listed,
since a reload that would change it is refused.

The speaker records a `babel.config.applied` with the intervals, the cost and
the margin it took, and a `babel.neighbor.extra` for each neighbor whose amount
the reload changed. Turning `link.listen` on or off records a
`responder.changed` with `listen`, and its `closed` counts the answered sessions
it closed. The reconciler's pass after it is a `kernel.pass` with
`trigger=reload`, recorded whether or not it moved anything. A reconciler
stopped with `ranet3 disable reconciler` runs its stopped pass when it takes the
block, which installs nothing, and the pass that installs the block once the
reconciler is started again is recorded with `trigger=enable`.

A reload reads the host's default TTL and hop limit again for the answers the
node builds and the userspace exit's, and records a `daemon.ttl` where it cannot
read one, keeping the last. On a node whose userspace exit was sized within a
budget, a reload weighs the node's own heap again, as
[the userspace exit's limits](design/limits.md#the-userspace-exit) count it. A
Go memory limit the node set is set again to hold it. Where the daemon was
started with one, a heap past what that limit leaves beside the exit's budget is
applied all the same, logged, and recorded as a `daemon.memory` with `limit`,
`node` and `room`, and a restart sizes the exit again.

## A node that is down

A node `ranet3 down` took off the mesh applies a reload and stays down. Its
dialers, its responder and its speaker start at `ranet3 up` as the new file
describes them, the dialer of a peer the reload added included, and the
reconciler takes a changed `cap.table` as a stopped one does and installs it at
`ranet3 up`. The `ranet3 down` command withdraws the kill switch with the rest,
as a clean stop does, so a node taken off the mesh sends its traffic by its own
default until `ranet3 up`, but on Linux with `cap.table` its traffic to
`overlay` meets the down set of
[the overlay while a node is down](routing.md#the-overlay-while-a-node-is-down)
unless `ranet3 disable reconciler` stopped the reconciler first.

## What a reload refuses

Everything else is refused rather than applied, because a reload cannot reach
it. Identity, port, tun and local endpoints each change what peers have already
authenticated or what the dataplane is attached to. So does turning
[`cap.transit`](configuration-reference.md) on or off, since the speaker reads
transit as it builds each packet and keeps it for its life, and the forwarding
decision reads it once at startup.

So does the private key. It is read once at startup, and the responder holds its
own copy. A reload reads the key file only to compare it. A new key is refused
by name, whether the path moved or the file was rewritten in place. The node
keeps signing with the key it started with until a restart.

`cap.egress` is read once at startup as well. On Linux the capability owns the
chains, sets and timeout objects it wrote for the families it translated at
startup, the advertised ones and both beside an egress segment. A new block
applied here would leave the host holding rules from a configuration nothing is
running.

`overlay` appearing or going is refused, and a changed `overlay` list and
`cap.antispoof` reload in place, as [the antispoof filter](antispoof.md#reloads)
gives. The reload also hands the new overlay to the
[forwarding decision](routing.md#transit) at once, which answers an IPv4
destination no route holds Host Unreachable inside it and Network Unreachable
outside it. In the same step the decision judges again, for every route the mesh
holds, whether it
[counts as a default](routing.md#routes-that-count-as-a-default), which decides
where an exit [carries a packet out](exit-nodes.md#what-an-exit-carries-out). A
reload of a node that runs no antispoof filter and whose host forwards logs the
warning [the antispoof filter](antispoof.md#nodes-that-forward-without-it)
describes, and a reload of a Mac under `cap.exit` whose host forwards logs the
warning and the `exit.forwarding` event
[the limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) give.

The daemon reads this node's global unicast and private mesh addresses of each
family `cap.egress` translates once at startup, among the host prefixes
`cap.route` announces and those `cap.table` assigns. Under `return`, the In
direction translates to one of them where the class from `0.0.0.0/0` or `::/0`
names no address. This node's own traffic from each leaves under that address's
class. A reload that moves one is refused with
`config: cap.route or cap.table moved a mesh address cap.egress translates under, restart to apply`.
With `cap.egress.return` set, a reload that leaves none or more than 1 to pick
from, in a family whose class from `0.0.0.0/0` or `::/0` names no address, is
refused as a startup would be, and the refusal asks for the address as the `to`
of that class in `cap.egress translate`, or, where that class is `none`, for
exactly 1 mesh address through `cap.route` and `cap.table`. A reload that moves
only other addresses is applied: one of a family the node does not translate, a
link-local one, or one assigned under a prefix shorter than a host prefix,
`203.0.113.7/24` for instance.

The rekey and replay settings are captured by a session when it is created.
Applying them to new sessions alone would run 2 policies at once, so a change to
them needs a restart.

### Prepublication failures

A refusal before publication retains the prior serving membership and
configuration. The later dialer, speaker, segment-table, tun and responder
reconciliation does not run. The trust loader may still have updated its
in-memory compromise list or the store at step 9b. Retable and reborder act on
policy before publication. If reborder accepts a new border but its host pass
fails readback or exceeds 5 seconds, the filter keeps the requested policy for
retries rather than restoring the prior border. The client closes, so the mesh
stops serving and refuses packets instead of running under unverified policy. A
failed reload is logged as the warning `reload failed`, and the `daemon.reload`
event carries the error in `err` and `stage=reborder`. The `ranet3 reload`
command prints the error and exits 1. If retable ran, the daemon tries to
restore the prior table, and a failed restore is included in the error. An
unchanged border, or a reborder error before the border changes, does not close
the client for this reason. A prepublication refusal does not guarantee
unchanged kernel policy or persistent state. A durable image can also be left
unapplied by a later prepublication failure. A tun MTU the device refuses is a
prepublication refusal as well, after which the daemon tries to restore the
prior MTU, steering, border and table, and the same file reloaded again retries
the write.

### Checks on the file

A reload loads the file as a startup does. A file that fails to parse or names
an unknown key is refused whole. The checks across blocks run again:

- the longest `cap.segment` steer list or `cap.exit.via` path must leave the tun
  at 1280 bytes or more
- a `cap.segment` steer `to` must not count as a default, and `cap.exit.via`
  needs an IPv6 prefix in `overlay` and an outer source inside it, as
  [the configuration reference](configuration-reference.md#capexit) lists with
  its other refusals
- a `cap.segment.local` SID must not be an address `cap.table` assigns to the
  tun
- a `cap.route` announcement must not equal a `cap.egress.advertise` prefix,
  which it would announce whether or not the translation rule is installed
- an egress segment needs `cap.egress`, and `cap.route` must not announce its
  SID's `/128`
- an egress segment needs `overlay` and an `allow` list it admits, as
  [egress segments](segment-routing.md#egress-segments) gives, and a
  `cap.egress.advertise` entry longer than 0 bits must not overlap the `overlay`
- `auth.aliases.local` needs at most 1 `link.endpoints` entry in each family,
  and its `keyid` values must not spell an endpoint of another node, as
  [the configuration reference](configuration-reference.md#authaliases) lists
  with the other refusals of `auth.aliases`

### Checks against the trust document

A reload is refused when the selected trust document:

- does not name this node with a key
- holds a different key for this node than the public half of `auth.key`
- does not list one of this node's `link.endpoints`, or lists it in another
  family

The ordered [trust load](trust.md#order-and-refusals) runs these checks against
the membership it would serve, and rejects an empty authority list before
reading the store. An entry of `cost.extra`, `auth.aliases` or explicit
`dial.to` naming a keyless node is logged and ignored on startup and reload. A
genuinely missing node or endpoint has a distinct startup refusal or reload
diagnostic.

An equal offered snapshot retains the held read time and clears a prior refusal.
An older one retains the held membership, applies the rest of a valid
configuration and reports the mismatch. A verified snapshot with a conflicting
digest, wrong parent or another mesh refuses the reload whole. An absent or
unverified configured file fails reload while the old held snapshot remains
serving. A start with a usable stored snapshot can run with a warning instead. A
failed write or a failed `retable` or `reborder` before publication can report
persistence or apply failure without publishing the offered snapshot. The reset
and recovery cases, including D24 readiness, are defined by the same
[order](trust.md#order-and-refusals).

### Peers the trust document cannot support

A reload logs a configured peer or endpoint the held document cannot support.
The warning reads
`reload: <reason>, each dialer toward it gives up at the next pass that finds it unsupported`.
A dialer asks before each dial whether the published snapshot supports its pair.
An attempt started before a reload may still be answered, but adoption is
checked against the newly published membership. Sessions whose authenticated
peer is no longer admitted are closed, including one made by an in-flight
handshake.

An `auth.aliases` entry naming a node or endpoint absent from the document is
logged with `reload: <reason>, so no handshake can use it`. At startup the
corresponding missing entry retains its refusal.
