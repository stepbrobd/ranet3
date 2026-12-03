---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Configuration reference"
description: "Every key the configuration file takes, its default and what it refuses."
created: 2026-10-16
updated: 2026-12-05
order: 35
---

This page lists every key the configuration file takes.
[Configuration](configuration.md) describes the file as a whole.
[Reloading](reloading.md) says which keys a reload applies and which need a
restart.

Keys are written as TOML paths, such as `cap.table.addresses`. YAML and JSON
nest the same names. A key not listed here is refused when the file loads.

## When a value is checked

- **At load**: every time the file is read, at startup and on every reload. A
  file that fails is refused whole.
- **At startup**: when the daemon starts. These checks need the platform or the
  trust document. A file that names a Linux-only key loads on macOS, and the
  daemon there refuses to start on it.
- **On reload**: the same ordered trust load reads the new authority and
  compromise lists, with the held membership retained on a refused reload. A
  load can persist newly declared compromises before a later refusal, so a
  refusal does not promise unchanged store bytes. Membership and keyless-entry
  checks are in [trust order](trust.md#order-and-refusals). The platform and
  capability checks run again.

## Spellings

| Kind     | Spelling                                                           | Example                      |
| -------- | ------------------------------------------------------------------ | ---------------------------- |
| duration | as Go writes one, or a bare `0`                                    | `"4s"`, `"250ms"`, `"1h30m"` |
| prefix   | an address and a length                                            | `"2001:db8::/48"`            |
| address  | no length and no zone                                              | `"2001:db8::1"`              |
| table    | a number                                                           | `200`                        |
| integer  | whole digits, and hex in TOML and YAML                             | `13000`, `0xc8`              |
| name     | `organization/name`, or `organization/name:serial` for an endpoint | `"example/gateway:0"`        |

- JSON has no hex spelling. A `.json` file writes the decimal number.
- An integer written with a fraction, an exponent or a minus sign is refused
  with its line.
- A list entry written as `null` in YAML or JSON is refused with its line and
  its list, such as `a cap.route.announce entry is null`.
- In a name, a byte outside letters, digits, `-`, `.`, `_` and `~` is written as
  `%` and 2 uppercase hex digits. The organization `example org` is
  `example%20org`. No other spelling is taken.

## Top level

| Key       | Value            | Default  | Meaning                                      |
| --------- | ---------------- | -------- | -------------------------------------------- |
| `node`    | name             | required | This node, as the trust document names it    |
| `overlay` | list of prefixes | none     | The prefixes the mesh numbers its nodes from |

- `node` names a node. An endpoint name is refused. This node's endpoints are
  `link.endpoints`.
- At startup and on every reload, the selected signed document must name the
  node and list this node's `link.endpoints` in their configured families. The
  public half of `auth.key` must match that node's `key`.
  [Trust order](trust.md#order-and-refusals) gives which snapshot is checked and
  when a refusal stops the load.
- `overlay` is a top-level key, so TOML writes it above the first table. Every
  platform loads it. Written, it turns on [the antispoof filter](antispoof.md),
  which [`cap.antispoof`](#capantispoof) only exempts from. On macOS it turns pf
  on for the whole host and writes chain `antispoof` into the pf anchor
  `com.apple/ranet3`, as [the pf anchor](antispoof.md#the-pf-anchor-on-macos)
  describes.
- An empty `overlay` is refused, since the filter would pass every forged mesh
  source.
- An `overlay` entry of length 0, an IPv4 entry shorter than `/8`, an IPv6 entry
  shorter than `/12`, an entry with bits set below its length, an IPv4 address
  written as IPv6 and an entry written twice are refused. So is an entry holding
  any address the mesh forwards no unicast packet from or to, in `0.0.0.0/8`,
  `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::`, `::1`,
  `::ffff:0:0/96`, `fe80::/10` or `ff00::/8`, such as `169.0.0.0/8`, which holds
  `169.254.0.0/16`. The order does not matter.
- Every node of the mesh writes the same `overlay`, which covers every exit's
  `allow` entry that admits an outer source.
- On an exit on Linux, `overlay` enables the kernel lookups of its
  [readiness](exit-nodes.md#readiness), which read from a member's address
  inside it. A family with no prefix in it skips them.
- On an exit, `overlay` also keeps an address inside it off the uplink, as
  [exit nodes](exit-nodes.md#what-an-exit-carries-out) describe: the forwarding
  decision egresses none, and an egress segment refuses one. An exit without
  `overlay` sends an address no node announces out of its uplink as any other
  destination outside the mesh.
- With `cap.table` on Linux, each `overlay` prefix gets a policy rule at 5110
  that reads the mesh's table for its destinations and, unless a carve-out
  equals it, an unreachable hold in that table. A lookup bound to no device for
  an overlay address then ends as rows L1 to L5 of
  [where a lookup ends](routing.md#where-a-lookup-ends-on-linux) give. A link's
  network inside a prefix is thrown, in place of the hold where the two are
  equal, unless the mesh's table holds that network itself for every source, as
  [carve-outs](antispoof.md#carve-outs) describe. macOS installs no rule and no
  throw, and holds each prefix no carve-out equals with a reject route on `lo0`,
  as [the kill switch on macOS](routing.md#the-kill-switch-on-macos) gives.
- A file with a local segment and no `overlay` is refused, and so is one whose
  `overlay` holds no IPv6 prefix, since every local SID acts only on an outer
  source in those prefixes. An egress segment's `allow` list the `overlay`
  cannot admit is refused too, as
  [egress segments](segment-routing.md#egress-segments) gives.
- A file with a `cap.egress` translate class of `none` and no `overlay` is
  refused: a learned route reads alike for a node's own address and for a LAN
  another node advertises, so only the overlay tells
  [the entry chain](antispoof.md#the-entry-chain) which `none` destinations to
  keep.

## `auth`

| Key         | Value | Default  | Meaning                                            |
| ----------- | ----- | -------- | -------------------------------------------------- |
| `key`       | path  | required | This node's private PKCS8 PEM Ed25519 key          |
| `trust`     | path  | required | A signed [trust snapshot](trust.md) in COSE_Sign1  |
| `authority` | list  | none     | Public keys eligible to sign the snapshot          |
| `revoked`   | list  | none     | Compromised authority keys with recovery heights   |
| `aliases`   | table | none     | IDs other than a DN, for a peer that is not RANet3 |

- At startup the daemon waits for the files `key` and `trust` name to exist, as
  [restarts and the network](service.md#restarts-and-the-network) describes. A
  reload never waits for either.

At least 1 `auth.authority` key is required to start. The daemon verifies the
signed file against eligible keys, selects it against its stored snapshot and
persists the one it serves, as
[signed documents and running nodes](trust.md#signed-documents-and-running-nodes)
describes.

### Authority keys

`auth.authority` is a list of public keys as canonical, padded base64 of
canonical DER SubjectPublicKeyInfo. The accepted algorithms are Ed25519, ECDSA
P-256 and ECDSA P-384. An Ed25519 key must encode a curve point of non-small
order. Duplicate keys are refused. File parsing accepts an absent or empty list,
but daemon start, reload and stopped-daemon reset reject it at trust load step
1, before store access. No signing-key fallback exists.

### Revoked keys

`auth.revoked` is a list of objects with `key` in the same public-key form and
`height` from 1 to 9007199254740991 inclusive. A key cannot appear twice here or
also in `auth.authority`. At most 64 entries are accepted here. The union with
distinct keys already recorded in the stored compromise list is also capped
at 64. The daemon reads this list from the same configuration file as every
other key and cannot tell who wrote it. Produce it from an input that only those
allowed to declare an authority key compromised can change, apart from whatever
writes the rest of the configuration. The daemon does not add entries on its
own. These entries do not expire after a month and must remain in reinstall and
rollback generations to prevent lost stored state from silently restoring a
compromised signer.

The TOML shape is `authority = ["<public key>"]` and
`revoked = [{ key = "<other public key>", height = 1 }]` inside `[auth]`. YAML
and JSON use the same `auth` keys with a string array and an array of
`key`/`height` objects. Replace the angle-bracket placeholders with canonical
padded base64 DER public keys. The
[signed document rules](trust.md#signed-documents-and-running-nodes) describe
how the daemon uses eligible and compromised keys.
[Trust order](trust.md#order-and-refusals) describes which keys verify the
configured file and the stored image, and the refusals for a keyless or missing
record.

### `auth.aliases`

The IDs of RFC 7296 section 3.5 other than a DN, for a peer such as strongSwan
that names itself, or expects this node to be named, by an address, a domain
name, an email address or a key ID. A RANet3 peer names itself by its DN and
needs no entry. [The trust document](trust.md#ids-on-the-wire) describes how a
handshake reads an ID.

```toml
[auth.aliases.remote.fqdn]
"gw.example.net" = "example/gateway:0"

[auth.aliases.local]
"example/gateway" = { fqdn = "laptop.example.net" }
```

| Key            | Value                        | Default | Meaning                                                            |
| -------------- | ---------------------------- | ------- | ------------------------------------------------------------------ |
| `remote.ip`    | table of address: name       | none    | The endpoint a peer presenting `ID_IPV4_ADDR` or `ID_IPV6_ADDR` is |
| `remote.fqdn`  | table of domain name: name   | none    | The endpoint a peer presenting `ID_FQDN` is                        |
| `remote.email` | table of email address: name | none    | The endpoint a peer presenting `ID_RFC822_ADDR` is                 |
| `remote.keyid` | table of hex octets: name    | none    | The endpoint a peer presenting `ID_KEY_ID` is                      |
| `local`        | table of name: ID            | none    | The ID this node presents to a peer in place of its DN             |

- A `remote` value is an endpoint, `organization/name:serial`. The key that must
  verify the peer is still that endpoint's key in the trust document.
- An address under `ip` is an `ID_IPV4_ADDR` when it is IPv4 and an
  `ID_IPV6_ADDR` otherwise, an IPv4-mapped address included. The 2 types never
  match each other.
- A domain name, and the domain of an email address, match in ASCII without
  case. The part of an email address before its last `@`, an address and a key
  ID match exactly. A domain name is ASCII, so an internationalized name is
  written in its `xn--` form.
- An `ID_KEY_ID` whose octets spell an endpoint as `organization/name:serial`
  names that endpoint with no entry.
- A `local` key is a peer as `dial.to` writes one, a node or an endpoint, and an
  endpoint's entry wins over its node's. Its value writes exactly 1 of `ip`,
  `fqdn`, `email` and `keyid`, spelled as the `remote` table of that type spells
  a key. This node sends it as IDi when it dials that peer, and as IDr when that
  peer dials it and sends no IDr.
- Dialing an endpoint `remote` names by 1 ID, this node asks for that ID in IDr.
  Where `remote` names it by several, it asks for none, and where by none, it
  asks for the endpoint's DN.
- At load, an alias is refused if its encoded ID data exceeds 4096 octets. A
  `keyid` spelling has 2 hex digits per octet. This keeps the largest IKE_AUTH
  request with both IDi and IDr within the receiver's fragment bound.
- At load, the file is refused for a key or value that does not parse, an empty
  one, a control character or a line or paragraph separator in a domain name or
  an email address, a character outside ASCII in a domain name, an email address
  without a local part and a domain on either side of its last `@`, and 2 keys
  of 1 table that name 1 ID, such as `gw.example.net` and `GW.example.net`.
- At load, the file is also refused for a `remote` value naming a node, a
  `remote.keyid` key spelling an endpoint other than its value, a `local` entry
  writing none or several types, and a `local` `keyid` spelling an endpoint of
  another node.
- At load, `local` is refused on a node whose `link.endpoints` holds 2 entries
  of 1 family, since a peer could not tell them apart by the ID they present.
- At startup, every node and endpoint the tables name must be in the trust
  document, and one it lacks refuses the start. A reload logs the entry instead,
  as [reloading](reloading.md#peers-the-trust-document-cannot-support)
  describes.
- A reload applies both tables to later handshakes without changing an existing
  session's peer. Sessions follow
  [trust revocation](reloading.md#sessions-the-trust-document-no-longer-admits)
  and [`cap.crypto`](reloading.md#capcrypto). A changed border whose
  [readback fails or times out](reloading.md#prepublication-failures) closes the
  client and drops all sessions. An unchanged border does not close the client
  for this reason.

## `link`

| Key         | Value   | Default                                      | Meaning                                          |
| ----------- | ------- | -------------------------------------------- | ------------------------------------------------ |
| `port`      | integer | required                                     | UDP port of the socket that carries IKE and ESP  |
| `endpoints` | list    | required, at least 1                         | This node's endpoints in the trust document      |
| `listen`    | boolean | `false`                                      | Answer handshakes from peers, as well as dialing |
| `tun`       | string  | `ranet3` on Linux, next free `utun` on macOS | The device the mesh runs on                      |
| `mtu`       | integer | `1400`                                       | Largest packet a session carries inside ESP      |

- `port` is bound for every address family the platform has. Port 500 is
  refused. Every IKE message here carries the Non-ESP Marker, and RFC 7296
  section 2.23 forbids UDP encapsulation on port 500.
- Each `endpoints` entry is `{ serial = "0", family = "ip4" }`. `serial` is a
  non-empty string, unique in the list. `family` is `ip4` or `ip6`.
- At startup and on every reload, each `endpoints` entry must match an endpoint
  the trust document gives this node, in the same family. A local endpoint dials
  only remote endpoints of its own family.
- A responder takes a handshake in 1 family. It refuses a peer whose ID names an
  endpoint the trust document lists in the other family than the one the request
  arrived in, and an IDr naming one of this node's endpoints of the other
  family. With no IDr, or one that names no endpoint and holds an ID
  `auth.aliases.local` presents, it answers as the one `endpoints` entry of that
  family, and refuses where there is none or more than 1. A node with 1 `ip4`
  entry refuses a request that reaches it over IPv6, with or without an IDr.
  [The trust document](trust.md#families) describes these refusals.
- With `listen` off and `dial.all` off, `dial.to` needs at least 1 entry.
- On Linux, `tun` attaches to an existing device of that name and creates it
  otherwise. The default `ranet3` is never attached to: the daemon refuses to
  start when a device called `ranet3` exists. On macOS, `tun` takes only `utun`
  and `utunN`, and the daemon refuses any other name at startup.
- The device runs at `mtu` less the header of the longest `cap.segment.steer`
  list. A value that leaves the device under 1280 bytes, or a value over 65470,
  is refused at load. [Path MTU](path-mtu.md) describes how sessions use it.

## `dial`

| Key   | Value         | Default | Meaning                                             |
| ----- | ------------- | ------- | --------------------------------------------------- |
| `to`  | list of names | none    | The peers this node dials                           |
| `all` | boolean       | `false` | Also dial every other node the trust document names |

- A node name in `to` dials, from each local endpoint, the first endpoint of
  that node in the same family that carries an address and resolves. It chooses
  again on every attempt.
- An endpoint name in `to` dials that endpoint alone. This is the way to pin a
  serial.
- An empty entry and an entry written twice are refused at load.
- At startup, a node or endpoint the trust document does not name is refused. So
  is an endpoint in a family no local endpoint has.
- A node with no endpoint in a local family is logged and not dialed. So is a
  node or endpoint with no address.
- `all` dials the other nodes in the trust document's order. An entry in `to`
  wins for its node.

## `cap.route`

What this node puts into the mesh. Without this block, the node announces
nothing but what [`cap.egress`](#capegress) and an egress segment add, as
[routing](routing.md#what-a-node-announces) describes.

| Key        | Value | Default | Meaning                           |
| ---------- | ----- | ------- | --------------------------------- |
| `announce` | list  | none    | The prefixes this node originates |

- An `announce` entry is a prefix, `"203.0.113.10/32"`, or a prefix and the
  source it serves, `{ prefix = "::/0", from = "2001:db8:1::/48" }`, such as a
  default for 1 source prefix alone. `cap.egress` announces an exit's prefixes
  with no source.
- A source-specific entry is IPv6 only. Its `from` is in the same family as its
  `prefix`. A `from` of length 0 is refused.
- A prefix of length 0 with host bits set, such as `"2001:db8::/0"`, is refused
  as a typo for a default.
- A prefix that
  [counts as a default](routing.md#routes-that-count-as-a-default), such as one
  outside `overlay` shorter than `/8` for IPv4 or `/16` for IPv6, makes this
  node an exit for its family. On Linux such an entry other than a default loads
  with a warning. macOS, Android and iOS refuse any such entry at startup and on
  a reload, as [gaps on macOS](platforms.md#gaps-on-macos) and
  [other platforms](platforms.md#other-platforms) give.

## `cap.transit`

This node relays the routes it learns to its neighbors. A node that relays
carries other nodes' traffic: it decrypts each of their packets from one session
and encrypts it again onto the next. The block takes no key.

- Without this block, transit is off, and the node advertises only the prefixes
  it originates. Writing the block, empty as it is, is the only way to turn
  transit on, whatever `link.listen` and the host's forwarding are.
- The daemon reads the block at startup. A reload that would write or remove it
  is refused with `config: cap.transit changed, restart to apply`.
- The mesh forwards transit itself, so the host's forwarding settings play no
  part in it. With transit off, a packet for another node that reaches this one
  all the same is answered administratively prohibited, unless an End.DT46 SID
  of this node delivering to the mesh took it out of its outer header.
  [Routing](routing.md#transit) lists the decision and its answers.

## `cap.babel`

The Babel speaker's timers, link quality and switching margin. `hello` and
`update` default to the values of RFC 8966 Appendix B.

| Key       | Value           | Default     | Meaning                                                                                                  |
| --------- | --------------- | ----------- | -------------------------------------------------------------------------------------------------------- |
| `hello`   | duration        | `"4s"`      | Upper bound on the time between Hellos                                                                   |
| `update`  | duration        | 4 x `hello` | Upper bound on the time between full route updates                                                       |
| `quality` | `etx` or `none` | `etx`       | How Hello loss raises a link's cost (RFC 8966 Appendix A.2)                                              |
| `margin`  | integer         | `4`         | A route replaces the selected one only with a lower metric and a smoothed metric lower by more than this |

- A `hello` or `update` of `0` takes the default.
- Each interval is a whole number of centiseconds of at least 10 milliseconds,
  and at most 655.35 seconds for `hello` and 655.34 seconds for `update`, since
  655.35 seconds in an update means it is not repeated unless asked for. An
  omitted `update` is capped at 655.34 seconds.
- `margin` is between 0 and 65534, and
  [route selection](routing.md#route-selection) gives the rule it sets.
- `quality = "none"` keeps the rxcost this node advertises unscaled by its Hello
  loss, and takes the cost a neighbor reports without scaling it by this node's
  own Hello loss. A neighbor that measures loss still raises what it reports.
  The round-trip penalty of `cap.babel.cost` still applies.

### `cap.babel.cost`

A fixed cost plus a round-trip penalty (RFC 9616), named after BIRD's Babel
interface options. Each key keeps its own default, so writing 1 key leaves the
other 3 as they were.

| Key          | Value    | Default    | Meaning                                   |
| ------------ | -------- | ---------- | ----------------------------------------- |
| `rx`         | integer  | `96`       | Cost of a lossless link                   |
| `rtt.weight` | integer  | `1024`     | Largest penalty the round trip adds       |
| `rtt.min`    | duration | `"10ms"`   | Round trip below which nothing is added   |
| `rtt.max`    | duration | `"1024ms"` | Round trip at which `rtt.weight` is added |

- Between `rtt.min` and `rtt.max` the penalty scales linearly.
- `rx` is at least 1. `rx` plus `rtt.weight` is at most 65534, since 65535 means
  unreachable.
- `rtt.min` is at least 0 and at most `rtt.max`.

### `cap.babel.cost.extra`

An amount this node adds to the cost of a neighbor, chosen by the identity the
neighbor's session authenticated. [Routing](routing.md#link-cost) says where it
goes. Left out, every neighbor pays nothing.

```toml
[cap.babel.cost.extra]
foreign = 1024                      # any organization other than this node's own
org = { other = 2048 }              # by organization
node = { "example/gateway" = 300 }  # by organization/name
```

| Key       | Value                          | Default | Meaning                                          |
| --------- | ------------------------------ | ------- | ------------------------------------------------ |
| `foreign` | integer                        | `0`     | Amount for every organization but this node's    |
| `org`     | table of organization: integer | none    | Amount for each organization named               |
| `node`    | table of `org/name`: integer   | none    | Amount for each node named, any of its endpoints |

- The most specific key wins: `node`, then `org`, then `foreign`, then nothing.
  The amounts do not add up, so an organization listed under `org` pays its own
  amount and not `foreign` as well.
- Each amount is 0 to 65534.
- Every organization named is an organization with a node in the trust document,
  and every node named is a node in it, at startup and on each reload. One that
  is not is refused by name, as in
  `config: cap.babel cost.extra node example/gateway is not a node of the trust document`.
  An organization is written as the trust document writes it. A node is
  `organization/name`, with no serial. A node of this node's own organization
  may be named. This node itself is refused.
- IKE verifies a peer against the key in that node's own entry of the
  [trust document](trust.md#node). Only peers whose entries share a key can
  claim one another's names and take the amounts set for those names, subject to
  the responder's [own-node refusal](trust.md#node).
- A reload applies a change, as [reloading](reloading.md) describes for
  `cap.babel`.

## `cap.table`

The route reconciler. Writing this block turns it on. It mirrors the routes
Babel selects into a kernel routing table, through the tun.
[Routing](routing.md) describes how it behaves. Without this block, RANet3
writes no route through the tun and assigns no address, and the tun is yours to
configure.

| Key         | Value            | Default | Meaning                                                                                            |
| ----------- | ---------------- | ------- | -------------------------------------------------------------------------------------------------- |
| `id`        | table            | `200`   | The table the reconciler owns                                                                      |
| `proto`     | integer          | `155`   | Route protocol that marks what the reconciler owns                                                 |
| `addresses` | list of prefixes | none    | Addresses assigned to the tun                                                                      |
| `localize`  | boolean          | `false` | Also assign this node's nondefault locally announced prefixes as addresses on the tunnel interface |
| `reconcile` | duration         | `"30s"` | Interval of the periodic pass that corrects drift                                                  |
| `grace`     | duration         | `"10s"` | How long a route carrying this host's own traffic outlives the last live session                   |

`sourced` names IPv6 destinations under `cap.table`, with required `to` and
optional `id`. An omitted ID derives as the normalized mesh table ID plus one.
The two IDs must differ and neither can be reserved. Initial admission refuses
over 16 named destinations or 16 destination/source pairs before a kernel write.
`sourced` is refused at startup and reload off Linux. The admission, main
exceptions and new-link interval are in
[sourced routing](routing.md#sourced-routing-on-linux).

- `id` 253, 254 and 255 are refused. They are `default`, `main` and `local`.
- `proto` 1 to 4 are refused. They belong to the kernel and to systemd-networkd.
  The reconciler reads back and deletes only routes and rules that carry its
  `proto`.
- On Linux every route goes in at the kernel's default priority, a hold or a
  throw at the last, as [routing](routing.md#what-it-installs) lists. The
  reconciler does not take over a route another writer holds under the same key.
- macOS has 1 forwarding table and no route protocol. It refuses at startup an
  `id` or `proto` other than the default.
- On Linux the reconciler derives its policy rules from `overlay`, this node's
  own prefixes, `cap.exit` and `sourced`, and no key writes an arbitrary rule of
  the operator's choosing. [Routing](routing.md#policy-rules-on-linux) lists
  them, and [sourced routing](routing.md#sourced-routing-on-linux) describes the
  IPv6 rules `sourced` adds. macOS installs none.
- An `addresses` entry is assigned when missing and removed at shutdown or when
  a reload drops it. The reconciler removes only addresses it added. Each entry
  needs a length above 0.
- An address this block assigns under a length shorter than its own, including a
  prefix `localize` assigns, is refused at load, on every platform, where its
  network holds an address outside `overlay` whose longest covering `cap.egress`
  class is `none`. On Linux the kernel itself routes that network into the tun,
  and [the entry chain's order](antispoof.md#the-entry-chain) does not reach
  that route. The refusal ends once the address is assigned at its full length
  or not at all, or once no address of its network outside `overlay` has `none`
  as its longest covering class.
- On Linux an IPv4 route through the tun names no source, so the kernel picks
  one of the tun's own IPv4 addresses for a socket bound to no address, or
  another link's address where the tun has none.
- The mesh's own table holds each address this block assigns as this node's, at
  its host route, and announces it only if it originates that route too. A route
  a neighbor offers for that host route never replaces it, as
  [routing](routing.md#what-a-node-announces) describes.
- A prefix whose address is unspecified, a default among them, is never
  assigned, even with `localize`.
- A `reconcile` of `0` takes the default. Any other value under 1 second is
  refused.
- A route that [counts as a default](routing.md#routes-that-count-as-a-default),
  such as a default or `2000::/3` a neighbor announces, is installed only after
  a session has been live, and its hold never. This node's own prefix that
  counts is never installed, and an [exit](exit-nodes.md#an-exits-own-traffic)
  installs no such route at all. A `grace` of `0` takes the default. Any other
  value under 1 second is refused.
- A `cap.segment.local` SID that is also an address this block assigns is
  refused at load.

## `cap.segment`

Segment routing (RFC 8986), done in this process on every platform.
[Segment routing](segment-routing.md) describes how it behaves. Every SID,
segment and source is a unicast IPv6 address, never an address
[transit](routing.md#transit) lists as one no router forwards. A configuration
naming such an address fails to start, also where nothing uses the field. A
steering selector may be IPv4.

| Key      | Value   | Default | Meaning                                                   |
| -------- | ------- | ------- | --------------------------------------------------------- |
| `source` | address | none    | Outer source of a steered packet, for entries naming none |

### `cap.segment.local`

The segments this node answers for.

| Key        | Value               | Default  | Meaning                                 |
| ---------- | ------------------- | -------- | --------------------------------------- |
| `sid`      | address             | required | The segment identifier                  |
| `behavior` | `End` or `End.DT46` | required | What this node does with the packet     |
| `deliver`  | `mesh` or `egress`  | `mesh`   | Where `End.DT46` hands the inner packet |
| `allow`    | list of prefixes    | none     | Sources an egress segment carries       |

- `End` sends the packet to its next segment. `End.DT46` removes the outer
  header and delivers the inner packet, to the mesh's
  [forwarding decision](routing.md#transit) or, with `deliver = "egress"`, to
  the exit, which carries it out of the mesh as
  [egress segments](exit-nodes.md#egress-segments) and
  [the exit on macOS](exit-nodes.md#the-exit-on-macos) give, refusing an inner
  destination inside `overlay` or that the mesh routes itself. The decision
  writes it to the tun, hands it to the exit, forwards it, answers it or drops
  it, as it does a session's packet and as [routing](routing.md#transit) lists.
  An inner packet an End.DT46 delivers to the mesh takes that path whatever
  `cap.transit` says.
- `behavior` is read in any case.
- A SID written twice is refused.
- `deliver = "egress"` is refused on `End`, and `allow` on anything but an
  egress segment.
- An egress segment's `allow` is required. An entry of length 0, an IPv4 entry
  shorter than `/8`, an IPv6 entry shorter than `/12`, an entry with bits set
  below its length, an IPv4 address written as IPv6, an entry written twice and
  a list with no IPv6 entry are refused. The order does not matter.
- Every segment needs `overlay` with an IPv6 prefix in it, and acts only on a
  packet whose outer source lies in those prefixes, on every platform.
- An `allow` entry inside `overlay` admits outer and inner sources, and one
  outside it admits inner sources alone, such as a LAN behind a subnet router,
  refused where the overlay cannot admit the list, as
  [egress segments](segment-routing.md#egress-segments) gives. The exit pairs no
  inner source with an outer one: each node the list admits by its overlay
  address may carry any inner source the list holds, a listed LAN among them. A
  node sends no LAN source it does not own, and the replies go to the node that
  announces the LAN.
- An egress segment needs `cap.egress`, which may advertise nothing, and
  `overlay`. It needs no `cap.table`. `cap.route` may not announce its SID's
  `/128`, which the node originates while the exit is ready.

### `cap.segment.steer`

Which packets read off the tun take a segment list. That covers this node's own
traffic and any traffic the host forwards into the mesh.

| Key      | Value             | Default              | Meaning                                   |
| -------- | ----------------- | -------------------- | ----------------------------------------- |
| `from`   | prefix            | any                  | Source the entry matches                  |
| `to`     | prefix            | any                  | Destination the entry matches             |
| `source` | address           | `cap.segment.source` | Outer source for this entry               |
| `via`    | list of addresses | required             | Segments in visiting order, the exit last |

- An entry names `from`, `to` or both. Both are in the same family. An omitted
  one matches every address of the other's family.
- A prefix of length 0, or with bits set below its length, is refused, and so is
  a `to` that [counts as a default](routing.md#routes-that-count-as-a-default),
  such as `0.0.0.0/1` or `2000::/3`:
  `config: cap.segment steer to 0.0.0.0/1 counts as a default, which is cap.exit via: write the path there`.
- An entry with no `source` and no `cap.segment.source` is refused.
- The effective outer `source`, from the entry or `cap.segment.source`, must lie
  inside `overlay`. [Segment routing](segment-routing.md) explains why every SID
  refuses a packet from outside it.
- `via` holds 1 to 16 segments. At the default `link.mtu` of 1400 bytes, a list
  of more than 4 segments, here or in `cap.exit.via`, leaves the tun under 1280
  bytes and is refused.
- 2 entries with the same `from` and `to` are refused.
- A steered packet carries its list inside the tunnel. The tun's MTU is
  `link.mtu` less 40 bytes of outer header, 8 bytes of routing header, and 16
  bytes per segment of the longest list, `cap.exit.via` among them.
- A packet whose first segment has no route is answered Destination Unreachable,
  as [routing](routing.md#transit) gives.

## `cap.crypto`

The transforms a session negotiates, key lifetimes and the replay window. A
session takes the replay window and the rekey timers when its SA is set up, and
reads the lists of `cap.crypto.ike` and `cap.crypto.esp` at each exchange.

| Key      | Value   | Default | Meaning                            |
| -------- | ------- | ------- | ---------------------------------- |
| `replay` | integer | `4096`  | ESP anti-replay window, in packets |

- `replay` is at most 1048576. `0` turns replay checking off.

### FIPS-only mode

In a FIPS-enabled Go build, RANet3 refuses to start with `GODEBUG=fips140=only`
before opening a listener or changing the kernel. No FIPS-only path is
supported: IKE NAT detection requires SHA-1, and AES-GCM requires an arbitrary
IV that the enforced mode refuses. The `kex` fallback below applies only when
FIPS-only mode is not enforced.

### `cap.crypto.rekey`

| Key      | Value    | Default | Meaning                                                  |
| -------- | -------- | ------- | -------------------------------------------------------- |
| `child`  | duration | `"1h"`  | Child SA lifetime and rekey interval. `0` turns both off |
| `bytes`  | integer  | `0`     | Child SA ESP byte cap per direction. `0` turns it off    |
| `ike`    | duration | `"3h"`  | IKE SA lifetime and rekey interval. `0` turns both off   |
| `margin` | duration | `"5m"`  | How long before its SA's lifetime a rekey falls due      |
| `jitter` | duration | `"1m"`  | Up to this much earlier, at random                       |

- No value is negative.
- A value of `child`, `ike` or `margin` above `0` and under 10 seconds is
  refused.
- `margin` is positive whenever `child` or `ike` is on, since a rekey due at the
  end of its SA's lifetime could never replace it.
- Every interval that is on is at least `margin` plus `jitter` plus 1 second, so
  an SA's scheduled rekey comes at least 1 second after the SA is made, the
  [least spacing](design/limits.md#ike) a RANet3 peer takes between 2 rekeys of
  a kind. The shortest `child` or `ike` that loads is 11 seconds, beside a
  `margin` of 10 seconds and a `jitter` of `0`.

The Child SA asks for a rekey once 90% of `bytes` has passed in either
direction, and asks again on later packets, at most every 250 milliseconds,
until a rekey completes. `cap.crypto.rekey.retry` holds back each attempt after
a failed one. A packet that would exceed `bytes` is refused before encryption,
and authenticated inbound packets past the same limit are dropped. With both
`child` and `bytes` set, the first limit reached ends use of that SA. An unset
`bytes` leaves the time lifetime unchanged.

`jitter` also delays the rekey a reload forces on an SA whose transform the new
lists leave out, as [how the lists are used](#how-the-lists-are-used) describes.

An SA's lifetime starts when the SA is made, and its rekey counts from there, so
`margin` is the time the rekey has before the lifetime ends however late the
last rekey finished. At the end of its lifetime a Child SA is no longer used,
and an IKE SA starts nothing but its Delete. A Child SA's keys leave the
dataplane then, whatever exchange is under way. An SA that reaches its lifetime
with no rekey replacing it, or a Child SA that runs out of sequence numbers or
refuses a packet past `bytes` in either direction with none replacing it, closes
the IKE SA, as RFC 7296 section 2.8 requires once rekeying fails. The session
logs `ike deleting the IKE SA` with the reason, records `ike.sa.closed`, sends a
Delete for the IKE SA and ends, and the node that dialed it dials again. A rekey
still under way at the lifetime may yet replace the SA, and the IKE SA closes
only if that rekey fails. A peer that answers this end's rekeys on 1 IKE SA with
`TEMPORARY_FAILURE` for 5 minutes closes it the same way. A rekey of the IKE SA
or the Child SA that completes, whichever end started it, ends those 5 minutes,
and the next `TEMPORARY_FAILURE` starts them again.

### `cap.crypto.rekey.retry`

A rekey that fails is retried with capped exponential backoff. For the Child SA
the backoff holds back the next rekey whichever path asks for it: the schedule,
the ask as the sequence numbers or `bytes` near their end, the replacement of a
Child SA the peer deleted, or `ranet3 rekey`. The retries stop at the SA's
lifetime, or once a rekey the peer starts replaces the SA, whose next rekey then
counts from the SA the peer made. The delay before this end's next Child SA
rekey uses the capped backoff from its consecutive failed local attempts that
started a CREATE_CHILD_SA exchange. An attempt refused here before its request
starts waits at the current delay without lengthening it. Only this end's
installation of a Child SA starts the count again. A replacement the peer
installs, or a restore, does not restart it, even when an earlier local
attempt's failure arrives after the replacement.

| Key     | Value    | Default | Meaning       |
| ------- | -------- | ------- | ------------- |
| `first` | duration | `"5s"`  | First delay   |
| `max`   | duration | `"5m"`  | Longest delay |

- Both are at least 1 second. `first` is at most `max`.
- `first` is shorter than `margin` whenever `child` or `ike` is on, so a rekey
  that fails at once is retried before its SA's lifetime ends.

### `cap.crypto.ike`

The IKE SA's transforms, each list most preferred first.

| Key      | Value           | Default                                          | Meaning        |
| -------- | --------------- | ------------------------------------------------ | -------------- |
| `cipher` | list of names   | `["aes256gcm", "aes128gcm", "chacha20poly1305"]` | IKE SA ciphers |
| `prf`    | list of names   | `["sha384", "sha256"]`                           | IKE SA PRFs    |
| `kex`    | list of entries | `["x25519+mlkem768", "x25519", "p384", "p256"]`  | Key exchanges  |

- `aes256gcm` and `aes128gcm` are AES-GCM with a 16-octet tag and a 256 or
  128-bit key, and `chacha20poly1305` is ChaCha20-Poly1305. `sha384` and
  `sha256` are HMAC-SHA2-384 and HMAC-SHA2-256. `x25519`, `p384` and `p256` are
  Curve25519 and the NIST curves P-384 and P-256, and `mlkem768` and `mlkem1024`
  are ML-KEM-768 and ML-KEM-1024 of FIPS 203.
- A list left out holds the default above, which for `cipher` and `prf` is every
  name the list takes. An empty list, an entry written twice and a name not in
  the default, other than `mlkem1024` joined in a `kex` entry, are refused, and
  names are lowercase.
- A `kex` entry is a classical key exchange, alone or joined with `+` by
  `mlkem768` or `mlkem1024`, as in `x25519+mlkem768`. At setup the classical key
  exchange runs in `IKE_SA_INIT`, and the ML-KEM method runs after it in an
  `IKE_INTERMEDIATE` exchange of its own, as
  [RFC 9370 section 2.2](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2)
  and [RFC 9242](https://www.rfc-editor.org/rfc/rfc9242.html) describe. In a
  rekey the classical key exchange runs in `CREATE_CHILD_SA`, and the ML-KEM
  method after it in an `IKE_FOLLOWUP_KE` exchange of its own, as
  [section 2.2.4](https://www.rfc-editor.org/rfc/rfc9370.html#section-2.2.4)
  describes. The SA's keys come from both.
- The load refuses these `kex` entries, and its error names the entry:
  - An entry that starts with an ML-KEM name or is one alone, such as
    `mlkem768`, since ML-KEM runs only after a classical key exchange.
  - An entry that joins a classical name, such as `x25519+p256`.
  - An entry that joins more than 1 name, such as `x25519+mlkem768+mlkem1024`,
    since an entry holds 1 additional key exchange.
  - An entry that names `mlkem512` or any other name `kex` does not take.
- A peer's Child SA creation or rekey may run any entry of `kex`, a joined
  entry's ML-KEM method in `IKE_FOLLOWUP_KE`. A proposal that offers `NONE` for
  an additional key exchange the entry does not use gets `NONE` back. A Child SA
  rekey this node starts runs no key exchange.

A node that writes no `kex` offers X25519 with ML-KEM-768 first, and a peer
without ML-KEM takes a classical entry from a later proposal when FIPS-only mode
is not enforced. A list of joined entries alone, such as `["x25519+mlkem768"]`,
refuses every peer without ML-KEM-768. A list that also holds a classical entry
lets a session fall back to it. Between 2 nodes that both list a classical
entry, an attacker on the path who can break the classical key exchange while
the handshake runs can steer them to that entry.
[The ML-KEM draft's section 3](https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-mlkem-09#section-3)
says "The simplest way to prevent such active attacks is to disable support for
traditional-only sequences of key exchanges whenever possible." List only joined
entries for peers known to run ML-KEM-768. The `IKE_INTERMEDIATE` request of
ML-KEM-768 is a datagram of 1281 bytes over IPv4 and 1301 over IPv6, and the
`IKE_FOLLOWUP_KE` request of a rekey 1297 and 1317. The requests of ML-KEM-1024
pass 1500 bytes. A message larger than the path goes in the fragments of
[RFC 7383](https://www.rfc-editor.org/rfc/rfc7383.html) to a peer that supports
them, and needs the whole path with one that does not, as
[limits](design/limits.md#ml-kem-and-the-path) describes.

### `cap.crypto.esp`

The Child SA's ciphers, most preferred first, by the names and under the rules
of `cap.crypto.ike.cipher`.

| Key      | Value         | Default                                          | Meaning          |
| -------- | ------------- | ------------------------------------------------ | ---------------- |
| `cipher` | list of names | `["aes256gcm", "aes128gcm", "chacha20poly1305"]` | Child SA ciphers |

### How the lists are used

A dialing node offers 1 proposal for each `kex` entry, in the list's order, each
holding every listed cipher and PRF, and sends its key exchange in the group of
the first entry. With the default `kex` that is 4 proposals and a key exchange
in X25519. An offer holding a joined entry also asks the peer for
`IKE_INTERMEDIATE`. A proposal holds an entry when it offers the entry's group
and its ML-KEM method, and `NONE` in any additional key exchange type the entry
does not use. An answering node takes the first entry of its own `kex` that a
proposal of the offer holds, and of 2 proposals holding it the earlier. A
proposal that offers an additional key exchange counts only when the offer asked
for `IKE_INTERMEDIATE`. Of each other kind the node takes the first transform of
its own list that the proposal holds, whatever order the offer gives. With the
default lists, a strongSwan initiator that proposes `chacha20poly1305` first, as
a host without AES instructions does, gets `aes256gcm`. An offer whose key
exchange is in another group than the chosen entry's is answered with
`INVALID_KE_PAYLOAD` naming that group, and the peer tries again in it, which
costs 1 round trip. A dialing node asked for another group moves the first
proposal in that group ahead of the rest, which keep their order.

An offer the lists share no transform of one kind with is refused with
`NO_PROPOSAL_CHOSEN`, in `IKE_SA_INIT`, in the Child SA of `IKE_AUTH` and in
every `CREATE_CHILD_SA`. A dialing node refuses an answer that takes a transform
its lists do not hold.

A Child SA rekey this node starts offers only the cipher of the SA it replaces
while `esp.cipher` holds it. Answering a peer's Child SA rekey, it takes that
cipher first when the offer and `esp.cipher` both hold it. An IKE SA rekey keeps
the PRF and takes the cipher as a new IKE SA does. While `kex` holds the IKE
SA's entry, either end's rekey of the SA may run only an entry that keeps each
ML-KEM method of it, so an IKE SA of `x25519+mlkem768` keeps ML-KEM-768 across
its rekeys and an IKE SA of a classical entry may move to a joined one. A peer's
rekey that offers no such entry is refused with `NO_PROPOSAL_CHOSEN`. Once a
reload leaves the SA's entry out, a rekey may run any entry of `kex`. An IKE SA
rekey this node starts runs its key exchange in the SA's group while one of the
entries it may run has that group, and a peer's rekey whose key exchange is in
the SA's group keeps the SA's entry while `kex` holds it. The `ranet3 sessions`
command and the `ike.session.established` event name the transforms each session
runs, an IKE SA's joined entry with its `+`, such as `x25519+mlkem768`.

A reload applies the lists to the next exchange, as
[reloading](reloading.md#capcrypto) describes. An SA holding a cipher or a kex
entry the new lists leave out is rekeyed under them after a delay drawn up to
`cap.crypto.rekey.jitter`, and no later than its scheduled rekey, unless a rekey
of it is already due, under way or backing off, which goes on its own timer
under the lists then in force. A Child SA whose IKE SA is rekeyed for the same
reload waits for that rekey to end or fail. An IKE SA whose PRF they leave out
is deleted, and a new handshake replaces it.

## `cap.egress`

Carry other nodes' traffic out of the mesh, as an exit node or a subnet router.
Linux carries it with the kernel exit and macOS with the userspace exit, which
refuses a class of `none`, `return` and an `advertise` prefix that counts as no
default at startup, as [the exit on macOS](exit-nodes.md#the-exit-on-macos)
gives. An Android or iOS build refuses the block at startup.
[Exit nodes](exit-nodes.md) describes the translation and the return path it
needs.

| Key         | Value            | Default | Meaning                                                             |
| ----------- | ---------------- | ------- | ------------------------------------------------------------------- |
| `advertise` | list of prefixes | none    | Prefixes this node offers to carry                                  |
| `translate` | list of classes  | none    | What the source of a packet leaving the mesh becomes, by its source |
| `return`    | boolean          | `false` | Also translate traffic from the advertised prefixes into the mesh   |
| `share`     | integer          | `4096`  | The share of flows 1 translated source address holds in a family    |
| `sweep`     | duration         | `"30s"` | Interval of the periodic pass                                       |

- `advertise` is required unless the node has an egress segment, where it may be
  empty or left out unless `return` is set. Such a node serves that segment
  alone and attracts no route.
- An exit advertises `0.0.0.0/0` and `::/0` only, for Linux and macOS clients
  alike. The `/1` halves would win over every `/0` exit by longest prefix, as
  [exit nodes](exit-nodes.md#what-to-advertise) describes. A subnet router
  advertises the prefixes behind it.
- An `advertise` prefix that
  [counts as a default](routing.md#routes-that-count-as-a-default) makes this
  node an exit for its family, as under `cap.route`, and loads with a warning
  unless it is a default.
- A prefix is announced only while its family is
  [ready](exit-nodes.md#readiness).
- On Linux the lookups of a translated packet and its reply read from the
  address of a mesh member inside `overlay`. A node with no `overlay`, or whose
  mesh routes no other node's prefix of a family inside the overlay, skips that
  family's forward and reply lookups and judges it by its chains, its forwarding
  and its classes' addresses alone, and `status` says so.
- A node with an egress segment translates both families, whatever `advertise`
  holds.
- An `advertise` prefix with bits set below its length, written as IPv4-mapped
  IPv6, or written twice is refused at load, and so is one holding no address
  the mesh forwards a unicast packet to, each of its addresses in a block the
  [`overlay`](#top-level) entry lists, such as `224.0.0.0/3`.
- At startup and on every reload, an `advertise` prefix that `cap.route` also
  announces is refused. That announcement would go out whether or not the rule
  is installed.
- Each class of `translate` is a `from` prefix and a `to` of `none`, `auto` or
  an address of `from`'s family, such as
  `{ from = "3fff:a::/32", to = "none" }`. A source takes the class of the
  longest `from` covering it, and `auto` where none covers it, so the order does
  not matter and a class of `auto` from `0.0.0.0/0` or `::/0` says what leaving
  it out says. The classes decide for traffic an egress segment carries as for
  traffic from an advertised prefix, and for this node's own traffic from its
  mesh addresses out of another link, as [exit nodes](exit-nodes.md#classes)
  describes.
- For traffic leaving the mesh, `auto` uses the address of the link the packet
  leaves by. The host's routes pick it for each packet. An address is used
  unchanged, and `none` leaves the source as the packet carries it, under the
  conditions [exit nodes](exit-nodes.md#none) lists.
- A family whose classes name an address is ready only while the host holds that
  address, on any link or `lo`, or on macOS as
  [exit nodes](exit-nodes.md#the-exit-on-macos) describes.
- A `from` with bits set below its length, written as IPv4-mapped IPv6, or
  written twice is refused at load, and so is a class that names no `to`, an
  address of the other family, one with a zone, one written as IPv4-mapped IPv6,
  or one no reply can be sent to, global unicast and private addresses being the
  ones it can. A class that translates is also refused when its `from` holds
  only sources [transit](routing.md#transit) lists as ones no router forwards, a
  packet from which never reaches an exit. Classes that leave every other source
  of a family under `none` are refused, however they split it, since they would
  relay every mesh source onto the upstream untranslated.
- For traffic entering the mesh, under `return`, the source is the address of
  the family's class from `0.0.0.0/0` or `::/0` where that class names one, and
  this node's mesh address where it is `auto`, `none` or absent. The daemon
  picks that address once at startup, from the host prefixes `cap.route`
  announces and `cap.table` assigns.
- A subnet router needs `return` when the mesh has no route back to its LAN.
  With `return`, each advertised family whose class from `0.0.0.0/0` or `::/0`
  is `auto`, `none` or absent needs exactly 1 global unicast or private mesh
  address of that family. The daemon refuses to start with none or with more
  than 1, and asks for the address as that class's `to`, or, where that class is
  `none`, for exactly 1 such mesh address through `cap.route` and `cap.table`.
- `share` is
  [each source's share of the flows](exit-nodes.md#each-sources-share-of-the-flows)
  through this node, in each family, every protocol's together: once the exit
  counts that many, its next new flow is refused, except a flow the kernel
  exit's count misses, such as one behind
  [a rule that holds forwarded packets](coexistence.md#a-rule-that-holds-forwarded-packets).
  A source under `none` holds none. `0` or leaving it out is the default, and a
  value past 2147483647 is refused. The shares come out of the host's connection
  tracking table, which RANet3 never sizes, so size the two together.
- On macOS the userspace exit's own limits, its host ports among them, also
  refuse a source's new flows, as
  [the userspace exit's limits](design/limits.md#the-userspace-exit) give.
- The exit runs its pass at least every `sweep`, on Linux and on macOS, and each
  pass judges every family it translates again, as
  [readiness](exit-nodes.md#readiness) describes for each platform. A `sweep` of
  `0` takes the default. Any other value under 1 second is refused. On Linux the
  kernel exit's pass also reinstalls removed chains and reads the forwarding
  sysctls again, and `sweep` caps its delay between retries of a failed pass. A
  kernel exit that is down runs no pass: at least every `sweep` it reads
  [the stopped rules](exit-nodes.md#reloads-down-and-up) back and writes them
  again where they no longer read back as written, and `sweep` caps its delay
  between retries of a stop that failed.
- With `overlay` written, an `advertise` entry longer than 0 bits that overlaps
  an `overlay` entry is refused: the hosts behind this node would arrive on a
  link outside the mesh with a mesh source, and the antispoof filter would drop
  them, as
  `config: cap.egress advertise 192.0.2.128/25 overlaps overlay 192.0.2.0/24, so the hosts behind this node arrive on a link outside the mesh with a mesh source and the antispoof filter drops them`.
  The exit defaults, `0.0.0.0/0` and `::/0`, are left out of the test.

## `cap.antispoof`

The block names the exemptions of [the antispoof filter](antispoof.md), which
runs wherever [`overlay`](#top-level) is written, with no block: a protection is
on by default, and its block only exempts.

| Key                       | Value            | Default | Meaning                                                                   |
| ------------------------- | ---------------- | ------- | ------------------------------------------------------------------------- |
| `exempt`                  | list of prefixes | none    | Overlay prefixes whose sources pass from every interface outside the mesh |
| `interface.<name>.exempt` | list of prefixes | none    | Overlay prefixes whose sources pass from the interfaces `<name>` matches  |

- `<name>` matches interfaces as [exemptions](antispoof.md#exemptions) give.
  TOML quotes a name holding `*`. On macOS, where pf matches no name ending in
  `*`, such a name is 1 rule per link the network watch reports whose name it
  matches, rewritten as links come and go.
- On macOS an exact `<name>` holding a byte other than an ASCII letter, a digit
  or `_`, such as `br-lan`, which the pf anchor cannot write, is refused, as
  [platforms](antispoof.md#platforms) gives.
- Each prefix lies inside `overlay`, each of its addresses in some entry, as an
  egress segment's `allow` entry does. One outside is refused, since the filter
  drops only an overlay source and it would exempt nothing:
  `egress: cap.antispoof exempt 198.51.100.0/24 lies outside overlay, and the filter drops only an overlay source, so it would exempt nothing`.
  A prefix with bits set below its length, an IPv4 address written as IPv6 and a
  prefix written twice in 1 list are refused, as in `overlay`.
- A `<name>` of `*` alone is refused, since it names every interface, which the
  shared `exempt` does. A `*` anywhere but last, a second one or an empty name
  is refused, and so is a name of more than 15 bytes before any `*`, the longest
  an interface name is. An entry whose `exempt` is empty is refused, and so is a
  block exempting nothing at all.
- The block without `overlay` is refused:
  `config: cap.antispoof is written and overlay is absent, so no filter runs for it to exempt from: write overlay with the prefixes the mesh numbers its nodes from`.
- A shared `exempt` entry that overlaps a range inside `overlay` that
  `cap.route` announces is refused:
  `config: cap.antispoof exempt 203.0.113.0/24 overlaps 203.0.113.0/25, which cap.route announces, and the shared list passes its sources from every interface outside the mesh, the uplink among them: write it under cap.antispoof.interface.<name>.exempt for the interface its hosts are on`.
- What an exemption carves is in [exemptions](antispoof.md#exemptions).
- The interfaces it accepts and the carve-outs are derived from the host's
  interfaces, so neither is a key.
- A reload applies a change in place, as [reloads](antispoof.md#reloads) gives.

## `cap.exit`

Exit mode. Writing this block turns it on. The mesh's default of lowest metric,
or with `via` the path to one exit, becomes this host's default, for its own
traffic and for what it forwards from the links `forward` names. Linux and
macOS. macOS takes every key but `forward` and `inbound`, which it refuses, as
the last items here give. [Routing](routing.md#exit-mode-on-linux) lists the
rules it adds on Linux,
[the zero-free cover](routing.md#the-zero-free-cover-on-macos) the routes it
installs on macOS, and [mode 3](routing.md#mode-3-on-linux) what `via` changes,
and [sharing a host](coexistence.md#exit-mode-beside-other-programs) what other
programs' rules do beside them.

| Key        | Value                | Default                         | Meaning                                                                                                                  |
| ---------- | -------------------- | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `forward`  | list of names        | none                            | Links whose forwarded traffic follows the mode as the host's does                                                        |
| `fallback` | `"uplink"`, `"none"` | `"uplink"`, `"none"` with `via` | Where the host's traffic leaves while no exit is live, or with `via` while the path is down. `"none"` is the kill switch |
| `via`      | list of addresses    | none                            | The SIDs the host's internet traffic visits, an exit's egress segment last                                               |
| `inbound`  | list of services     | none                            | Under `"none"`, the services on the uplink's addresses that answer beyond the LAN, on flows opened to them               |
| `lan`      | list of prefixes     | none                            | Under `"none"`, the parts of connected networks beyond the private and link-local ranges that count as LAN               |

- `fallback = "uplink"` sends the host's traffic by its own default wherever the
  mesh's table holds none. `"none"` writes
  [the kill switch](routing.md#the-kill-switch-on-linux), whether an exit is
  live or not. Its section lists the lines that let the host's traffic leave by
  a link outside the mesh, and gives the rules, the chains it writes, how the
  kernel takes what each line reads, the switch's reach, and what each stop
  leaves of it. On macOS the switch is reject routes on `lo0`, as
  [the kill switch on macOS](routing.md#the-kill-switch-on-macos) gives with its
  own list.
- [The kill switch's list](routing.md#the-kill-switch-on-linux) gives the LAN of
  each connected network. `lan` adds a network outside the overlay that the
  list's ranges leave out, such as
  `lan = ["198.51.100.0/24", "2001:db8:a::/64"]`. An entry takes the part of a
  connected network it holds and adds no destination no link is connected to.
  The order does not matter. On macOS `lan` loads and widens nothing, since
  [the kill switch on macOS](routing.md#the-kill-switch-on-macos) passes every
  connected network by its own route.
- Each `inbound` entry is `"<port>/<protocol>"` or
  `"<first>-<last>/<protocol>"`, such as `"22/tcp"` or `"60000-61000/udp"`, with
  the protocol `tcp` or `udp`. ICMP echo cannot be listed, so the reply lines
  pass no echo reply, and an echo request to the uplink's address from beyond
  the LAN goes unanswered unless another line of
  [the list](routing.md#the-kill-switch-on-linux) passes the reply. Entries that
  overlap or touch are joined, and the order does not matter.
- A `fallback` other than `"uplink"` or `"none"` is refused:
  `kernel: cap.exit fallback "<value>" is neither "uplink" nor "none"`.
- `inbound` without `fallback = "none"` is refused:
  `kernel: cap.exit inbound lists the services that answer beyond the LAN while fallback = "none" refuses the rest, and fallback is not "none": write fallback = "none" or remove inbound`.
- An `inbound` entry is refused when it is malformed, names port 0 or another
  protocol, runs downward, or is written twice under another spelling, such as
  `kernel: cap.exit inbound "8000-7000/tcp" runs from 8000 down to 7000: write the lower port first`.
- `lan` without `fallback = "none"` is refused:
  `kernel: cap.exit lan lists the connected networks that count as the LAN while fallback = "none" refuses the rest, and fallback is not "none": write fallback = "none" or remove lan`.
- A `lan` entry is refused when it is not a prefix, has bits set below its
  length, spells IPv4 as IPv6 or is written twice, as every list of prefixes is,
  when it overlaps `overlay`, as
  `config: cap.exit lan 192.0.2.128/25 overlaps overlay 192.0.2.0/24, whose destinations the mesh carries whatever the LAN holds`,
  and when it is as short as a route that
  [counts as a default](routing.md#routes-that-count-as-a-default), as
  `config: cap.exit lan 0.0.0.0/1 counts as capturing the machine, so it would let the host's traffic leave by the uplink as a default does`.

- The file is refused without `cap.table`, whose reconciler writes the mode's
  rules, or on macOS its routes, and without `overlay`, which keeps the mode's
  sources by main apart from the mesh's, and on macOS decides the families the
  mode covers, as
  `config: cap.exit is written and overlay is absent, so the mode cannot tell the mesh's addresses from the uplink's: write overlay with the prefixes the mesh numbers its nodes from`.
- The file is refused on an exit, with the reason it is one:
  `config: cap.exit sends this node's own traffic out through another exit, and this node is an exit (cap.egress advertises 0.0.0.0/0), whose own traffic and whose egress leave by its own uplink: remove cap.exit, or stop offering the exit`.
  The other reasons read
  `cap.route announces <prefix>, which counts as a default` and
  `cap.segment local <sid> delivers to egress`.
  [Exit nodes](exit-nodes.md#an-exits-own-traffic) say why.
- `via` makes the host's traffic for the internet leave by the one exit whose
  egress segment it names last, through the waypoints before it, as
  [mode 3](routing.md#mode-3-on-linux) describes. With `via` an unwritten
  `fallback` is `"none"`, so the host's traffic stays off the uplink while the
  path is down, and `inbound` and `lan` apply. Write `fallback = "uplink"` to
  let it leave by the host's own default then.
- The path is up only while this node reaches each segment of another node
  through the segment's own `/128`. An exit announces its egress segment's
  `/128` while it is ready. The node of a waypoint's `End` that `via` names
  announces that `/128` only where its [`cap.route`](#caproute) lists it, so
  list it there. The load cannot check this, since it does not know which node
  serves a segment.
- The path's outer source is `cap.segment.source` where written, else the first
  IPv6 address of `cap.table` inside `overlay`. The exit's `allow` holds that
  source and every inner source the host sends, its overlay addresses and any
  LAN behind it, as [`cap.segment.local`](#capsegmentlocal) gives.
- `via` is refused with more than 16 segments, a segment written twice, an
  address that cannot be a SID, an IPv4 one or one [transit](routing.md#transit)
  lists as one no router forwards, a first or last segment of this node's own
  `cap.segment.local`, an `overlay` holding no IPv6 prefix, and with no outer
  source or one outside the overlay, as
  `config: cap.exit via is written and neither cap.segment source nor an IPv6 cap.table address inside overlay gives the path an outer source: write cap.segment source`.
  The loader cannot check that the last segment is an `End.DT46` and the others
  `End`, since it knows no other node's SIDs, as
  [segment routing](segment-routing.md#steering) says.
- Each `forward` entry is a link's name or a pattern as Go's
  [`path.Match`](https://pkg.go.dev/path#Match) reads one, such as `docker*` or
  `br-*`. An empty entry, a malformed pattern and `lo` are refused at load. The
  order does not matter, and an entry written twice counts once.
- At startup and on every reload, a name that is the tun or the link either
  family's default leaves by is refused, since that traffic never follows the
  mode. A pattern matching one of them, or a name that becomes the uplink later,
  is skipped at each pass and logged, as [watching it](routing.md#watching-it)
  lists.
- macOS refuses at startup and on a reload `forward` and `inbound`.
  [Gaps on macOS](platforms.md#gaps-on-macos) quotes each refusal and says what
  this build lacks for it. `forward`'s refusal comes first, so a file writing
  both is told of `forward`. `lan` loads there and widens nothing, since the
  switch on macOS passes every connected network.
  [The limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) say
  what a Mac that forwards under the mode is told.
- Android and iOS refuse the block at startup and on a reload:
  `kernel: cap.exit is refused on <platform>, where this build has no exit mode: remove cap.exit, and this host keeps its own default`.
  `fallback = "none"`, and `via` with `fallback` unwritten, which is `"none"`
  then, are refused ahead of it, since no filter there keeps the host's traffic
  off the uplink.

## Daemon flags

The daemon's own settings are flags, listed on [command line](cli.md).
