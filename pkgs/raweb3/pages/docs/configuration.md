---
# SPDX-FileCopyrightText: 2026 Nick Cao
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: MIT AND CC-BY-4.0
title: "Configuration"
description: "The configuration file: the node, its links, and the capabilities it turns on."
created: 2026-08-17
updated: 2026-12-04
order: 30
---

A node reads 3 files:

- The **configuration file**, which this page describes. The `ranet3 daemon`
  command reads `/etc/ranet3/config.toml` unless `--config` names another.
- The **trust document**, a signed snapshot of the nodes that may join and the
  key each uses to authenticate, named by `auth.trust`. The config also names
  its public authority keys. [Trust document and keys](trust.md) describes its
  authority and stored-snapshot selection.
- The node's **private key**, a PKCS8 PEM Ed25519 file. Its authority keys are
  distinct.

[The configuration reference](configuration-reference.md) lists every key with
its default and what it refuses.

## Formats

The file's extension picks the parser:

| Extension                | Parser |
| ------------------------ | ------ |
| `.toml`                  | TOML   |
| `.yaml`, `.yml`, `.json` | YAML   |

Any other extension is refused by name. The daemon does not guess the format
from the contents.

Both parsers are strict. An unknown key is an error, so a mistyped capability
fails at load instead of doing nothing. A key written twice is refused. So is a
key whose spelling differs from the real one only in case.

The loader also refuses, with the line number:

- A number with a fraction, an exponent or a minus sign in an integer field such
  as `link.port`. The YAML parser alone would cut `13000.5` to `13000` and read
  `-0` as zero.
- A YAML merge key (`<<`). TOML and JSON have no spelling for one, so a file
  writes each setting where it is used.

A second YAML document that carries content, such as 2 files joined with `cat`,
is refused even after any number of empty documents. A file ending in a
separator, an end marker, a comment after a separator or blank lines loads.

### JSON files

A `.json` file goes to the YAML parser, which reads most JSON the same way.
These JSON spellings are refused or read differently:

- The escape `\/`. PHP's `json_encode` writes it unless given
  `JSON_UNESCAPED_SLASHES`.
- A surrogate pair escape for a character outside the Basic Multilingual Plane.
  PHP's `json_encode` writes it unless given `JSON_UNESCAPED_UNICODE`, Python's
  `json.dumps` unless given `ensure_ascii=False`, and `jq` with `-a`.
- A raw DEL character in a string.
- A raw NEL, LS or PS character in a string, which YAML reads as a line break.

### Examples

The repository ships 1 node in all 3 formats. A test loads each and checks that
they describe the same node.

- [`examples/config.toml`](https://github.com/ranet3/ranet3/blob/master/pkgs/ranet3/examples/config.toml)
  carries comments on its keys.
- [`examples/config.yaml`](https://github.com/ranet3/ranet3/blob/master/pkgs/ranet3/examples/config.yaml)
  is the same file in YAML.
- [`examples/config.json`](https://github.com/ranet3/ranet3/blob/master/pkgs/ranet3/examples/config.json)
  is the form a generator or a control plane writes. JSON has no comments.

## Structure

The top level says what the node **is**, `overlay` among it. Everything the node
**does** lives under `cap`, 1 block per capability. Writing `cap.table`,
`cap.segment`, `cap.egress` or `cap.exit` turns that capability on. Writing
`cap.route`, `cap.babel` or `cap.crypto` changes its defaults.
[`cap.antispoof`](antispoof.md) turns nothing on and only exempts. There is no
`enabled` field.

A node that only joins the mesh writes `node`, `auth`, `link` and `dial`:

```toml
node = "example/my-laptop"

[auth]
key = "/etc/ranet3/key.pem"        # this node's private key
trust = "/etc/ranet3/trust.cose"   # the signed trust snapshot
authority = ["MCowBQYDK2VwAyEA7vRDY0q9Dah4orYnH+P9+VDDuev6ghmNsdhocuu9duc="]

[link]
port = 13000
endpoints = [{ serial = "0", family = "ip4" }]

[dial]
to = ["example/gateway:0"]
```

The peer it dials, `example/gateway`, answers only with `link.listen` on. This
node is a leaf, with no address another node could dial, so it leaves `listen`
off.

These keys are required:

- `node`
- `auth.key`, `auth.trust` and at least 1 `auth.authority` key
- `link.port` and at least 1 `link.endpoints` entry
- at least 1 `dial.to` entry, unless `link.listen` or `dial.all` is set

Every other key has a default. A left-out `cap.route`, `cap.babel` or
`cap.crypto` runs its defaults. A left-out `cap.table`, `cap.segment`,
`cap.egress`, `cap.exit` or [`cap.transit`](configuration-reference.md) is off,
and a left-out `cap.antispoof` exempts nothing. A node with no `cap.babel` names
a Hello interval of 4 seconds and an update interval of 16 seconds (RFC 8966
Appendix B), and sends each a sixteenth ahead, as
[routing](routing.md#the-babel-speaker) gives. A node with no `cap.route`
announces nothing but what `cap.egress` and an egress segment add, as
[routing](routing.md#what-a-node-announces) describes.

A node that installs the mesh's routes itself adds `cap.table`, and `overlay`
with the prefixes the mesh numbers its nodes from, which every platform loads
and TOML takes above the first table. On Linux the reconciler derives its policy
rules from that overlay and this node's own prefixes, a lookup bound to no
device for an overlay destination ends as rows L1 to L5 of
[where a lookup ends](routing.md#where-a-lookup-ends-on-linux) give, and
[the antispoof filter](antispoof.md) drops an overlay source arriving from
outside the mesh:

```toml
overlay = ["203.0.113.0/24"]

[cap.table]
addresses = ["203.0.113.10/32"]   # assigned to the tun
```

A Linux node that sends its own traffic out through the mesh's exit adds
`cap.exit`, and names in `forward` the links whose forwarded traffic goes the
same way, such as a container bridge. Every other link keeps the routes it had.
[Exit mode](routing.md#exit-mode-on-linux) lists the rules, and an exit refuses
the block:

```toml
[cap.exit]
forward = ["docker0", "br-*"]     # names, or patterns as path.Match reads them
```

With `fallback = "none"` RANet3 writes
[the kill switch](routing.md#the-kill-switch-on-linux), or on macOS
[its rejects](routing.md#the-kill-switch-on-macos), which hold while no exit is
live and the switch reads back as written. Its section lists the lines that let
the host's traffic leave by a link outside the mesh, the switch's reach, and
what each stop leaves of it. The LAN's line passes what that list gives as the
LAN, and `lan` adds a network outside the overlay that its ranges leave out:

```toml
[cap.exit]
fallback = "none"                 # "uplink" by default
inbound = ["22/tcp", "60000-61000/udp"]
lan = ["198.51.100.0/24"]         # a LAN at a public address
```

With `via` the host's traffic leaves by one exit, the one whose egress segment
the path names last, rather than by the mesh's default of lowest metric, as
[mode 3](routing.md#mode-3-on-linux) describes. `fallback` is then `"none"`
unless written. The exit's `allow` holds the leaf's IPv6 overlay address, the
path's outer source, and any LAN the leaf forwards and announces, such as
`198.51.100.128/28` here, which lies outside the overlay and so admits inner
sources alone:

```toml
# the leaf, 203.0.113.10 and 3fff:a::10 on the tun
overlay = ["203.0.113.0/24", "3fff:a::/36"]

[cap.table]
addresses = ["203.0.113.10/32", "3fff:a::10/128"]

[cap.route]
announce = ["203.0.113.10/32", "3fff:a::10/128", "198.51.100.128/28"]

[cap.exit]
via = ["2001:db8:0:6::3"]         # the exit's egress segment
forward = ["lan0"]                # the LAN's link

# the exit, under the same overlay
[[cap.segment.local]]
sid = "2001:db8:0:6::3"
behavior = "End.DT46"
deliver = "egress"
allow = ["3fff:a::10/128", "203.0.113.10/32", "198.51.100.128/28"]
```

### Capabilities

| Block           | What it turns on                                                                                                                                     |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cap.route`     | What this node announces                                                                                                                             |
| `cap.transit`   | Whether this node relays the routes it learns, and so other nodes' traffic                                                                           |
| `cap.babel`     | The speaker's timers, link quality estimator, costs and switching margin                                                                             |
| `cap.table`     | The route reconciler: a routing table, addresses and, on Linux, the policy rules it derives                                                          |
| `cap.segment`   | Segment routing (RFC 8986): the SIDs this node answers for and what it steers                                                                        |
| `cap.crypto`    | The transforms, the replay window and the rekey timers                                                                                               |
| `cap.egress`    | An exit node or a subnet router, translating sources on Linux, and an exit node alone on macOS                                                       |
| `cap.antispoof` | Exemptions from the antispoof filter, which drops forged mesh traffic arriving from other interfaces and runs on Linux wherever `overlay` is written |
| `cap.exit`      | Exit mode: this host's own traffic and its forwarded links out by the mesh's default or `via`'s exit, on Linux, and the host's own on macOS          |

[Routing](routing.md), [segment routing](segment-routing.md),
[exit nodes](exit-nodes.md) and [the antispoof filter](antispoof.md) describe
what the larger blocks do.

## Names

`node` names this node as `organization/name`: the organization and common name
the trust document holds it under. The node's endpoints are its `link.endpoints`
entries, so `node` written as an endpoint is refused.

The organization and common name each take 1 to 64 characters. An endpoint
serial takes 1 to 64 PrintableString characters. Values outside these bounds are
refused when the configuration loads. The same bounds apply to the
[trust document](trust.md#node).

A `dial.to` entry names a peer the same way. `organization/name:serial` names 1
endpoint of a peer and dials that endpoint alone. A node name dials the first
endpoint of the node in a matching address family that carries an address and
resolves.

Every name is written in full. An organization has 1 level. These are refused:

- An entry without an organization.
- A table of `org` and `name` in place of the string.
- An entry written twice.

A byte outside letters, digits, `-`, `.`, `_` and `~` is written as `%` and 2
uppercase hex digits. The organization `example org` is written `example%20org`,
and no other spelling is taken.

The control socket, the command line, the logs and the events name nodes and
endpoints in the same form. A session is named by the peer's endpoint, `@` and
the serial of this node's own endpoint, such as `example/gateway:0@0`.

## The tun device

`link.tun` names the device the mesh runs on. The name the device actually got,
such as `utun6`, is the one RANet3 logs at startup, shows in `ranet3 status` and
gives the route reconciler.

On Linux:

- The default is `ranet3`. The daemon always creates it and never attaches to an
  existing one. It refuses to start, naming the device, when a device called
  `ranet3` exists.
- Any other name is attached to when the device exists, and created when it does
  not. A device systemd-networkd made with `MultiQueue=yes` works.
- The daemon opens 1 queue per CPU it may use, up to 256. Every device RANet3
  creates is multiqueue.
- Under a name other than `ranet3`, a second instance opens queues on the first
  instance's device. Give each instance a `link.tun` of its own.
- A single-queue tun made by another tool is attached only when the daemon opens
  1 queue. A second instance on it is refused with `EBUSY`.

On macOS:

- The default takes the next free `utun`.
- `utunN` takes unit N.
- Any other name is refused when the daemon starts. The file still loads, so 1
  file can serve a Linux node and a Mac.

## Packet size

`link.mtu` is the largest packet a session carries inside ESP, 1400 bytes by
default. A 1500 byte path carries that over IPv4 and IPv6.
[Path MTU](path-mtu.md) describes how each session finds what its path carries,
and what happens to a packet that does not fit.

## Where each capability is defined

Each capability is a type in the package that implements it, and validates
itself there:

- `cap.table` is `internal/kernel`'s `Table`.
- `cap.segment` is `srv6`'s `Segments`.
- `cap.route` and `cap.babel` are `internal/babel`'s `Routes` and `Config`.
- `cap.crypto` is `ike`'s `Crypto`.
- `cap.egress` is `internal/egress`'s `Egress`.
- `cap.antispoof` is `internal/egress`'s `Antispoof`, and with `overlay` it
  makes `Border`.
- `cap.exit` is `internal/kernel`'s `ExitMode`.

`internal/config` holds the node's own keys and the checks that span 2
capabilities, such as a SID that is also an address the reconciler assigns. The
scalar spellings (duration, prefix, address, table and announcement) live in
`schema`. Both parsers read them the same way.

## Keep secrets out of version control

The trust document and the private key identify and authenticate a real node.
Never commit real copies of either, the authority's private key or
`trust.store`. A signed snapshot contains public membership, including endpoint
addresses, which may also be sensitive. The repository ignores root-level `.pem`
files and files named `trust.cose`, not every copied key or snapshot path. Only
synthetic fixtures are committed.
