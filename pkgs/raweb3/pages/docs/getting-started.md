---
# SPDX-FileCopyrightText: 2026 Nick Cao
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: MIT AND CC-BY-4.0
title: "Getting started"
description: "Building the binary, the binary cache and prerequisites for running a node."
created: 2026-08-17
updated: 2026-12-03
order: 20
---

[Quick start](quick-start.md) joins 2 NixOS hosts into one mesh, from their keys
to a session between them. This page builds the binary and lists the startup
prerequisites.

## Building

```sh
cd pkgs/ranet3 && go build -o ranet3 ./cmd/ranet3
```

Requires Go 1.27.3 or later.

On Linux the daemon needs `CAP_NET_ADMIN` to create the tun and to write routes.
A `link.port` below 1024 also needs `CAP_NET_BIND_SERVICE`. Root has both. On
macOS, creating a utun and writing routes need root.

A binary run with these capabilities instead of root also needs a state
directory it can write. The daemon refuses to start when it cannot create or
read that directory. It is `/var/lib/ranet3` on Linux and `/var/db/ranet3` on
macOS, unless `--state-dir` names another. Failure to bind the literal default
control socket path warns but does not itself stop startup. The
[control socket binding rules](control-socket.md#who-owns-the-path) describe
explicit paths and what happens when another daemon owns the default path.

## Binary cache

- Cache: <https://cache.ysun.co>
- Key: `cache.ysun.co-1:WxPYwT5g3kt9XhUhHPpNLZKI9HIOsVVAuqSHpok8Qt4=`

## Running

Before the first start, write the configuration and place the node's private key
and signed trust snapshot it names. Configure the public authority that signed
the snapshot. An unsigned membership file or an empty authority list cannot
start the daemon. [Trust order](trust.md#order-and-refusals) states the startup
refusals. The [signed trust commands](cli.md#signed-trust-commands) name the
local-file interfaces and [configuration](configuration.md) describes the
settings. For 2 new nodes,
[a document for 2 nodes](trust.md#a-document-for-2-nodes) describes the keys,
initial snapshot and authority to configure before starting.

`--config` defaults to `/etc/ranet3/config.toml`.
[`examples/config.toml`](https://github.com/ranet3/ranet3/blob/master/pkgs/ranet3/examples/config.toml)
is an annotated configuration with the same schema in
[YAML](https://github.com/ranet3/ranet3/blob/master/pkgs/ranet3/examples/config.yaml)
and
[JSON](https://github.com/ranet3/ranet3/blob/master/pkgs/ranet3/examples/config.json).

A node that other nodes dial takes their IKE and ESP on UDP `link.port`, so a
firewall on the host has to let that port in.

On startup the daemon logs the tun's name. The device is `ranet3` on Linux
unless `link.tun` names another. Without `cap.table`, the host must assign
addresses and routes outside the daemon. With `cap.table`, it assigns the
configured addresses and reconciles routes. The line then names where the node
reconciles, such as `table 200 protocol 155` on Linux. The
[configuration reference](configuration-reference.md) gives the capability's
inputs. [Routing](routing.md) gives the host-facing effects.

For example, assign and announce the node's address:

```toml
overlay = ["203.0.113.0/24"]

[cap.table]
addresses = ["203.0.113.10/32"]

[cap.route]
announce = ["203.0.113.10/32"]
```

`cap.route.announce` puts the address into the mesh. An address `cap.table`
assigns, or one added outside the daemon, is not announced, and the other nodes
route only to the prefixes a node announces, as
[what a node announces](routing.md#what-a-node-announces) gives. A session alone
therefore carries nothing to this node's address. A site's prefix, such as a LAN
behind the node, goes in `announce` as well, as
[a site behind each node](sites.md) walks through.

`daemon` is the node. Most other subcommands speak to a running daemon over its
control socket, and they ship in the same binary. Most of them ask a question,
while `disable`, `enable`, `redial`, `rekey`, `reload`, `down` and `up` act on
one. `version` without `--daemon`, `licenses`, `completion`, `debug buildinfo`
and `help` run without a daemon. See [Control socket](control-socket.md) and
[command line](cli.md).

`ranet3 completion bash`, `ranet3 completion zsh` or `ranet3 completion fish`
writes that shell's completion script, as
[command line](cli.md#shell-completion) describes. The Nix package does not
install one.
