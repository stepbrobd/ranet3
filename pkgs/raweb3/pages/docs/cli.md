---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Command line"
description: "Every RANet3 command and flag, the signals the daemon takes and the exit status of each command."
created: 2026-10-16
updated: 2026-12-06
order: 75
---

The RANet3 executable is `ranet3`. Its `daemon` subcommand runs the node.

Most other commands ask a running node through its
[control socket](control-socket.md), and fail when no daemon answers there.

These commands run without a daemon:

- `ranet3 daemon`
- `ranet3 version` without `--daemon`, and `ranet3 --version`
- `ranet3 licenses`
- `ranet3 completion`
- `ranet3 help`
- `ranet3 debug buildinfo`
- `ranet3 key generate`
- `ranet3 trust show`, `verify`, `init`, `sign` and `reset`

Every command takes `-h` or `--help`. A word that names no command is refused,
with the commands spelled within 2 edits of it.

## Running the node

The `ranet3 daemon` command runs the node (`Run the ranet3 node`). It takes no
arguments.

| Flag                    | Default                                               | Sets                                                                                                                                                                                |
| ----------------------- | ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-c`, `--config`        | `/etc/ranet3/config.toml`                             | The configuration file. The extension picks the format: `.toml`, `.yaml`, `.yml` or `.json`.                                                                                        |
| `--control`             | `/var/run/ranet3/control.sock`                        | The control socket to serve. `""` serves none.                                                                                                                                      |
| `--state-dir`           | `/var/lib/ranet3` on Linux, `/var/db/ranet3` on macOS | The directory for the flag `ranet3 down` leaves, and for the Babel router id and seqno limit in `babel.json`. The daemon makes it at mode 0700 when it is missing. `""` is refused. |
| `--log-level`           | `info`                                                | The least severe level the log keeps: `debug`, `info`, `warn` or `error`.                                                                                                           |
| `--metrics`             | `""`                                                  | An address to serve `/metrics` on, such as `127.0.0.1:9669`. Empty serves none.                                                                                                     |
| `--pprof`               | `""`                                                  | An address to serve pprof on, such as `127.0.0.1:6060`. Empty serves none.                                                                                                          |
| `--contention-profiles` | `false`                                               | Records mutex and blocking profiles while pprof is served. This costs a lot of overhead.                                                                                            |

[Who may use it](control-socket.md#who-may-use-it) says who runs the commands
that ask the daemon.

The daemon logs to standard error, each line behind its syslog priority where
standard error is the journal, as [the journal](service.md#the-journal)
describes. A CPU profile is at `/debug/pprof/profile` on the pprof address, and
this opens one as a flame graph:

```sh
go tool pprof -http=:8081 'http://127.0.0.1:6060/debug/pprof/profile?seconds=30'
```

[Control socket](control-socket.md) describes the socket and its paths.
[Metrics](metrics.md) lists the series.

### Signals

The daemon takes each of these from the moment it starts building, just after it
has parsed its command line, so from then on none ends it by its default action.
Once it has read the file and bound the control socket, it waits for the key and
the trust document the file names to exist, as
[restarts and the network](service.md#restarts-and-the-network) describes. It
builds every part it can refuse before it runs any of them: the file, the
control, pprof and metrics listeners, the tun, the state directory, the
antispoof filter, the exit and the route reconciler. The tun, the node's
sockets, the network watch and the parts' monitors start their own workers as
they are built, and the antispoof filter writes its rules, but nothing dials,
and nothing but the wait answers on the socket, before the build ends. A refusal
undoes what it built, stopping and waiting for each of those workers, and
exits 1. The page of each writer gives what a refusal leaves of it:
[the antispoof filter's](antispoof.md#where-it-runs),
[the kill switch's](routing.md#the-kill-switch-on-linux), on macOS
[its rejects'](routing.md#the-kill-switch-on-macos), and
[the egress translator's](coexistence.md#the-packet-filter).

| Signal              | Effect                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `SIGHUP`            | Reloads the file `--config` names and the trust document it names. A reload that fails goes to the log as a warning, as [reloading](reloading.md#asking-for-a-reload) gives it. One that comes while the daemon starts is applied once the node dials, and one that comes once it has begun to stop applies nothing, at most logging the refusal. See [reloading](reloading.md).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `SIGINT`, `SIGTERM` | Starts a clean shutdown. The daemon closes every session with a Delete, withdraws the routes, rules and addresses it installed and [the kill switch's](routing.md#the-kill-switch-on-linux) chains, or on macOS [its rejects](routing.md#the-kill-switch-on-macos), withdraws the egress chains or, where the tun outlives the mesh or whether it does cannot be read, leaves a stopped exit's rules in their place, as [down and up](exit-nodes.md#reloads-down-and-up) gives, waits for every dialer, and then withdraws [the antispoof filter](antispoof.md#where-it-runs). On Linux with `cap.table` it first adds the down set that [the overlay while a node is down](routing.md#the-overlay-while-a-node-is-down) gives and leaves it, unless `ranet3 disable reconciler` stopped the reconciler. A second signal exits at once with status 1, while the daemon builds or undoes its parts too, and leaves what the undo had not reached for the next start to take over, among it the chains the start made, an up exit's running chains, which down and up gives, and the control socket's file. One that comes while the start waits for the key or the trust document ends that wait and closes the control socket, which with the file is all the start built before it. One that comes while the daemon builds its parts undoes what it built, as a refusal does. One that comes while the start waits for the reconciler's first pass ends that wait and stops as above. In each case nothing is dialed, and the status is 0 unless the build refuses, or the undo or the stop fails, which exits 1. |
| `SIGUSR1`           | Writes the mesh route table to the log. One that comes while the daemon starts is written once the node dials.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |

## Reading state

| Command           | Help                                      | Flags                           |
| ----------------- | ----------------------------------------- | ------------------------------- |
| `status`          | Show state of this node                   | `--control`, `--json`, `--long` |
| `neighbors`       | Show Babel neighbors and link costs       | `--control`, `--json`           |
| `routes`          | Show the Babel route table                | `--control`, `--json`           |
| `sessions`        | Show IKE sessions                         | `--control`, `--json`           |
| `peers`           | Show peers and their connection state     | `--control`, `--json`           |
| `whois <address>` | Show the prefix and peer that reach an IP | `--control`, `--json`           |
| `ip`              | Show mesh IP addresses                    | `--control`, `--json`           |
| `exit list`       | List exit nodes and the one in use        | `--control`, `--json`           |
| `bugreport`       | Print node state for a bug report         | `--control`                     |
| `metrics`         | Print metrics in Prometheus format        | `--control`                     |
| `version`         | `Print ranet3 version`                    | `--daemon`, `--control`         |

`--control` names the socket to read, `/var/run/ranet3/control.sock` by default.
`--json` prints JSON instead of the table. `status --long` keeps the same
structured observation and prints the last kernel pass's location, age, owed and
skipped details, Darwin cover and holds, taken lookups, exit and fallback,
`cap.exit.via` steered and unrouted counts and the
[sourced answer](routing.md#sourced-routing-on-linux). The short `Kernel` row
prints `off`, `ready` or `not ready` and four fixed counts, including zero. The
`Kernel:` note below the table identifies an abnormal state. JSON keeps the
fields under `kernel`.

- `status` names on its `Role` line the `initiator`, `responder`, `full_mesh`
  and `no_transit` of
  [the status answer](control-socket.md#requests-and-answers).
- `status` shows the counters of the [forwarding decision](routing.md#transit)
  on its `Transit` line: the packets sessions delivered that went on to a peer
  or to the tun, those and the reads off the tun it dropped, and an egress
  segment's inner packets to a multicast destination or the limited broadcast
  that its allow list let through, but a Not-ECT one that arrived under an outer
  CE, with each reason above 0, and the ICMP errors answered, unanswered, or due
  and not sent (`unsent`), as [transit counters](metrics.md#transit-counters)
  gives, each above 0. `--json` carries them under `transit`.
- `status` names on its `ESP` line the ESP packets in, those their sessions
  dropped and the datagrams refused, and, each above 0, the datagrams dropped
  because their session's receive queue was full or held all its receive
  buffers, the packets marked CE and those of an unused ECN combination.
  `--json` carries them under `esp`, as [metrics](metrics.md#series) counts
  them.
- `peers` reports `trust` as the source of generated peers from the held
  snapshot. A keyless node does not generate a dial target.
- `status` on a node with `cap.egress` names, on its `Egress` line, the families
  the exit is [ready](exit-nodes.md#readiness) for and, for a family that is
  not, the reason, such as on Linux
  `the lookup of 198.51.100.128 for 198.51.100.0/24 from 192.0.2.1 arriving on ranet3 failed: no route to host, with net.ipv4.conf.ranet3.forwarding at 0`.
  On Linux a lookup the exit had no address to make says so, as
  `lookup skipped, the mesh routes no other node's ipv6 prefix inside overlay`.
  `--json` carries them under `egress`, in `ready`, `unready` and `skipped`. On
  macOS that line names the userspace exit, with its flows and buffers on the 2
  lines under it, as [exit nodes](exit-nodes.md#watching-it) shows.
- `status --long` on a node with `cap.exit` names the links the last pass
  forwarded, each link a `forward` entry matched and left out with its reason,
  any unaddressed family, the kill switch state and its drops if read, the LAN
  networks left out, unresolved endpoints and out-of-LAN resolvers. Under
  `cap.exit.via` it names the path, outer source, state, installed steered
  defaults and the path's own steered and unrouted counts. JSON retains these
  fields under `kernel.exit` and `kernel.exit_path`.
- `down` withdraws [the kill switch's](routing.md#the-kill-switch-on-linux)
  rules and chains, or on macOS
  [its rejects](routing.md#the-kill-switch-on-macos), with the rest of the
  reconciler's, as a clean stop does, and `up` writes them again. On Linux
  `down` and a clean stop leave the down set of
  [the overlay while a node is down](routing.md#the-overlay-while-a-node-is-down),
  which the fixed `Kernel` row of `status` counts as refused while down, unless
  `ranet3 disable reconciler` stopped the reconciler before them. That verb
  withdraws the down set.
- `debug netmon` lists each family's links outside the mesh with their addresses
  and point-to-point far ends, as [moving hosts](platforms.md#moving-hosts)
  gives them, the links [exit mode](routing.md#exit-mode-on-linux) derives its
  rules from on Linux.
- `sessions` names the transforms of each IKE SA and of its Child SA by their
  `cap.crypto` names. A Child SA the peer's creation or rekey keyed with key
  exchanges of its own has their kex entry after its cipher, such as
  `aes256gcm/x25519+mlkem768`, until this node's own rekey of it, which runs
  none. Its Fragments column is `no` where the 2 ends did not both say they
  support the IKE fragmentation of RFC 7383, and otherwise the path's threshold,
  the largest IP datagram this node cuts a new IKE message to fit. Its Invalid
  SPI column counts the `INVALID_SPI` notifies the session sent its peer about
  ESP on an SPI this node does not hold, as
  [protocol deviations](design/protocol-deviations.md#errors-outside-an-exchange)
  describes. Its End column is the `role` of
  [the session answer](control-socket.md#requests-and-answers).
- `whois` takes 1 address. It prints the longest prefix that covers the address,
  then the shorter ones it falls back to.
- `ip` prints the `mesh_addresses` of
  [the status answer](control-socket.md#requests-and-answers), 1 address per
  line.
- `exit` on its own prints its help.
- `bugreport` prints 1 JSON object of every read, and names any read that
  failed.
- `version` prints the version of the binary. With `--daemon` it prints the
  version of the running node.

[Reading a node](control-socket.md#reading-a-node) shows the output of each.

## Signed trust commands

These commands use local files, not the control socket. The daemon verifies
files of the same signed format at startup and reload, as
[signed documents and running nodes](trust.md#signed-documents-and-running-nodes)
describes. [Trust order](trust.md#order-and-refusals) describes what the daemon
takes.

| Command                      | Help                                               | Flags                                                                                             |
| ---------------------------- | -------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `key generate`               | Generate an authority key                          | `--type`, `--out`                                                                                 |
| `trust show <signed file>`   | Show a verified trust document                     | `--authority`, `--config`, `--mesh`                                                               |
| `trust verify <signed file>` | Verify a signed trust document                     | `--authority`, `--config`                                                                         |
| `trust init <document.json>` | Sign a new mesh trust document                     | `--mesh`, `--admin-dir`, `--type`, `--key`, `--authority`, `--backup`, `--out-dir`, `--out`       |
| `trust sign <document.json>` | Sign a successor trust document                    | `--mesh`, `--admin-dir`, `--previous`, `--key`, `--backup`, `--out`, `--burn-through`, `--config` |
| `trust reset`                | Replace the stopped daemon's stored trust snapshot | `--digest`, `--config`, `--state-dir`                                                             |

- `key generate` requires `--type` (`ed25519`, `p256` or `p384`) and `--out`. It
  writes a new PKCS8 PEM private key at mode 0600 without replacing a file, then
  prints its public key as padded base64 DER SubjectPublicKeyInfo to standard
  output.
- `trust show` and `trust verify` each take exactly 1 signed file and require
  `--authority` or `--config`. `--authority` takes a padded base64 DER
  SubjectPublicKeyInfo and may be repeated. `--config` loads its authority list.
  When both flags are given, the explicit keys select verification, but the
  configuration is still loaded and checked.
- `trust show` prints canonical document JSON to standard output and the
  verified height, previous digest (or `none`), payload digest, signature
  algorithm and signing-key fingerprint to standard error. Only
  `trust show --mesh` prints the mesh identifier, after verification.
  `trust verify` prints verified facts to standard error, without the document
  or a `--mesh` flag. Neither prints an unverified payload.
- `trust init <document.json>` and `trust sign <document.json>` require
  `--mesh`, the name of the mesh's [admin state](trust.md#admin-state) under
  `--admin-dir`, which defaults to `$XDG_STATE_HOME/ranet3/trust` or else
  `~/.local/state/ranet3/trust`. A name is 1 to 64 lowercase letters, digits,
  `.`, `_` or `-`, starting with a letter or digit. An admin state under the
  daemon's default `--state-dir` is refused.
- `trust init` requires `--backup`, an existing directory for the second
  publisher copy, and exactly one of `--type` (`ed25519`, `p256` or `p384`),
  which generates a signer kept in the admin state, or `--key`, an existing
  authority private key that stays outside it. Each `--authority`, a padded
  base64 DER SubjectPublicKeyInfo, authorizes another signer of the mesh. It
  creates the admin state and a UUIDv7 mesh identifier, signs height 1 and
  writes it to `--out` or else `<height>.cose` in `--out-dir`, by default
  `<admin state>/snapshots`. It records the backup and output directory, prints
  the signer's public key for `auth.authority` to standard output and a backup
  and recovery notice after the verified facts on standard error. On an existing
  admin state it only delivers the recorded first snapshot again for an
  identical request.
- `trust sign` requires `--previous`, the expected parent, which must verify
  under an authority of the admin state and match its durable head. It signs
  with the admin state's signer, or with `--key` when its public half is one of
  the mesh's authorities. `--backup` names the second copy for one call in place
  of the recorded one, and `--out` a signed file in place of the recorded output
  directory. `--config` names a node configuration and refuses a signer its
  `auth.authority` does not list.
- Both compare the authored bytes against the canonical render and self-verify
  the signed output. [Publisher state](trust.md#publisher-state) specifies
  durable issuance, identical retries, `--burn-through` and recovery. Neither
  command has a force or overwrite flag.
- `trust reset` takes no arguments. `--digest` is a required 64-character
  lowercase SHA-256 payload digest. `--config` defaults to
  `/etc/ranet3/config.toml` and `--state-dir` to `/var/lib/ranet3` on Linux or
  `/var/db/ranet3` on macOS. It does not discover a daemon's overridden flags.
  It targets only a stopped daemon's selected store and does not contact or stop
  one. Its success has empty stdout and a path-bearing
  `reset done: config <selected file>, store <state dir>/trust.store` diagnostic
  on stderr. Refusals and persistence failures use the path-bearing grammar in
  [trust order](trust.md#order-and-refusals).

## Acting on the node

| Command                                     | Help                                 | Flags                          |
| ------------------------------------------- | ------------------------------------ | ------------------------------ |
| `disable <reconciler\|steering\|responder>` | Disable a subsystem                  | `--control`, `--json`          |
| `enable <reconciler\|steering\|responder>`  | Enable a subsystem                   | `--control`, `--json`          |
| `redial [peer]`                             | Reconnect to a peer now              | `--all`, `--control`, `--json` |
| `rekey [peer]`                              | Rekey sessions now                   | `--all`, `--control`, `--json` |
| `reload`                                    | Reload the config and trust document | `--control`, `--json`          |
| `down`                                      | Take this node off the mesh          | `--control`, `--json`          |
| `up`                                        | Put this node back on the mesh       | `--control`, `--json`          |

`redial`, `rekey` and `debug probe` take 1 peer, or `--all` and no peer. The
command refuses a peer given together with `--all`, and a call with neither,
before it asks the daemon. [Naming a peer](control-socket.md#naming-a-peer)
lists the names a peer takes.

[Acting on a running node](control-socket.md#acting-on-a-running-node) describes
each verb.
[Taking a node off the mesh](control-socket.md#taking-a-node-off-the-mesh)
describes `down` and `up`, and [reloading](reloading.md) describes `reload`.

## Debug

Most commands under `ranet3 debug` look inside a running node. They are not a
stable interface. A command, its output and the events it reports may change in
any revision. `--control` and `--json` on `debug` apply to every command under
it. [Debugging](development/debug.md) describes each command and the events.

| Command                                | Help                                                                   | Flags                                                                                                                 |
| -------------------------------------- | ---------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `debug socket [METHOD] PATH [BODY\|-]` | Send a raw control socket request                                      | `--timeout` (10 seconds)                                                                                              |
| `debug buildinfo`                      | Print Go build information                                             | none                                                                                                                  |
| `debug events`                         | Show node events                                                       | `-f`, `--follow`, `--for` (30 seconds), `--kind`, `--since`, `--peer`                                                 |
| `debug wait <kind>`                    | Wait for a node event                                                  | `--attr key=value`, `--past` (0), `--timeout` (10 seconds), `--peer`                                                  |
| `debug netmon`                         | Show the host network the node watches                                 | none                                                                                                                  |
| `debug pmtu [peer]`                    | Show each session's path MTU                                           | none                                                                                                                  |
| `debug sender [peer]`                  | Show each session's sender                                             | none                                                                                                                  |
| `debug probe [peer]`                   | Probe sessions now                                                     | `--all`                                                                                                               |
| `debug rules`                          | Show the host's policy rules, the antispoof filter and the kill switch | none                                                                                                                  |
| `debug route <src> <dst>`              | Show where a packet goes                                               | `--iif`, `--peer`                                                                                                     |
| `debug egress`                         | Show the exit's state and readiness                                    | none                                                                                                                  |
| `debug segments`                       | Show local segments and steering                                       | none                                                                                                                  |
| `debug runtime`                        | Show daemon runtime state                                              | none                                                                                                                  |
| `debug trust`                          | Show the held verified trust snapshot and last refusal                 | none                                                                                                                  |
| `debug updown`                         | Show whether the node is on the mesh                                   | none                                                                                                                  |
| `debug trace`                          | Show each packet's forwarding decision                                 | `--src`, `--dst`, `--proto`, `--decision`, `--peer`, `--rate` (1000), `--payload` (0), `--pcap`, `--for` (30 seconds) |

- `debug socket` sends GET, or POST when a body follows the path. A body of `-`
  is read from standard input. The answer goes to standard output and its status
  line to standard error.
- `debug buildinfo` prints the build of this binary. `debug runtime` prints the
  build of the running node.
- `debug events` prints the recorded events and exits. With `--follow` it prints
  new events until `--for` has passed. `--kind` may be repeated, and a kind also
  selects the kinds under it, so `babel` selects every Babel event. `--since`
  keeps only the events recorded within the given duration.
- `debug wait` prints the first event of the kind and how long after the start
  it came. `--attr` may be repeated, and every attribute must match. `--past`
  also matches an event recorded within the given duration.
- `debug pmtu` shows every session, or the sessions of 1 peer.
- `debug sender` shows the sender of every session, or of the sessions of 1
  peer.
- `debug route` follows this host's own packet from `src` to `dst`, with `--iif`
  one arriving on that link, or with `--peer` one arriving through a session
  from that node, named as `redial` names a peer. An unspecified `src` such as
  `0.0.0.0` is this host's own packet sent with no source. The mesh's tun is
  refused as `--iif`, and `--iif` and `--peer` together are refused. A packet
  from a session meets the segment of this node it is addressed to, or the
  mesh's decision and, where the mesh delivers it to this host, the kernel's
  lookup, whose route ends the walk. Any other meets the kernel's lookup, and
  where the kernel routes it into the tun, a packet of this host with a source,
  or one arriving on a link that the kernel forwards, goes on through the mesh's
  checks of what it reads off the tun.
- `debug trace` prints a line for each packet the forwarding decision handles
  and the filter selects until `--for` has passed. `--src` and `--dst` take a
  prefix or an address and may be repeated, `--proto` a name or a number, and
  `--decision` one of `deliver`, `forward`, `egress`, `answer` and `drop`. A
  line shows the packet's headers and no payload unless `--payload` names how
  many of its bytes to show. `--pcap` writes the records to a pcapng file
  instead, or to stdout for `-`, each packet's bytes as `--payload` asks, which
  `--pcap` needs, with its decision and the rest of its line as the packet's
  comment.

### Duration input

The duration flags of `debug socket` (`--timeout`), `debug events` (`--for` and
`--since`), `debug wait` (`--past` and `--timeout`), and `debug trace`
(`--for`), as well as `since` on `/v0/debug/events`, take
[Go duration syntax](https://pkg.go.dev/time#ParseDuration) with `d` for an
elapsed day of 24 hours. For example, `1d2h` is 26 hours.

## Other commands

| Command                      | Help                                  |
| ---------------------------- | ------------------------------------- |
| `licenses`                   | Print open source license information |
| `completion bash\|zsh\|fish` | Generate shell completion scripts     |
| `help [command]`             | Show help for any command             |
| `--version`                  | `Print ranet3 version`                |

## Exit status

These statuses apply unless a signal the command does not handle ends it, in the
way
[Go's runtime](https://pkg.go.dev/os/signal#hdr-Default_behavior_of_signals_in_Go_programs)
decides for that signal. The daemon handles the signals of
[its table](#running-the-node), and no other command handles any. A write that
fails because a standard-output or standard-error pipe has no reader ends the
command by SIGPIPE, without an error message for that write.

| Command        | Status                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| every command  | 0 on success, or 1 on an error unless listed otherwise below, using standard error for error messages.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `daemon`       | 0 after a clean shutdown, a stop during the start among them. 1 when it refuses to start, a `--pprof` or `--metrics` address it cannot bind among the refusals, when a second signal cuts the shutdown short, when serving pprof, metrics or the control socket or the mesh failed while it ran, when its tun went away under it, when the route reconciler or the antispoof filter could not withdraw what it installed, or when the egress translator could not end as [down and up](exit-nodes.md#reloads-down-and-up) gives, its chains not withdrawn, no write of the stopped rules it leaves in their place seen taken, or those rules not read back as written. A shutdown that leaves those rules as written is clean and warns. A failed pass of any of them does not change the status. |
| `debug socket` | 1 when the answer's status is not 2xx.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `debug wait`   | 0 when the event came and was written. 1 when none came within `--timeout` or its output could not be written. 2 when it could not watch for the event or lost it, or refused an argument or flag.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `rekey`        | 1 when a session did not rekey or the answer could not be written. When the answer is written, it lists each session that did not rekey with the reason.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |

The daemon logs why it exits 1 at the error level, which every `--log-level`
keeps: why it refuses to start, which part failed while it ran, stopped or undid
a start, and a second signal. A flag value it refuses goes to standard error as
plain text instead.

## Shell completion

Each of `ranet3 completion bash`, `ranet3 completion zsh` and
`ranet3 completion fish` writes the script for that shell to standard output.

These complete without a daemon:

- every command and flag
- the subsystems of `disable` and `enable`
- the shells of `completion`
- the values of `--log-level`
- the methods and paths of `debug socket`
- `--decision` and `--proto` of `debug trace`
- a `.pcapng` file for `--pcap` of `debug trace`
- a directory for `--state-dir`
- a `.sock` file for `--control` under `debug`

These ask the daemon at the socket the command line names, or at the default
socket:

- the peer of `redial`, `rekey` and `debug probe`, and `--peer` of `debug route`
  and `debug trace`, from the peers the daemon dials and the nodes it holds a
  session with
- the peer of `debug pmtu` and `debug sender`, from the nodes of its sessions
- the kind of `debug wait`, and `--kind` of `debug events`, from the kinds of
  the recorded events
- `--peer` of `debug events` and `debug wait`, from the peers the recorded
  events name
- `--iif` of `debug route`, from the links of the host the command runs on, the
  mesh's tun the daemon names left out

When the daemon does not answer, completion offers nothing, and a completion
that asks the daemon waits at most 1 second. A completion for `redial`, `rekey`,
`debug probe` or `--peer` of `debug route` or `debug trace` makes 2 reads within
that second.
