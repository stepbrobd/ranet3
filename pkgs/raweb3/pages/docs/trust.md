---
# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: CC-BY-4.0
title: "Trust document and keys"
description: "The document naming who may join the mesh, and the key files nodes authenticate with."
created: 2026-10-16
updated: 2026-12-06
order: 38
---

The trust document names the nodes allowed to join the mesh, their endpoints,
and their Ed25519 public keys. The daemon reads a signed snapshot from
`auth.trust`, verifies its signer against `auth.authority`, and keeps the
snapshot it serves in `trust.store` under `--state-dir`. A handshake succeeds
only when the selected document admits the peer and its signature verifies under
that peer's key. A keyless record cannot authenticate, dial or answer. A node's
private key is separate from the keys that sign snapshots.

## Signed documents and running nodes

The `ranet3 trust init` command creates a mesh's [admin state](#admin-state) and
signs an initial COSE_Sign1 snapshot at height 1 with a new mesh identifier. The
`ranet3 trust sign --previous` command compares an expected signed parent with
the [publisher head](#publisher-state). The authority private key signs each
snapshot. Put its public key, which `trust init` prints, in `auth.authority` on
every node that should accept that signature.
[Signed trust commands](cli.md#signed-trust-commands) gives the flags and file
checks.

An authored document is canonical JSON with a `nodes` array. The signed payload
carries a height, an optional previous payload digest, the document and a mesh
ID. The digest is SHA-256 of the payload, not of the signed file. Signing a
snapshot again at the same height does not create a new height. The mesh ID is a
UUIDv7 created for a first snapshot and copied from a verified parent by
successor signing. It is not a configuration setting. The snapshot has no
expiry.

At startup the daemon checks `trust.store` and the signed file named by
`auth.trust`. A stored verified snapshot outranks an older signed file, even
across a restart. A valid successor can replace the stored snapshot after its
own membership checks and a successful store write. Reload also compares the
candidate to the snapshot in force. Keep `trust.store` with the node's state
directory, not with the authored JSON or the signed file.
[Reloading](reloading.md) describes which sessions a newly selected snapshot
closes.

At startup and reload, the daemon reads one ordered trust load before using the
membership. It verifies the configured file under eligible `auth.authority` keys
before decoding its payload. The signed file is not a `registry.json` reader,
and neither the old unsigned format nor a stored-file migration is accepted. The
first verified snapshot pins the mesh. Later membership must name that mesh. The
accepted snapshot and its verifying signer are stored with the list of
compromised authority keys in `<state dir>/trust.store`. The daemon serves one
published, immutable held snapshot. A refused or equal offered file never
replaces its held document.

The [signed trust commands](cli.md#signed-trust-commands) inspect or produce
files without contacting the daemon. `trust show` and `trust verify`
authenticate the file under the explicitly selected authority source before
reporting facts. Only `trust show` renders the verified document. Signing uses
the [publisher state](#publisher-state) before delivering output bytes.

`auth.revoked` identifies compromised authority keys and recovery heights. The
daemon keeps their record in `trust.store`. `trust reset` targets a stopped
daemon's existing store. It refuses an absent store or one without a stored
signer listed as compromised, verifies the configured signed file under an
eligible authority, checks its local membership and requires the expected digest
before replacing the store. Unlike automatic recovery, this digest-approved
reset can select a different mesh or a lower height than the stored snapshot. It
does not enforce the loader's successor, same-mesh or recovery-height checks. It
retains the store's compromise list and does not contact or stop a running
daemon. It cannot repair a malformed store.

Reset's refusal has empty stdout and this stderr grammar:
`reset refused: config <selected file>, store <state dir>/trust.store: <reason>`.
The reason names a malformed `--digest`, an absent or unreadable configuration
or store, an absent configured file, a configured file that cannot be read or
does not verify (`not verified`), a missing or uncompromised stored signer, a
digest mismatch or
`the configuration refuses the replacement: load step <step>, <diagnostic>`. A
persistence failure uses
`reset failed <stage>: config <selected file>, store <state dir>/trust.store: <reason>`.
The stage is `while writing`, `at the file sync`, `at the rename` or
`at the directory sync`. The first three report `store unchanged`. Directory
sync reports `replacement not durable`, even if the replacement is at the path.
These are command diagnostics, not D24's running-daemon event grammar.

## Admin state

`trust init` and `trust sign` keep a mesh's signing state in its admin state, a
directory on the signing machine named by `--mesh` under `--admin-dir`. The
daemon does not read it. It holds:

- `authority.pub`, the public keys that may sign the mesh, the init signer first
- `authority.key`, the signer `--type` generated, absent when `--key` named a
  signer that stays outside
- `admin.json`, the backup and output directories init recorded
- `publisher`, the first [publisher copy](#publisher-state)
- `snapshots`, the default output directory, unless `--out-dir` named another

Init creates the directory at mode 0700 and its files at mode 0600. Init and
sign refuse an admin state whose path lies under the daemon's default state
directory, by name, and sign refuses an admin state or a stored signer that
group or other can access. Init refuses a name that already holds an admin
state, except for an identical request, which delivers the recorded first
snapshot again. If init stops before it records that snapshot, nothing was
delivered and the admin state stays refused. Remove it and the backup's
`journal` and `head`, then run init again.

`--backup` names the second publisher copy, which must be a different directory
from the first. Init and every signing write the journal and head to both copies
before any output. Two copies on one disk guard against a torn or corrupt write
in one copy, not against losing that disk. Keep the backup on another device to
guard against that, as init's notice says. The admin state records the backup's
path, and `trust sign --backup` names it for one call when the device is mounted
elsewhere. An absent or empty backup stops issuance.

The signer is the mesh's authority private key. A signer that `--type` generated
exists only in `authority.key`, so copy it once to offline storage, as init's
notice says. Neither the admin state nor the backup copies it. With `--key` the
key stays where it is, and each `trust sign` names it with `--key`.
`trust sign --key` accepts a key whose public half the admin state lists and
refuses any other. `trust sign --config` also refuses a signer that a node
configuration's `auth.authority` does not list, since its nodes would refuse the
snapshot. `trust init --authority` lists another signer's public key, whose
private half is kept apart.

What recovery takes depends on what is lost:

- One publisher copy torn or lost: restore it from the other, as
  [publisher state](#publisher-state) gives.
- The signer lost while another listed signer is held: when every node also has
  that signer's key in `auth.authority`, continue with `trust sign --key` and
  that key. Then remove the lost key from `auth.authority`, or move it to
  `auth.revoked` if it may be compromised.
- The signer lost with no other listed signer, or both publisher copies lost:
  the mesh issues no more successors. Create a new mesh with a new signer, put
  its key in each node's `auth.authority` and the old key in `auth.revoked`, and
  run `trust reset` with the new snapshot's digest on each stopped node.

## Publisher state

Each mesh has one logical publisher with recorded approval and custody. Its two
copies are the admin state's `publisher` directory and the recorded backup. Keep
the signing key offline during normal routing, and do not run independent
publishers with copies of that key or of the admin state.

The publisher locks both directories through delivery. Each holds an append-only
`journal` of pending, committed and burned heights, and a recoverable signed
`head`. Both journal appends and both head replacements are synced before any
output is distributed. The journal stores fixed 41-byte records and is bounded
to 256 MiB per copy when read. Preserve the journal and head together.

The `--previous` file is the expected parent, not an arbitrary source of a new
height. For a new issuance, its digest must match the durable head. A different
payload cannot reuse a recorded height. An identical retry of the latest
issuance delivers the exact stored signed bytes. An existing output is accepted
only for that retry when its bytes match. No output file is overwritten.

On restart, only the longer journal is parsed. If it is complete and valid, a
shorter exact-prefix copy is extended and synced. If the longer copy ends in a
partial record, issuance stops with `publisher: incomplete issuance journal`,
even when the other copy is complete. The partial record is not applied, but an
interrupted append can lose a requested burn bound. Stop signing and restore the
torn journal by copying the matching complete journal over it.

Restoring journal integrity does not authorize new issuance, even if the
complete copy ends in a commit. Before any new issuance after restoration, carry
forward and reapply any known burn bound using the command below. Keep issuance
stopped if a required bound cannot be recovered.

A complete pending issuance with matching verified head bytes rolls forward. If
its signed bytes are unavailable but a prior head is recoverable, that head is
retained and the pending height is burned. The next issuance is at least 2 above
the burned height. For an observed fork or other known uncertainty, use
`trust sign --burn-through <bound>` with the expected parent and other required
signing options. Set `<bound>` at least as high as both the journal's highest
recorded height and the highest known uncertain height, including any bound
supplied to an interrupted `--burn-through`. This rule also applies after
restoring journal files. Recovery from a fork at height h starts at h+2 or
higher.

Missing journals, inconsistent evidence, or a head that cannot be recovered from
matching signed bytes stop successor issuance. Restore the preserved journal and
matching verified head, not just a reported digest. If the evidence is
irrecoverable, recover as the last case of [admin state](#admin-state) gives.
The highest height reachable peers report is only a lower bound. A consistent
rollback of both publisher copies cannot be detected locally. Nodes can keep
using last-verified membership while issuance is stopped.

Managed delivery supplies each node's first signed snapshot until enrollment
exists. A shared full-view mesh requires participating organizations' explicit
agreement to mutual inventory visibility. Private inventories need separate
meshes with explicit peering. Peer snapshot transport and enrollment are not
implemented by these file commands.

## Format

The input to `trust init` and `trust sign` is a JSON object with a `nodes` list.
For example, this is a single canonical JSON line:

```text
{"nodes":[{"endpoints":[{"address":"192.0.2.1","family":"ip4","id":"0","port":13000}],"key":"MCowBQYDK2VwAyEAO2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=","name":"example/gateway"}]}
```

The example key is a synthetic node key. An actual node's `auth.key` must match
the public key in its entry. The commands require the input bytes in canonical
member order, with no extra spaces or trailing newline. They sign the document
into a binary COSE_Sign1 file, not another JSON file. `trust show` prints the
verified document as canonical JSON.

This synthetic vector is byte-for-byte the canonical render checked by
`trust.TestDocumentJSON`. The authored bytes are the single line inside the
block, without its fence or a trailing newline. The public key is a test value,
and these endpoints omit `id`, so they have no wire identity.

```text
{"nodes":[{"endpoints":[{"address":"gateway.example.org","family":"ip6","port":13000},{"address":"192.0.2.1","family":"ip4","port":13000}],"key":"MCowBQYDK2VwAyEAO2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=","name":"example/gateway"},{"endpoints":[],"name":"example/my-laptop"}]}
```

### Node

| Field       | Meaning                                                    |
| ----------- | ---------------------------------------------------------- |
| `name`      | The canonical `organization/name` of the node              |
| `key`       | Its Ed25519 public key as padded base64 DER SPKI, optional |
| `endpoints` | The node's endpoints, including ones no peer can dial      |

The top-level object has exactly one member, `nodes`, present even when empty.
Each node has a present `endpoints` array. No key may equal an authority key.

Give each device its own key. For community peers that still authenticate
several nodes under one shared key, put equal `key` values in those nodes'
separate records. Keep the shared key only to maintain those community links,
and only while that peering continues. When it ends, give those nodes distinct
device keys. This is a wire-compatibility deviation, not an organization record
or a flag. A key cannot be shared across organizations. The responder refuses an
initiator claiming its own node even when the key is shared. The `ranet3 status`
output counts every node record whose key appears in more than 1 record. A node
without a key cannot authenticate. A node's full name follows
[configuration](configuration.md#names).

The organization and common name each take 1 to 64 characters. An endpoint
serial takes 1 to 64 PrintableString characters. Values outside these bounds are
refused when the trust document loads.

### Endpoint

| Field     | Meaning                                         |
| --------- | ----------------------------------------------- |
| `id`      | The endpoint's serial within its node, optional |
| `family`  | `ip4` or `ip6`                                  |
| `address` | A literal address or hostname, optional         |
| `port`    | The UDP port peers dial                         |

An endpoint without an `id` has no wire identity. An endpoint with an `id` but
no address can authenticate an incoming connection, but no peer dials it.

An endpoint `id`, when present, has 1 to 64 characters of the PrintableString
set (ASCII letters, digits, space and `'()+,-./:=?`), without leading, trailing
or doubled spaces, unique in its node under ASCII case folding. An endpoint
without an `id` is left out of the dialer and responder's answers. The order of
nodes and endpoints is kept in the signed document. The whole document is
bounded by the [input limits](design/limits.md#configuration-bounds).

- A literal address of another family is refused.
- A hostname is resolved on every dial, filtered to the endpoint's family. On
  Linux and macOS Go's own resolver answers it. On macOS it reads `/etc/hosts`
  and then asks the nameservers `/etc/resolv.conf` lists, and on Linux the hosts
  line of `/etc/nsswitch.conf` sets
  [which of the two it reads and in what order](https://github.com/golang/go/blob/go1.27.3/src/net/conf.go#L351).
  It asks neither an NSS module on Linux nor mDNSResponder or a domain's own
  resolver on macOS, so a name only they answer, a `.local` name among them,
  does not resolve. Its queries are plain DNS on port 53 to the nameservers
  `/etc/resolv.conf` lists
  ([exchange](https://github.com/golang/go/blob/go1.27.3/src/net/dnsclient_unix.go#L169)),
  so an encrypted DNS profile does not apply to them. On macOS its query to a
  nameserver outside `overlay` leaves as
  [limits](design/limits.md#routes-that-carry-the-hosts-own-traffic) gives. On
  Linux its query to a nameserver outside `overlay`, one in a subnet another
  node announces included, carries the underlay's mark where the process may set
  it, so where `cap.table` is written it ends at row L1 or L2 of
  [where a lookup ends](routing.md#where-a-lookup-ends-on-linux) and never waits
  on a session that only the name can dial. A nameserver on the host itself,
  such as systemd-resolved's `127.0.0.53`, takes the query at row L1, and its
  own query upstream carries no mark, so it can wait on such a session. A query
  to a nameserver inside the overlay carries none, whatever zone follows its
  address, and where `cap.table` is written ends as rows L1 to L5 give. A
  link-local nameserver lies outside the overlay, since
  [`overlay`](configuration-reference.md#top-level) refuses a link-local prefix,
  so its query carries the mark where the process may set it.
  [Sharing a host](coexistence.md#the-underlays-mark) describes the mark.
- An endpoint with no address is never dialed. An empty address, or a name
  holding `:`, `/` or a space is refused. A node with no dialable endpoint can
  still dial out and be answered.
- Peers dial the `port` listed here. Keep it equal to the node's own
  `link.port`, which RANet3 does not check.

## What is refused

The authored document is refused when its JSON is not an object with a `nodes`
list, a member is unknown or duplicated, any JSON value is `null`, or a node or
endpoint violates the field rules above. Node names must be canonical and unique
under ASCII case folding. An endpoint's `id` must be a PrintableString and
unique within its node under ASCII case folding. Keys must be canonical padded
base64 DER SPKI for valid Ed25519 points, and ports must be between 1 and 65535.
A literal address must be canonical and match its endpoint's family.

The running daemon also refuses to start without an eligible authority, a
verified snapshot or a local identity the selected snapshot admits. It refuses
an unreadable `trust.store`. A reload refuses a candidate it cannot verify or
apply where the trust order requires it, retaining the serving snapshot.
[Signed documents and running nodes](#signed-documents-and-running-nodes)
describes the stored selection.

## Order and refusals

Every startup and reload uses the same ordered load. The configuration must
parse and name at least one authority key before store access or any tun
construction. A key in both `auth.authority` (K) and `auth.revoked` (E) is
refused before a store read. A present unreadable or unsupported-layout store
refuses a start byte for byte unchanged, before checking whether E would exceed
the stored list's 64-key cap. The store's held snapshot S verifies under its
recorded signer k, not under K. The configured file F verifies under K excluding
the union of the stored compromised-key list L and proposed E. A key of K equal
to a record key in S or authenticated F refuses the configuration. Only a
signature-verified F has its payload decoded. Only a fully verified F
contributes offered height and digest to diagnostics.

The loader checks the rest of the configuration against the snapshot it would
serve. A failing local node, key, endpoint or other membership check refuses the
load, without publishing F. A valid older F leaves S serving while the rest of a
valid reload applies, with a refusal diagnostic. An equal F keeps S, including
its read time, and clears an earlier refusal. A conflicting digest at the same
height, wrong previous digest or verified file of another mesh fails a reload
whole. A foreign-mesh file also refuses a start while leaving S on disk. An
absent or unverified F with a stored S can still allow a start on S with a
warning, but fails a reload. A start refused by these rules has no running
status or debug view.

For D5 (verified same-height conflict) or D6 (wrong-parent successor), the
daemon attempts to keep both signed snapshots and their verifying keys in
`trust.conflict` under its state directory. Other refusals, including D23, do
not write conflict evidence. This is one bounded evidence pair in total, at most
128 MiB plus 32 KiB and 16 bytes. A repeated refusal at the same offered height
keeps the first pair. A refusal at a different height replaces it. The
`trust.evidence` event reports the path and offered height, and
`trust.evidence_failed` adds the persistence error as `reason`. Neither event
changes the refusal or membership. The file contains the full signed inventory
and needs the same access restrictions as `trust.store`.

The compromise list grows only at loads reaching its update step. Its keys are
excluded from F's authority selection even before its write becomes durable. A
compromised stored signer with a nonzero recorded floor can recover under a
verified file of the same mesh at or above the greater of that floor and its
configured height. Otherwise D24 retains S where allowed and reports its floor,
stored height, file-mesh and reset-readiness facts. A verified foreign-mesh
offer at D24 refuses a start and fails reload. An entry expected to outlive a
node's absence has no time-based expiry.

A failed write, rename, directory sync or prepublication apply can leave
membership unchanged and a persistence or apply diagnostic. A failed directory
sync can leave a renamed image not known durable. A later `retable` or
`reborder` failure can leave a durable store image that was never published to
the running node. Neither case promises that the old image remains at the path.
The next start reads the image it finds and applies the ordered rules again. A
reload publishes its route and border changes before publishing a new serving
record, then fences session adoption and sweeps sessions the new document does
not admit. The remainder of [reloading](reloading.md) describes what else a
reload changes. The [residual tradeoffs](design/trust-residual-tradeoffs.md)
include restoration, first pin, persistence and memory limits.

## How a node uses it

At startup and on every reload, a node checks itself against the selected
document:

- The document must name `node` with a key.
- The public half of `auth.key` must match that node's `key`.
- Each `link.endpoints` entry must match an identified endpoint the document
  lists for that node, in the same family.
- Every node and endpoint `auth.aliases` names must be in the document. One it
  lacks refuses the start, and a reload logs it instead.

A configuration entry for `cost.extra`, `auth.aliases` or explicit `dial.to`
naming a keyless node is ignored with a log line at startup and reload. Other
missing peers and endpoints retain their distinct startup refusals and reload
diagnostics.

A reload closes every session whose peer the selected document drops or lists
under a different key, and an in-flight handshake cannot install a session
against the old membership. [Reloading](reloading.md) describes the rest.

`ranet3 status` reports the held snapshot's height and node, organization and
shared-key counts, with separate refusal and persistence facts.

### IDs on the wire

On the wire, each side of a handshake names an endpoint in an ID payload. A
RANet3 node names itself by an X.501 distinguished name of O, CN and
serialNumber (`ID_DER_ASN1_DN`), unless `auth.aliases.local` gives it another ID
toward that peer, and a responder sends back the ID asked for, as below. The
other side reads the endpoint the ID names, looks it up in the document and
verifies the signature with that node's key (RFC 7427 with Ed25519, RFC 8420).
The ID only selects the endpoint, and the key always comes from the document. An
initiator that refuses the responder's ID or signature says so with
`AUTHENTICATION_FAILED` in the exchange that follows, and a RANet3 responder
then ends the session it had opened, or that IKE SA alone where the responder's
own rekey replaced it and kept it past its Delete, as
[Rekeying](design/protocol-deviations.md#rekeying) gives.

An ID names an endpoint when it is:

- a DN of O, CN and serialNumber
- an `ID_KEY_ID` whose octets spell the endpoint as `organization/name:serial`
- an `ID_IPV4_ADDR`, `ID_IPV6_ADDR`, `ID_FQDN`, `ID_RFC822_ADDR` or `ID_KEY_ID`
  that an entry of `auth.aliases.remote` matches, as the
  [configuration reference](configuration-reference.md#authaliases) describes

Any other ID is refused with `AUTHENTICATION_FAILED`: one no entry matches, an
address ID whose length is not that of its family, and an ID of another type. So
is an initiator whose ID names a node and no endpoint, such as a DN without
serialNumber. An address ID is never compared with the address the packet came
from.

An initiator asks for the endpoint it dials in IDr: by its DN where
`auth.aliases.remote` names it by no ID, by the 1 ID that names it, and not at
all where several do, since it cannot know which one the responder holds. It
accepts only an IDr that names the endpoint it dialed.

A responder answers as an endpoint the initiator asked for, or refuses with
`AUTHENTICATION_FAILED`. It never answers as another one.

- An IDr that names an endpoint, by its DN, by a key ID spelling it or through
  this node's own `auth.aliases.remote`, is answered as that endpoint when it is
  one of this node's endpoints of the family the request arrived in, and refused
  otherwise. This holds even where `auth.aliases.local` presents the same ID.
- With no IDr, or one that names no endpoint and holds an ID
  `auth.aliases.local` presents to some peer, the responder answers as its 1
  endpoint of the family the request arrived in.
- Any other IDr is refused.

The responder sends back the ID asked for, a DN in its own encoding. With no IDr
it sends the ID `auth.aliases.local` presents to the initiator, or else its DN.
Each end records which ID named its peer in an `ike.id.resolved` event, as
[debugging](development/debug.md#events) describes.

### Families

A local endpoint dials only remote endpoints of its own family, so a responder
takes a handshake only where the families agree. Once the initiator's signature
verifies, the responder refuses with `AUTHENTICATION_FAILED`:

- an initiator whose ID names an endpoint the document lists in the other family
  than the one the request arrived in
- an IDr naming one of this node's endpoints of the other family
- a request it would answer by family when this node's `link.endpoints` holds
  none or more than 1 entry of that family

A node with 1 IPv4 endpoint therefore refuses a request that reaches it over
IPv6, with or without an IDr. A request from an IPv4-mapped address counts as
IPv4. A node with 2 endpoints in 1 family still answers as either of them a peer
that asks for it in IDr, as a RANet3 peer does unless its `auth.aliases.remote`
names that endpoint by several IDs.

## Key files

`auth.key` is this node's Ed25519 private key in a PKCS8 PEM `PRIVATE KEY`
block. Its public half must match the `key` in this node's document entry.
`auth.authority` holds the public key of a signer of the COSE_Sign1 file, not
the node's private key. Its keys are canonical padded base64 DER
SubjectPublicKeyInfo of type Ed25519, P-256 or P-384, as the
[configuration reference](configuration-reference.md#authority-keys) describes.
[Signed trust commands](cli.md#signed-trust-commands) describes generating an
authority key and signing the initial document and its successor.

OpenSSL writes a node's key and its public half:

```sh
openssl genpkey -algorithm ed25519 -out key.pem
openssl pkey -in key.pem -pubout -outform DER > pub.der
openssl base64 -A -in pub.der
```

The last command prints the padded base64 value for the node's `key` field.

## A document for 2 nodes

The 2 nodes of [a site behind each node](sites.md), `example/alpha` and
`example/bravo`, read 1 signed snapshot that names both. Each host writes its
own key with the commands above. Keep `key.pem` at its `auth.key` path. Replace
each placeholder below with the public key printed on that node's host. Each
endpoint holds that host's address on the network between the nodes and the
`link.port` of [the service example](service.md):

```text
{"nodes":[{"endpoints":[{"address":"192.0.2.1","family":"ip4","id":"0","port":13000}],"key":"<alpha public key>","name":"example/alpha"},{"endpoints":[{"address":"192.0.2.2","family":"ip4","id":"0","port":13000}],"key":"<bravo public key>","name":"example/bravo"}]}
```

Save that single line as `document.json`, without a trailing newline. On a
separate signing system, generate an authority key, distinct from both node
keys, as [signed trust commands](cli.md#signed-trust-commands) describes:

```sh
ranet3 key generate --type ed25519 --out authority.pem > authority.pub
```

Sign the authored document into a new mesh named `example` and verify the
resulting snapshot:

```sh
mkdir backup
ranet3 trust init document.json --mesh example --key authority.pem --backup backup --out trust.cose
ranet3 trust verify trust.cose --authority "$(cat authority.pub)"
```

`key generate` and `--out` refuse an existing file. `authority.pem` stays
outside the [admin state](#admin-state), which records only its public key.
`backup` here shares the signing system's disk, so put it on another device to
guard against losing that disk. Install the same `trust.cose` at both hosts'
`auth.trust` paths and replace the service example's sample `auth.authority`
with the public key in `authority.pub`. Keep the authority private key on the
signing system, not on either node. This initializes a new mesh, not a
replacement for an existing node's `trust.store`.
[Trust order](#order-and-refusals) governs later loads.

To change the membership, edit `document.json` and sign its successor against
the snapshot both hosts hold:

```sh
ranet3 trust sign document.json --mesh example --key authority.pem --previous trust.cose --out trust-2.cose
ranet3 trust verify trust-2.cose --authority "$(cat authority.pub)"
```

## Keep it private

Store both private keys with mode 0600 outside version control, and keep the
admin state, which can hold the signer, on the signing machine. The
[NixOS and nix-darwin modules](service.md) refuse a `settings.auth.key` in the
Nix store. The signed file and `trust.store` contain no private key, but can
expose node names and addresses. The repository's `.gitignore` excludes
`trust.cose` and root-level `.pem` files, not arbitrary copies at other paths.
Do not commit a real signed document or state directory.
