<p align="center">
  <img src="doc/noise-gate.svg" width="96" alt="Noise Gate">
</p>

# Noise Gate Erlang Distribution (WIP) 

[![CI](https://github.com/mmzeeman/noisegate/actions/workflows/ci.yml/badge.svg)](https://github.com/mmzeeman/noisegate/actions/workflows/ci.yml)

Requires Erlang/OTP 28.1+ with OpenSSL 3.5+ (for ML-KEM). Tested on OTP 28 and 29.

Noisegate provides Erlang distribution over a Noise Protocol transport, built on
[herrie](https://github.com/mmzeeman/herrie).

Herrie is an adapted implementation of the Noise Protocol based on aeternity's enoise,
with additional key wrapping to prevent accidental exposure of key material.

## Introduction

Noisegate secures Erlang/OTP distribution. Out of the box, Erlang nodes exchange
all distribution traffic, messages, process signals, RPCs, Mnesia
replication, over an unencrypted TCP connection. Noisegate replaces the
standard `inet_tcp` carrier with the [Noise protocol
framework](https://noiseprotocol.org/), giving the node-to-node channels of
an Erlang cluster end-to-end encryption and mutual authentication.

Each node owns a long-term hybrid key pair (DH + ML-KEM), generated and managed by `noisegate_keys`.
A connection between two nodes starts with a three-flight Noise `hybridIK` handshake,
which exchanges and authenticates both identities: a node
only accepts peers whose public keys appear in its authorized directory, and
private keys never leave their node. The initiator knows the responder's public
key before connecting (looked up from the authorized directory). Flight 1
includes replay protection: a fresh nonce, an encrypted timestamp, and a MAC
(`Mac1`) derived from the responder's public key, all checked before any DH or
KEM operation. After the handshake, every distribution packet is framed and
AEAD-encrypted by `noisegate_protocol`, with optional compression and padding
and automatic rekeying.

Highlights:

- Drop-in carrier: enabled with `-proto_dist noisegate`; ordinary distribution
  features (RPC, `global`, Mnesia, monitors) work unchanged on top of it.
  Epmd is still used for name registration unless you replace it.
- Mutual public-key authentication without certificates or shared secrets.
- Tunable transport policy: chunk size, padding, compression, rekey
  intervals, and packet limits are all per-node settings.
- Automatic rekeying of the send key after a configured number of frames,
  bytes, or milliseconds.
- A benchmark harness, `tools/noisegate_bench`, that measures noisegate against
  plain `inet_tcp` and `inet_tls` for latency, throughput, and concurrent mailbox traffic.

## Why hybrid-only key types?

Noisegate 2.0 uses only hybrid DH + ML-KEM key types. The classic
curve-only key types (`448`, `P384`) and the classic Noise `IK` pattern have
been removed. This is a deliberate decision driven by recent developments in
post-quantum cryptography:

- **ML-KEM is now standardized.** ML-KEM (FIPS 203) was finalized by NIST in
  August 2024. OTP 28.1+ exposes it through `crypto` when linked against
  OpenSSL 3.5+. Relying on curve-only DH means deploying a new cryptographic
  system that is already known to be vulnerable to cryptographically
  relevant quantum computers.
- **Harvest-now, decrypt-later.** An adversary can record encrypted
  distribution traffic today and decrypt it once a sufficiently large quantum
  computer exists. Hybrid key types combine a classical DH operation with an
  ML-KEM encapsulation, so the session key is secure as long as either the
  classical DH or the post-quantum KEM holds. Removing curve-only types
  ensures every connection gets post-quantum protection.
- **Simpler security boundary.** Maintaining both classic and hybrid key types
  doubles the protocol surface: two handshake patterns (`IK` and `hybridIK`),
  two sets of suites, and migration concerns. A hybrid-only design has a
  single pattern (`hybridIK`) and a single set of six suites, which reduces
  the attack surface and the operational complexity.
- **No backward compatibility needed.** Noisegate 2.0 is unreleased. There are
  no existing deployments to migrate, so removing the classic key types does
  not break anyone. The wire version stays 2 and the prologue labels
  (`noisegate/2`) are unchanged, but the suite set is entirely new.

The three supported hybrid key types are:

| Key type | DH component | KEM component | Token |
|---|---|---|---|
| `{hybrid, dh25519, mlkem768}` (default) | X25519 | ML-KEM-768 | `25519+MLKEM768` |
| `{hybrid, dh448, mlkem1024}` | X448 | ML-KEM-1024 | `448+MLKEM1024` |
| `{hybrid, dhp384, mlkem1024}` | NIST P-384 | ML-KEM-1024 | `P384+MLKEM1024` |

All require OTP 28.1+ with OpenSSL 3.5+ for ML-KEM. At startup, noisegate
checks that both `mlkem768` and `mlkem1024` are available and fails with a
readable error otherwise.

## Speed

Encrypting Erlang distribution normally comes at a significant price. The built-in TLS 
distribution roughly doubles small-message latency and cuts bulk throughput by more 
than half. Noisegate stays well within these bounds and, for bulk traffic, improves
on them. On a personal laptop, small request-reply round-trips complete in well under
a tenth of a millisecond, indistinguishable from TLS, while megabyte-sized messages
move at over 1,800 MiB/s with the `aesgcm_sha256_25519_mlkem768` suite and 64 KiB chunks,
nearly twice as fast as `inet_tls`. These numbers were measured with the hybrid
suites on OTP 28.1+ with OpenSSL 3.5+; re-run `tools/noisegate_bench` for current
figures on your own hardware. AES-GCM is usually accelerated by the CPU itself, an
advantage ChaCha20-Poly1305 does not have. Even so, the ChaCha20-Poly1305/BLAKE2s
suite keeps pace with TLS. Both are fast enough to saturate a typical network
connection many times over, so in practice the network, not the encryption, is the
bottleneck. These numbers came from a single personal laptop, measured over loopback,
so they capture pure protocol and crypto overhead. The encryption is simply not
something you will notice.

## Setup: four nodes on four machines (alice, bob, carol, dave)

A walkthrough for a small cluster of four machines in the `example.com`
domain, one node per machine, using the `noisegate_guests` helper for all
key and authorization management:
   Machine | Node name |
 |---|---|
 | alice.example.com | `alice@alice.example.com` |
 | bob.example.com | `bob@bob.example.com` |
 | carol.example.com | `carol@carol.example.com` |
 | dave.example.com | `dave@dave.example.com` |

The host part of a node name is resolved and looked up through epmd, so
each machine's name must resolve (DNS or `/etc/hosts`). The walkthrough
builds a full mesh, but authorization is per node, so any subset of
peer authorizations works too.

`noisegate_guests` only edits the files that `noisegate_keys` reads at
handshake time; it never talks to a running node, and private keys never
leave their machine.

### 1. Install

Build once and copy the compiled libraries and the helper to each
machine:

    rebar3 compile
    rsync -a _build/default/lib/ alice.example.com:/opt/noisegate/lib/
    rsync -a tools/noisegate_guests alice.example.com:/usr/local/bin/

Repeat for bob, carol and dave. The escript includes the herrie beams; it
still needs the noisegate beams on its code path; `ERL_LIBS=/opt/noisegate/lib`
covers that.

### 2. Create the identity (on each machine)

    noisegate_guests init --node alice@alice.example.com \
        --dir /var/lib/noisegate/alice

This creates the key directory and the identity key (`id_noise`, mode 600;
the directory mode 700) plus a copy of this node's own authorized line as
`<KeyType>_<Name>.pub` (mode 644), and prints the authorized line and the
fingerprint:

    noisegate-25519+MLKEM768 <base64 public key> alice@alice.example.com
    # fingerprint SHA256:...

The identity key is a `25519+MLKEM768` hybrid key by default; `--key-type TYPE`
generates keys for other key types (`448+MLKEM1024`, `P384+MLKEM1024`). Hybrid
key types combine a DH key with an ML-KEM key and need OTP 28.1+ with
OpenSSL 3.5+. Without `--dir` the tool uses `$NOISEGATE_DIR`, then the user
config directory. Repeat on bob, carol and dave with their own names and
directories. Use `--no-generate` to create only the directories. To authorize
a node on another machine, copy its `<token>_<Name>.pub` file into the
authorized directory, or pass its printed authorized line to `add`.

### 3. Exchange and install the public lines

A node accepts a connection only when the peer's announced name and
public key match an entry in its authorized directories (or in its
static `authorized_keys`, see [Configuration file](#configuration-file)).
For the full mesh, every node needs the other three lines. Since `add`
accepts the exact output of `show --self` on stdin, a peer's line can be
pulled straight over ssh:

    ssh bob.example.com \
        noisegate_guests show --self --node bob@bob.example.com \
            --dir /var/lib/noisegate/bob \
    | noisegate_guests add - --dir /var/lib/noisegate/alice

Lines starting with `#` are ignored, so the tool's output can be piped
as is. On alice, repeat for carol and dave, then on every other machine
for its three peers:
 | On machine | authorized lines from |
 |---|---|
 | alice.example.com | bob, carol, dave |
 | bob.example.com | alice, carol, dave |
 | carol.example.com | alice, bob, dave |
 | dave.example.com | alice, bob, carol |

However the lines travel, verify them out-of-band: pass the expected
fingerprint and the command refuses to install a mismatching key (exit
code 4):

    noisegate_guests add --line 'bob@bob.example.com AAAA...' \
        --fingerprint SHA256:... --dir /var/lib/noisegate/alice

`--comment` records where an entry came from, and the guest list can be
inspected afterwards:

    noisegate_guests list --dir /var/lib/noisegate/alice
    noisegate_guests show bob@bob.example.com --dir /var/lib/noisegate/alice
    noisegate_guests check bob@bob.example.com SHA256:... \
        --dir /var/lib/noisegate/alice && echo verified

Authorization is per node and directional: leaving entries out restricts
who may connect, and both ends must authorize each other for a
connection to succeed.

### 4. Configure and start (on each machine)

Put all Noisegate settings in a configuration file and point to it with
`-noisegate_optfile` (see [Configuration file](#configuration-file));
this is also the easiest route for Kubernetes and Docker setups. For
the walkthrough, a minimal optfile per machine is enough:

    %% /etc/noisegate/noisegate.cfg
    {dir, "/var/lib/noisegate/alice"}.

Start the node with:

    erl -name alice@alice.example.com \
        -proto_dist noisegate \
        -noisegate_optfile /etc/noisegate/noisegate.cfg

`authorized_dirs` defaults to `<dir>/authorized.d`, which is where
`noisegate_guests` writes. The distribution port is chosen dynamically
and registered with epmd; pin it with the usual kernel options:

    -kernel inet_dist_listen_min 9100
    -kernel inet_dist_listen_max 9100

Only two ports must be reachable on each machine: epmd (TCP 4369) and
the distribution port. Noisegate encrypts and authenticates the
distribution channel itself, but epmd is plain and unauthenticated, so
restrict both ports to the cluster machines in the firewall.

### 5. Connect and verify

On alice:

    (alice@alice.example.com)1> net_adm:ping(bob@bob.example.com).
    pong
    (alice@alice.example.com)2> net_adm:ping(carol@carol.example.com).
    pong
    (alice@alice.example.com)3> net_adm:ping(dave@dave.example.com).
    pong
    (alice@alice.example.com)4> nodes().
    [bob@bob.example.com,carol@carol.example.com,dave@dave.example.com]

A peer that is not authorized answers `pang`: the responder rejects it
during the handshake.

### 6. Revoking a peer

Remove an entry whenever a peer must no longer be accepted:

    noisegate_guests remove carol@carol.example.com \
        --fingerprint SHA256:... --dir /var/lib/noisegate/alice

Revocation applies to new handshakes only; established connections stay
up until they are closed or the node restarts. To drop a live
connection, call `net_kernel:disconnect/1` on the node itself.

### Notes

- `noisegate_guests` never talks to a running node and never moves
  private keys: `id_noise` stays on its machine, and `noisegate_keys`
  re-reads the authorized directories (and the static `authorized_keys`)
  on every handshake, so changes apply to the next connection without a
  restart.
- Authorized directories and `.pub` files must not be writable by
  group or others; symlinks are refused.

## Build and boot-time code path

    rebar3 compile

`noisegate_dist` is loaded before applications start; it does not depend on the
`noisegate` application or application environment. Make `noisegate`, `enoise`, and
all dependencies available on the boot code path with `-pa` or `ERL_LIBS`.
For example, from the project directory, with all settings in a
configuration file (see [Configuration file](#configuration-file)):

    erl -pa _build/default/lib/*/ebin -proto_dist noisegate \
        -name a@127.0.0.1 \
        -noisegate_optfile /etc/noisegate/noisegate.cfg

The other node needs its own `dir` and authorized directory containing the
first node's public authorization line, and vice versa. Generate/export public
lines with `noisegate_keys`; never copy a private key between nodes.

The distribution module is `noisegate_dist`, selected with `-proto_dist noisegate`
(Erlang appends `_dist` to the name). The compiled beams must be in the code
path. Note that epmd is still used for name registration unless you
replace it.

With a release, put these options in `vm.args`:

    -proto_dist noisegate
    -noisegate_optfile /etc/noisegate/noisegate.cfg

## Carrier settings

All settings come from a single configuration file (see the next section);
otherwise built-in defaults apply. Invalid values make distribution startup
fail with the setting name and accepted values.

The distribution module's `childspecs/0` starts `noisegate_dist_sup` under
`net_sup` before `net_kernel` and before applications are started. The supervisor
parses settings once from the optfile without using the
`noisegate` application or application environment. Since the node name is not
available when its `noisegate_dist_config` child first starts, `listen/2` supplies
the name and the config process loads the corresponding key before opening the
listener. If the config process later restarts, it reloads the key for the
running node name without resetting the ETS settings.

Effective non-secret settings and the pending-handshake counters handle are
published as individual key/value entries in a public, read-concurrent ETS
table owned by the distribution supervisor. `noisegate_dist_config:get/1` retrieves
one value at a time; `connection_settings/0` assembles a connection snapshot
from individual ETS entries. Live ETS updates apply to new connections; existing
connections retain their initialized settings. Concurrent multi-key updates may
be observed partially. The key-info map, including the secret-key accessor, stays
only in the config process state and is fetched once per handshake; it is not
placed in ETS or the process dictionary. A missing table or unavailable config during
restart is treated as not-ready, so a handshake fails closed rather than using
empty or default options. The process is marked sensitive to limit tracing and
`process_info` exposure; this does not hide its state from `sys:get_state/1`.
Established connections are not children of the config supervisor and continue
using their already-initialized transport state; new handshakes require the
config child to supply key info.

This follows the `inet_tls_dist` startup pattern: the carrier exports
`childspecs/0`, the distribution supervisor starts before `net_kernel`, and
runtime readers consult ETS settings. The difference is that TLS
loads server/client settings from `-ssl_dist_optfile` in its supervisor, while
Noisegate loads its settings from `-noisegate_optfile` (with built-in
defaults for omitted settings), then waits
until `listen/2` supplies the node name before loading the identity key.
Transport policy options include `chunk_size`, `padding`, `compression`,
`rekey_after`, `max_packet`, `accept_compression`, and
`max_bytes_without_rekey`. Carrier options are `handshake_timeout_ms` (5000),
`suite` (`aesgcm_sha256_25519_mlkem768`), `accept_suites` (cipher/hash combinations,
default `aesgcm_sha256`), `max_pending` (64), `send_timeout_ms` (30000),
`clock_skew_ms` (120000, accepted clock difference for flight 1 timestamps),
and `replay_cache_max` (10000, maximum replay cache entries). Nodes need
synchronised clocks (NTP) for the timestamp check to work correctly.

## Configuration file

All Noisegate distribution settings live in a single configuration file,
in the same spirit as `-ssl_dist_optfile` for TLS distribution. Point to
it with a `-noisegate_optfile Path` argument or the `NOISEGATE_OPTFILE`
environment variable; when both are supplied, the command-line argument
wins. Without a configuration file the built-in defaults apply.

Earlier versions also accepted individual distribution settings as
`-noisegate Key Value` command-line arguments and as matching
`NOISEGATE_KEY` environment variables. Both mechanisms have been
removed: the configuration file is the only place where distribution
settings are configured, and environment variables are only read as
`{env, ...}` inputs while expanding it.

The file uses Erlang term syntax: one `{Key, Value}.` tuple per setting
(native terms and their string forms are both accepted):

    %% /etc/noisegate/noisegate.cfg
    {dir, "/var/lib/noisegate"}.
    {suite, aesgcm_sha256_25519_mlkem768}.
    {chunk_size, 16384}.
    {compression, {zlib, 256}}.
    {accept_compression, true}.

Start the node with:

    erl -proto_dist noisegate -noisegate_optfile /etc/noisegate/noisegate.cfg
        -name alice@alice.example.com

or with the environment variable:

    NOISEGATE_OPTFILE=/etc/noisegate/noisegate.cfg

A missing or unreadable file, a malformed term, or an unknown setting name
(such as a typo) fails distribution
startup; `%` starts a comment. The file is read through
`erl_prim_loader:read_file/1`, like `-ssl_dist_optfile`, so it can also come
from a code archive or a custom boot-time loader. Unlike
`-ssl_dist_optfile`, the content is parsed as data terms only and is never
evaluated.

### Values from the environment

Any value in the file can be pulled from the OS environment with
`{env, "VARIABLE"}`. An unset or empty variable removes the setting, so the
default applies; a third element provides a fallback value, and
`{env, "VARIABLE", Default}` expands to `Default` when the variable is unset
or empty. Inside a list, `{env, "VARIABLE"}` items expand in place
and missing ones are dropped:

    {dir, {env, "NOISEGATE_DIR"}}.
    {key_file, {env, "NOISEGATE_KEY_FILE"}}.
    {authorized_keys, [{env, "NOISEGATE_AUTHORIZED_KEYS"}]}.
    {chunk_size, {env, "NOISEGATE_CHUNK_SIZE", 16384}}.

### Values from files

Any value can also be read from a file with `{file, "PATH"}`, following the
common `_FILE` convention for secrets in Docker and Kubernetes. The file is
read through `erl_prim_loader:read_file/1`, like the configuration file
itself, so it can live in an archive or be fetched by a custom loader.
Trailing newlines are stripped; a missing or unreadable file fails
distribution startup. The path itself may be dynamic, so the file to read
can be selected through the environment:

    {authorized_keys, {file, "/run/secrets/noisegate_authorized_keys"}}.
    {suite, {env, "NOISEGATE_SUITE", {file, "/run/secrets/noisegate_suite"}}}.
    {authorized_keys, {file, {env, "NOISEGATE_AUTHORIZED_KEYS_FILE"}}}.
    {authorized_keys, {file, {env, "NOISEGATE_AUTHORIZED_KEYS_FILE",
                              "/run/secrets/noisegate_authorized_keys"}}}.

Inside a list, `{file, "PATH"}` items expand in place, so mounted key files
can be combined with entries listed directly:

    {authorized_keys, [
        {"25519+MLKEM768", "pWEtzDwNCbr6YlNjYNPIh931+jJTcN7GY5RZI0danWA=", "alice@alice.example.com"},
        {file, "/run/secrets/noisegate_authorized_keys"}
    ]}.

### Static authorized keys

The cluster's authorized keys can be listed directly in the configuration
file, which avoids the `authorized.d` directory machinery entirely — useful
when the peer set is fixed, as in Kubernetes or Docker deployments. Each
entry is `{KeyType, Base64Key, Name}` (a raw key is also accepted); the key
type is the key's token (`"25519+MLKEM768"`, `"448+MLKEM1024"` or
`"P384+MLKEM1024"`) or a key type tuple such as `{hybrid, dh25519, mlkem768}`.
Text entries are entry lines
`"noisegate-<keytype> <base64key> <name> [comment]"`; every line carries its own
key type:

    {authorized_keys, [
        {"25519+MLKEM768", "pWEtzDwNCbr6YlNjYNPIh931+jJTcN7GY5RZI0danWA=", "alice@alice.example.com"},
        {"25519+MLKEM768", "gNpF3uHlBFLX8TKhZYmJBfMotlbNUfXTbcifHD7stVc=", "bob@bob.example.com"},
        {"P384+MLKEM1024",  "SJ8sst+8jB7Ttw3qL1MT7woLCb17Xba6ZQ2s8Oh+2VU=", "carol@carol.example.com"}
    ]}.

A text value holds one entry line per key:

    {authorized_keys,
     "noisegate-25519+MLKEM768 pWEtzDwNCbr6YlNjYNPIh931+jJTcN7GY5RZI0danWA= alice@alice.example.com\n"
     "noisegate-25519+MLKEM768 gNpF3uHlBFLX8TKhZYmJBfMotlbNUfXTbcifHD7stVc= bob@bob.example.com\n"}.

The entries are checked on every handshake, exactly like `authorized.d`
files: a peer whose announced name and key do not match an entry is
rejected. When `authorized_keys` is set, the default `<dir>/authorized.d`
directory is not used; explicitly configured `authorized_dirs` are still
honored and their entries are merged with the static ones. Malformed
entries are skipped with a warning. Since the file is the single source of
authorization, changes apply to new handshakes only, and revocation means
editing the file (or the ConfigMap) and restarting or redeploying the node.

For example, a Kubernetes pod can mount the ConfigMap as one file and keep
the identity key on a persistent volume:

    -noisegate_optfile /etc/noisegate/noisegate.cfg

with the ConfigMap containing everything except the private key:

    {dir, "/var/lib/noisegate"}.
    {authorized_keys, [
        {"25519+MLKEM768", "pWEtzDwNCbr6YlNjYNPIh931+jJTcN7GY5RZI0danWA=", "alice@alice.default.svc.cluster.local"},
        {"25519+MLKEM768", "gNpF3uHlBFLX8TKhZYmJBfMotlbNUfXTbcifHD7stVc=", "bob@bob.default.svc.cluster.local"}
    ]}.

The identity key file name can also be configured with `key_file`
(default `id_noise`); only the base name is used, so the key stays inside
the key directory.

### Docker

Mount the configuration file and the identity/authorization files, then
point to the configuration with `NOISEGATE_OPTFILE` or
`-noisegate_optfile`:

    docker run -d \
        -v noisegate-config:/etc/noisegate:ro \
        -v noisegate-data:/var/lib/noisegate \
        -v noisegate-keys:/run/secrets/noisegate:ro \
        myorg/noisegate-node

with the optfile referencing the mounted files (for example Docker
Secrets at `/run/secrets/noisegate/`):

    %% /etc/noisegate/noisegate.cfg (mounted read-only)
    {dir, "/var/lib/noisegate"}.
    {key_file, "id_noise"}.

    {suite, aesgcm_sha256_25519_mlkem768}.
    {chunk_size, 16384}.
    {compression, {zlib, 256}}.
    {accept_compression, true}.

    {authorized_keys,
        {file, "/run/secrets/noisegate/authorized_keys"}}.

The identity key lives in the `/var/lib/noisegate` volume; it is generated
on first start unless `{generate, false}.` is configured and the key is
provisioned out of band.

### Kubernetes

Keep non-secret configuration in a ConfigMap and secret material (the
private identity key and the authorized keys) in Secrets, then expose
both to the container through volume mounts:

    apiVersion: v1
    kind: ConfigMap
    metadata:
      name: noisegate-config
    data:
      noisegate.cfg: |
        {dir, "/var/lib/noisegate"}.
        {key_file, "id_noise"}.
        {suite, aesgcm_sha256_25519_mlkem768}.
        {authorized_keys, {file, "/run/secrets/noisegate/authorized_keys"}}.
    ---
    apiVersion: v1
    kind: Secret
    metadata:
      name: noisegate-identity
    stringData:
      id_noise: |
        noisegate-secret 25519+MLKEM768 <base64 private identity key>
    ---
    apiVersion: v1
    kind: Secret
    metadata:
      name: noisegate-authorized-keys
    stringData:
      authorized_keys: |
        noisegate-448 pWEtzDwNCbr6YlNjYNPIh931+jJTcN7GY5RZI0danWA= alice@alice.default.svc.cluster.local
        noisegate-448 gNpF3uHlBFLX8TKhZYmJBfMotlbNUfXTbcifHD7stVc= bob@bob.default.svc.cluster.local

The pod mounts the ConfigMap at `/etc/noisegate`, the identity Secret at
`/var/lib/noisegate`, and the authorized-keys Secret at
`/run/secrets/noisegate`, and starts the node with
`-noisegate_optfile /etc/noisegate/noisegate.cfg` (in `vm.args` or the
command args):

    spec:
      containers:
        - name: erlang-node
          args: ["erl", "-noshell", "-proto_dist", "noisegate",
                 "-noisegate_optfile", "/etc/noisegate/noisegate.cfg", ...]
          volumeMounts:
            - {name: config, mountPath: /etc/noisegate, readOnly: true}
            - {name: identity, mountPath: /var/lib/noisegate}
            - {name: authorized, mountPath: /run/secrets/noisegate, readOnly: true}
      volumes:
        - {name: config, configMap: {name: noisegate-config}}
        - {name: identity, secret: {secretName: noisegate-identity}}
        - {name: authorized, secret: {secretName: noisegate-authorized-keys}}

Noisegate itself knows nothing about Docker or Kubernetes: it only reads
the configuration file, the identity key, and the authorized-key material
from the paths configured in the optfile, so any secret-store or volume
mechanism that provides files works the same way.

## Managing guests with noisegate_guests

`noisegate_guests` manages a node's key directory and its authorized directories
("guests" are the peers allowed to connect). It is a thin layer over
`noisegate_keys`. It only edits files in the key and authorized directories and
does not talk to a running node: no processes, no network, no distribution.
Secret key material is never printed.

Build (result: `_build/default/bin/noisegate_guests`):

    rebar3 escriptize

Usage: `noisegate_guests <command> [options]`. Global options:

    --dir DIR             node key directory (default: $NOISEGATE_DIR, then the user config dir/NodeName)
    --authorized-dir DIR  authorized directory, repeatable; `add` writes to the first one
    --node NAME           this node's name (needed for the default directories)
    --key-type TYPE       key type: 25519+MLKEM768, 448+MLKEM1024 or P384+MLKEM1024
                          (default: 25519+MLKEM768); needs OTP 28.1+ with
                          OpenSSL 3.5+ for ML-KEM
    -q, --quiet           only print errors and the primary result value
    -h, --help

Without `--node`, `--dir` or `--authorized-dir` (or the matching `NOISEGATE_*`
variables) must be given. Exit codes: 0 ok, 1 not found, 2 usage error
(including an invalid name, key or comment), 3 error (I/O, permissions, invalid
key file or refused directory), 4 fingerprint mismatch. Errors go to stderr.

**init** creates the key directory (0700) and authorized directory (0755), and
generates the identity key (`id_noise`, or the `NOISEGATE_KEY_FILE` name)
unless `--no-generate`. Idempotent; never loosens existing permissions. Prints
the authorized line and the fingerprint (with `-q` only the line):

    $ noisegate_guests init --node a@host
    noisegate-25519+MLKEM768 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc= a@host
    # fingerprint SHA256:T9bHjMsbNZSPpp28o8nVzNhn4+E4W7yDoNB0aEs+c+E

**add** authorizes a peer. The fingerprint is always printed (with `-q` only
the fingerprint). With `--fingerprint FP` (with or without `SHA256:`) nothing is
written unless it matches (exit 4). Forms: `add NAME KEY [--comment TEXT]`,
`add --line "noisegate-KEYTYPE KEY NAME [comment]"`, and `add -` (one line from stdin;
empty lines and lines starting with `#` are ignored, so the output of `init`
and `show --self` can be piped in). The key type of the key comes from the key
type field of the line (also accepted by `--line`), or from `--key-type`, and
defaults to `25519+MLKEM768`; when both are given they must agree. The key type
decides the `<token>_` prefix of the written file. Idempotent:

    $ noisegate_guests add b@host AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc= --fingerprint SHA256:QKBOFWektI8E8mxkbWlXXhmDEim5fUXRFLQZ+iF7Kv8
    added
    name: b@host
    fingerprint: SHA256:QKBOFWektI8E8mxkbWlXXhmDEim5fUXRFLQZ+iF7Kv8
    file: /home/me/.config/noisegate/a@host/authorized.d/25519+MLKEM768_b@host.pub

**remove** `NAME [--fingerprint FP | --all]` revokes a peer. With several
entries for the name (the same name can be authorized on several curves) and
neither option it refuses (exit 2) and lists the fingerprints;
unknown name or fingerprint gives exit 1. Revocation applies to NEW handshakes;
established connections stay up until they are closed or the node restarts.

    $ noisegate_guests remove b@host
    removed b@host  SHA256:QKBOFWektI8E8mxkbWlXXhmDEim5fUXRFLQZ+iF7Kv8  /home/me/.config/noisegate/a@host/authorized.d/25519+MLKEM768_b@host.pub

**show** `NAME` prints name, fingerprint, key, comment, file and directory of
each entry; `show --self --node NAME` prints this node's own line and
fingerprint and never creates a key (exit 1, run `init`, when there is none).

    $ noisegate_guests show b@host
    name: b@host
    fingerprint: SHA256:QKBOFWektI8E8mxkbWlXXhmDEim5fUXRFLQZ+iF7Kv8
    key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc=
    comment: 
    file: /home/me/.config/noisegate/a@host/authorized.d/25519+MLKEM768_b@host.pub
    directory: /home/me/.config/noisegate/a@host/authorized.d

**list** prints all entries sorted by name and fingerprint. Skipped files
(symlink, too large, malformed, old format, prefix mismatch, loose permissions)
are reported on stderr and do not change the exit code; a refused directory
(e.g. writable by group/other) is exit 3.

    $ noisegate_guests list
    b@host  SHA256:QKBOFWektI8E8mxkbWlXXhmDEim5fUXRFLQZ+iF7Kv8  /home/me/.config/noisegate/a@host/authorized.d/25519+MLKEM768_b@host.pub

**check** `NAME FINGERPRINT` verifies out of band: `ok` and exit 0 on a match,
exit 4 (printing the actual fingerprints) on a mismatch, exit 1 when the name
is unknown. Comparison is case-sensitive; the `SHA256:` prefix is optional.

Usual workflow:

1. Run `noisegate_guests init --node NAME` on both nodes.
2. Exchange the printed lines over a trusted channel and compare the
   fingerprints out of band.
3. On each node: `noisegate_guests add NAME KEY --fingerprint FP` (or pipe the
   line: `... | noisegate_guests add -`).
4. Later, `noisegate_guests check NAME FP` verifies what is authorized.
5. `noisegate_guests remove NAME` revokes (new handshakes only).

## Distribution benchmark

`tools/noisegate_bench` compares `inet_tcp`, `inet_tls` and `noisegate` using peer nodes on
localhost. It measures sequential RPC round-trip latency for small payloads
and one-way payload throughput for larger RPC requests. It also runs a
concurrent mailbox workload: multiple Erlang sender processes send ordinary
tuples with binary payloads to one remote process, which replies to each
message. Set `--mailbox-workers`, `--mailbox-messages`, and
`--mailbox-sizes` to adjust its concurrency and message mix. In that workload,
`latency_ms` is the mean request/acknowledgement round trip per message while
the senders run concurrently; throughput counts request payload bytes.

The same workload definitions and payload bytes are reused for the
`inet_tcp` reference and every noisegate configuration. The `random` payload
option selects deterministic, repeatable high-entropy bytes rather than
generating new random data for each run. Each noisegate result includes the
matching `inet_tcp` reference and percentage changes. The
`inet_tcp` reference is measured once per workload and reused across noisegate
configurations. The default matrix covers all six Noise hybridIK suites, no
compression and two zlib thresholds, and three chunk sizes. Payloads are
compressible by default; use `--payload random` to measure incompressible data
instead.

Run it after checking out the project (the script builds the project and
benchmark worker first):

    tools/noisegate_bench --output benchmark.csv

`inet_tls` runs with a throwaway self-signed certificate (peer verification
off) and is reported relative to `inet_tcp`; noisegate rows additionally carry
`inet_tls_*` columns comparing them against `inet_tls`. Pass `--tls false` to
skip the TLS reference.

Use `--help` to see matrix and workload options. The worker reports one CSV row
per workload/configuration. It starts temporary peers and key directories,
then removes those directories on exit. Benchmark results are machine- and
load-dependent; compare runs on an otherwise idle host.

## Noise handshake protocol

The handshake uses the Noise `hybridIK` pattern (hybrid DH + ML-KEM). The
`noisegate_protocol` module defines the framing around the raw Noise handshake
messages. Integers in the wire format are unsigned and big-endian.

The initiator looks up the responder's public key from its authorized
directory **before** sending anything. It then sends flight 1:

```erlang
<<"NSGT", 2:8, SuiteId:8, Msg1Len:16,       %% 8-byte header
  Nonce:16/binary,                           %% fresh random nonce
  EncTimestamp:8/binary,                     %% encrypted Unix time (ms)
  Mac1:16/binary,                            %% MAC over the flight
  Msg1:Msg1Len/binary>>                      %% Noise message 1
```

`EncTimestamp` is the Unix time in milliseconds XORed with a mask derived
from the responder's public key and the nonce. `Mac1` is the first 16 bytes
of HMAC-SHA256 keyed by a hash of the responder's public key, over the header,
nonce, encrypted timestamp and Msg1. The responder verifies `Mac1`, recovers
the timestamp, checks it against `clock_skew_ms`, and claims the `Mac1` in a
replay cache — all before any DH or KEM operation.

The Noise prologue binds the header, nonce, encrypted timestamp and target
name:

```erlang
<<"noisegate/2", 0, Header:8/binary, Nonce:16/binary,
  EncTimestamp:8/binary, TargetNameLen:16, TargetName/binary, SuiteId:8>>
```

The responder replies with flight 2 (empty Noise payload):

```erlang
<<"NSGT", 2:8, 0:8, Msg2Len:16, Msg2:Msg2Len/binary>>
```

Status `1` or `2` in the header means rejection (unsupported version or
suite) and has a zero message length.

The initiator sends flight 3 as key confirmation:

```erlang
<<16:16, Tag:16/binary>>
```

where `Tag` is the encryption of `<<"noisegate/2 confirm">>` with an empty
payload using the handshake cipher state. The responder returns success only
after this tag decrypts, preventing replayed flight 1 messages from
establishing a connection.

The node name is encoded as `<<NameLen:16, Name/binary>>` inside the Noise
payload of message 1.

| Suite ID | Pattern | Noise protocol name | Setting atom |
|---:|---|---|---|
| 1 | hybridIK | `Noise_hybridIK_25519+MLKEM768_AESGCM_SHA256` | `aesgcm_sha256_25519_mlkem768` (default) |
| 2 | hybridIK | `Noise_hybridIK_25519+MLKEM768_ChaChaPoly_BLAKE2s` | `chachapoly_blake2s_25519_mlkem768` |
| 3 | hybridIK | `Noise_hybridIK_448+MLKEM1024_AESGCM_SHA512` | `aesgcm_sha512_448_mlkem1024` |
| 4 | hybridIK | `Noise_hybridIK_448+MLKEM1024_ChaChaPoly_BLAKE2b` | `chachapoly_blake2b_448_mlkem1024` |
| 5 | hybridIK | `Noise_hybridIK_P384+MLKEM1024_AESGCM_SHA512` | `aesgcm_sha512_p384_mlkem1024` |
| 6 | hybridIK | `Noise_hybridIK_P384+MLKEM1024_ChaChaPoly_BLAKE2b` | `chachapoly_blake2b_p384_mlkem1024` |

The P-384 DH function is **not** a standard Noise DH function. It is specific to
[herrie](https://github.com/mmzeeman/herrie), which maps it onto `crypto`
curve implementations (`herrie_crypto:ecdh_curve/1`); a deployment needs a
herrie build with those curves available in the linked OpenSSL. Every peer
must run herrie 1.2.3 or newer for the hybrid suites.

### Key files and authorized-key naming

Identity key files and authorized entries use different line shapes, so the
two can never be mistaken for each other:

    noisegate-secret <KeyType> <base64 secret bytes>    (identity key file)
    noisegate-<KeyType> <base64 key bytes> <Name> [comment]  (authorized line)

The key type is the key type token (`25519+MLKEM768`, `448+MLKEM1024` or
`P384+MLKEM1024`). An identity (private) key file holds the `seckey_len`-byte
secret key (DH secret plus KEM secret); the file lives in the key directory
with mode 0600 and is named `id_noise` by default (configurable with `key_file`
or `NOISEGATE_KEY_FILE`). The `noisegate-secret` marker makes a private key line
dropped into an authorized directory a parse error instead of a valid entry,
and an authorized line is refused as an identity key: the two formats can never
be swapped silently. The file name carries no meaning: the loader takes the key
type from the line and rejects a file whose key type names a different key type
than the requested one. Keys are generated with `noisegate_guests init --key-type TYPE`
(default `25519+MLKEM768`).

Generating a key also writes the node's own authorized line next to the
identity key as `<KeyType>_<Name>.pub` (for example `25519+MLKEM768_a@h.pub`, mode
0644). Copy that file into another node's authorized directory, or pass its
one-line content as a variable. It is a convenience copy only:
`noisegate_keys` never reads it back, the identity key file remains the
source of truth, and a stale copy is replaced when the key is regenerated.
Replacement never writes through the path: an existing symlink is deleted
(the link, not its target) and replaced with a fresh regular file, so key
generation cannot modify anything outside the key directory.

Authorized public key files are named `<KeyType>_<Name>.pub`, for example
`25519+MLKEM768_bob@host.pub` or `P384+MLKEM1024_carol@host.pub`. The prefix is the
key type token followed by `_`; names may themselves contain `_` (for example
`448+MLKEM1024_my_node_1.pub`). The file content is one authorized line
`noisegate-<keytype> <base64key> <name> [comment]`. On load, the prefix key type
and the key type in the line must agree: a file whose prefix and line disagree is
rejected with an error naming both key types, and files with a missing, unknown
or malformed prefix are rejected as well. Nothing is picked silently. When
checking whether a remote key is authorized for a session, only keys whose key
type matches the session's key type are candidates; the prefix is used to skip
files of other key types early, but the key type check still applies to every
file that is loaded. At startup the node requires every authorized key to have
its own key type: a valid key of another key type refuses the start with an
error naming the file and both key types.

These formats replace the earlier scheme in which the key type was encoded in
the key file name and authorized files were named
`Name.<hash>.pub`. **Existing deployments must regenerate their identity
keys (`noisegate_guests init --key-type ...`) and re-populate their
authorized-key directories**; old-format files are rejected with a
"regenerate or rename" error.

### Suite acceptance

Noise has no in-band negotiation: the initiator picks the suite and the
responder only accepts or refuses it. The rules:

* **A node has exactly one key type: the key type in its own private key file.**
  It cannot be set per connection. A configured `suite` whose
  key type differs from the node key type is a startup error naming the key file
  and both key types, and all nodes in a cluster must use the same key type.
* **The initiator offers one suite**: its node key type plus the cipher/hash
  combination of its configured `suite`.
* **The accept list holds cipher/hash combinations, not full suites.**
  `accept_suites` is a comma-separated list of `aesgcm_sha256`,
  `chachapoly_blake2s`, `aesgcm_sha512` or `chachapoly_blake2b` (default
  `aesgcm_sha256`, the combination of the default suite); key-type-suffixed
  suite names are not valid accept-list entries. If the offered key type matches
  the node key type, the offer is accepted only when its combination is on the
  accept list.
* **Refusals happen before any key material work.** The decision is made
  from the suite ID in the hello header (readable before any DH operation
  and bound into the Noise prologue, so tampering with it breaks the
  handshake). An offer of another key type is refused with `wrong_key_type`
  regardless of the accept list — `448+MLKEM1024` is never confused with
  `25519+MLKEM768`; an offer of the node key type with a combination that is
  not on the accept list is refused with `cipher_hash_not_accepted`. In both
  cases the responder logs the refusal (naming the offered suite and, for
  `wrong_key_type`, both key types) and closes the connection without sending
  handshake data. The initiator sees the plain connection failure; its
  error term does not depend on parsing a reply. A refused connection fails
  within the normal connect timeout and never crashes either node.
* **Authorized keys must match the node key type.** A key in the
  authorized-key directory whose key type differs from the node key type is a
  startup error naming the file and both key types; it is never silently
  skipped. No refusal or error output ever contains private key material.

To migrate suites without interrupting connectivity:

1. Add the new cipher/hash combination to `accept_suites` on every node.
2. Switch each node's outgoing `suite` to the new suite (same key type).
3. Remove the old combination from `accept_suites` after all nodes have
   switched.

Switching to a different key type is a coordinated migration, not a rolling
one: generate new keys with `noisegate_guests init --key-type TYPE`, change
`suite`, and re-populate every authorized directory, since peers of another
key type can neither connect nor be authorized.

### Handshake API

`noisegate_hs:initiate(Socket, TargetName, Keys, Opts)` and
`noisegate_hs:respond(Socket, OwnName, Keys, Opts)` perform the three-flight
handshake on a connected `gen_tcp` socket. `Keys` is the map returned by
`noisegate_keys:load_or_generate/2`. Initiator options require `own_name`;
`suite` defaults to `aesgcm_sha256_25519_mlkem768`, while responder
`accept_suites` defaults to the combination of the configured `suite`.
`handshake_timeout_ms` defaults to 5000, `max_pending`
defaults to 64, `clock_skew_ms` defaults to 120000, and `replay_cache_max`
defaults to 10000. The initiator looks up the responder's public key via
`noisegate_keys:lookup_peer/2` before sending anything. Other
key-authorization options are passed to `noisegate_keys:check_peer/3`.

Success returns `#{send := SendCipherState, recv := RecvCipherState,
remote_name := RemoteName, remote_key := RemotePublicKey, suite := Suite,
key_type := KeyType}`.
The socket stays open in binary, passive, raw-packet mode, ready for transport
framing. Pass `send` and `recv` to `noisegate_protocol:new_sender/2` and
`new_receiver/2`; the handshake does not construct transport state. The
initiator returns immediately after sending message 3, without waiting for
responder authorization of its identity. If the responder rejects message 3,
the initiator sees the closed socket on its next read.

A refused suite offer (see "Suite acceptance" above) makes `respond/4` return
`{error, {wrong_key_type, Suite, OfferedKeyType, NodeKeyType}}` or
`{error, {cipher_hash_not_accepted, Suite}}` after logging the refusal; the
initiator observes `{error, closed}`. A hello header with an unknown suite ID
or a wrong protocol version still gets the wire-level reject reply
(`{error, unsupported_suite}` or `{error, unsupported_version}` on both
sides).


## Transport framing: frame format, flags, policies, defaults

After the handshake, `noisegate_protocol` provides pure functions (no sockets,
processes or application env) that turn dist packets into encrypted frames and
back, using the two enoise cipher states of the handshake. The carrier,
backpressure and tick timers are not part of this.

### Frame format

All integers are big-endian.

```erlang
%% wire
<<CipherLen:16, Ciphertext:CipherLen/binary>>   %% CipherLen 17..65535
%% plaintext inside the AEAD (associated data = the 2-byte CipherLen)
<<Flags:8, Rest/binary>>
```

The smallest frame is 1 flags byte plus the 16-byte tag, so the maximum
plaintext is 65519 bytes, and 65518 bytes of payload in an unpadded frame.

| Bit | Flag | Meaning |
|---:|---|---|
| 0 | `last` | last chunk of one dist packet |
| 1 | `tick` | keepalive; empty payload, no `comp`/`last` |
| 2 | `comp` | payload is the raw deflate of the original chunk |
| 3 | `pad` | `Rest = <<PadLen:16, Payload/binary, 0:PadLen/unit:8>>` instead of `Payload` |
| 4 | `rekey` | sender rekeys its send key after this frame; receiver rekeys its receive key after decrypting it |
| 5-7 | reserved | MUST be 0; a receiver closes on any set bit |

Sender order: split into chunks, compress each chunk, pad, encrypt. The frames
of one packet are contiguous on the wire (ticks may be interleaved).
The receiver requires `PadLen` to fit in the body (and zero padding bytes).
A dist packet is never empty (an empty one is a tick).

`erlang:dist_ctrl_put_data/2` hands exactly one call's data to the VM as one
complete distribution message (`erts/emulator/beam/dist.c`), so the receiver
needs the sender's packet boundaries: `last` marks them, and every
`{packet, Iodata}` event is one `dist_ctrl_put_data/2` call.

### API

```erlang
%% sender
S0 = noisegate_protocol:new_sender(TxCipherState, SenderPolicy),
S1 = noisegate_protocol:tx_start(S0),
P0 = noisegate_protocol:tx_packet(IoData),
{Frame, S2, more, P1} = noisegate_protocol:tx_next(S1, P0),   %% one frame per call
{Frame, S3, done}     = noisegate_protocol:tx_next(S2, P1),
{Frame, S4}           = noisegate_protocol:tx_tick(S3),

%% receiver
R0 = noisegate_protocol:new_receiver(RxCipherState, ReceiverPolicy),
R1 = noisegate_protocol:rx_start(R0),
{ok, Events, R2}      = noisegate_protocol:rx_feed(R1, Bytes),  %% {packet, Iodata} | tick
{error, Reason, Dead} = noisegate_protocol:rx_feed(R2, Bytes).  %% close the connection
```

Errors: `decrypt_failed`, `bad_length`, `reserved_flags`, `tick_with_payload`,
`bad_padding`, `compression_not_accepted`, `bad_compression`,
`packet_too_large`, `rekey_required`, `rekey_unsupported`. A receiver that
returned an error refuses all further input.

### Policies and defaults

Settings come from the optfile; omitted settings fall back to the defaults
(`noisegate_protocol:sender_policy/1` and `receiver_policy/1` validate the
settings map; invalid values are rejected with an error naming the allowed
values).

| Setting | Values | Default | Optfile example |
|---|---|---|---|
| `chunk_size` | 1..65518 | 65518 | `{chunk_size, 16384}.` |
| `padding` | `none`, `{bucket, N}` (round the plaintext up to a multiple of N, N <= 65519), `{fixed, N}` (every frame plaintext is N bytes, 4 <= N <= 65519; chunks are capped at N-3) | `{bucket, 1400}` | `{padding, {bucket, 512}}.` |
| `compression` | `none`, `{zlib, MinSize}` (chunks of at least MinSize bytes, only used if strictly smaller) | `none` | `{compression, {zlib, 256}}.` |
| `rekey_after` | `never` or any of `{frames, N}`, `{bytes, B}`, `{ms, T}` | `[{bytes, 1073741824}]` | `{rekey_after, [{bytes, 1073741824}, {ms, 3600000}]}.` |
| `max_packet` (receiver) | bytes of one reassembled packet; checked while reassembling | 67108864 | `{max_packet, 67108864}.` |
| `accept_compression` (receiver) | `true`/`false` | `false` | `{accept_compression, true}.` |
| `max_bytes_without_rekey` (receiver) | integer or `infinity` | `infinity` | `{max_bytes_without_rekey, 1073741824}.` |

Padding limits the effective chunk size to `N - 3` for fixed padding and
`(65519 div N) * N - 3` for bucket padding, if smaller than `chunk_size`.
With the default bucket of 1400, the effective maximum is 64397 bytes.
Padded frames are always accepted. Ticks are padded like data. Inflation is
incremental with a hard 65518 byte limit. Keep compression off when
attacker-chosen data is mixed with secrets (CRIME/BREACH).
