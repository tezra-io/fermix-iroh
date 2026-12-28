# Deviations and clarifications

`protocol/PROTOCOL.md` is the daemon's contract and this repository does not
edit it. This file records where implementing it against iroh 1.7.0 needs more
than the contract says, or where the contract is silent and a choice had to be
made. Each entry gives what the helper does, why, the evidence, and wording the
engine could adopt so the contract says it. Source references are to the pinned
crates in Cargo's registry (`iroh-1.7.0`, `iroh-dns-1.7.0`, `noq-1.7.0`,
`reqwest-0.13.5`, `hyper-util-0.1.21`, `n0-dns-resolver-0.1.0`,
`netwatch-0.20.3`, `netdev-0.48.1`).

Every entry was checked against iroh 1.7.0 when the helper moved to it from
1.3.0. What changed: iroh no longer needs A1, though the contract still asks for
it, and a `relay` event can name no home relay after one was named (B8). The
rest holds.

## A. Where iroh 1.7.0 needs more than the contract says

The daemon's contract adopted A1 to A4 on 2026-10-14 (re-vendored in
`protocol/PROTOCOL.md`); they stay here as the evidence for that wording. A3
proposes one more addition, found since.

### A1. Proxy variables: iroh ignores them by itself since 1.4.0

- **Contract:** "Proxy variables in its environment have no effect: it never
  calls iroh's `proxy_from_env`, and it removes them from its own environment
  before anything reads them." Until 2026-12-28 it added a reason, "since iroh's
  relay probes would otherwise honour them".
- **iroh 1.3.0:** that reason was true. The net_report HTTPS latency probe and
  the captive-portal check built reqwest clients that added a proxy only when
  iroh had one configured, and reqwest's builder otherwise keeps
  `auto_sys_proxy: true` (`reqwest/src/async_impl/client.rs:310`, `:417`), which
  reads `ALL_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`, each in upper
  and lower case (`hyper-util/src/client/proxy/matcher.rs:228`).
- **iroh 1.7.0:** it is not any more. Since 1.4.0 both clients call `no_proxy()`
  when iroh has no proxy configured (`iroh/src/net_report/reportgen.rs:610`,
  `:842`), and nothing else the helper reaches builds one.
- **What the helper does:** unchanged, because the contract asks for it: `main`
  removes those eight variables from its own environment before it starts any
  thread (`endpoint::PROXY_VARIABLES`). The helper starts no child process, so
  nothing else is affected.
- **Adopted:** the contract dropped the reason on 2026-12-28 and keeps the rule,
  so a proxy variable has no effect whichever way a later iroh goes.

### A2. DNS: iroh's default resolver falls back to public resolvers

- **Contract:** "it opens no listener and contacts no other host", "uses no
  address lookup service".
- **iroh 1.7.0:** without an explicit resolver, `Builder::bind` builds one with
  the system configuration (`iroh/src/endpoint.rs:266`) and the default
  `FallbackMode::Deferred` (`iroh-dns/src/dns.rs:250`), whose fallback tier is a
  list of public resolvers (`iroh-dns/src/dns.rs:539`). When the system's
  nameservers fail, it would query those.
- **What the helper does:** passes its own resolver, the system configuration
  with `FallbackMode::Never`. Relay names resolve through the system's
  nameservers or not at all (the `relay` event then carries the error).
- **Proposed wording:** "It resolves the relays' names through the system's
  configured nameservers only, never a public fallback resolver."

### A3. Files read besides the key

- **Contract:** "It reads no file but the key."
- **iroh 1.7.0:** resolving the relays' hostnames reads the system resolver
  configuration: `/etc/resolv.conf` on Linux
  (`n0-dns-resolver/src/system_config/unix.rs:11`), the System Configuration
  dynamic store on macOS (`.../apple.rs:36`), and `/etc/hosts` on both
  (`.../hosts.rs:81`). The TLS roots are compiled in (`CaTlsConfig::embedded`),
  so no certificate store is read.
- **Found with 1.7.0, and as true of 1.3.0:** iroh learns the machine's network
  interfaces from netdev, through netwatch
  (`netwatch/src/interfaces/netdev_impl.rs:76`), and netdev reads the system's
  own description of them: on macOS the two SystemConfiguration interface lists
  (`netdev/src/os/macos/sc.rs:10`); on Linux `/sys/class/net`, and, to tell
  whether an interface uses DHCP, systemd-networkd's state and lease files and
  NetworkManager's connection profiles, which normally only root can read
  (`netdev/src/os/linux/dhcp.rs`). netdev keeps no more of a profile than that
  answer.
- **What the helper does:** this, unavoidably, to reach relays by name and to
  know its own addresses.
- **Proposed wording:** "It reads no file but the key and the system's resolver
  and network-interface configuration (to resolve the relays' names and learn
  the machine's own addresses)."

### A4. Closing a connection whose handshake is still in flight

- **Contract:** `shutdown` closes "every connection with application code `0`,
  reason `shutdown`".
- **QUIC:** an application close sent before the handshake completes is
  replaced on the wire by a transport `APPLICATION_ERROR` close with an empty
  reason (RFC 9000 §10.2.3); a peer then sees no `shutdown` reason. The first
  version of this helper abandoned in-flight handshakes at shutdown and the
  end-to-end test caught exactly that.
- **What the helper does:** a handshake already in flight when shutdown starts
  is allowed to finish, within the shutdown's 1 s task drain, and the
  connection is then closed with code 0, reason `shutdown`. A handshake that
  does not finish in that time is closed by iroh's endpoint close (code 0, no
  reason, or the transport form above). New connection attempts are not
  accepted once shutdown starts.
- **Proposed wording:** "close every connection with application code `0`,
  reason `shutdown` (a connection still in its handshake cannot carry a reason
  and is closed without one)".

## B. Where the contract is silent

### B1. Strict decoding: unknown fields are protocol errors

The contract lists "a line that is not a JSON object, an unknown `op` or
`event`, or a field of the wrong type". The helper also refuses, with
`bad_request`: an unknown field (on every op, `shutdown` included, and inside
`relays[]` and `limits`), a missing field, a duplicate key, invalid UTF-8, and
a final line not terminated by `\n` before end of input. A line is at most
65,536 bytes not counting its `\n`.

*Proposed wording:* add "an unknown or missing field" to the list, and "a line
is at most 64 KiB, not counting its `\n`".

### B2. Value validation behind `bad_request`

Beyond the stated ranges (1–8 relays, `max_connections` 1–1,024,
`max_streams_per_connection` 1–16, windows 65,536–16,777,216), a `start` or
`set_relays` is a `bad_request` when: a relay URL does not parse, is not
`https`, or has no host; `quic_port` is 0; two relays name the same URL (after
URL normalization, so `https://r.example` and `https://r.example/` are the
same); `alpn` is anything but `fermix/mobile/1` (the helper has no preamble
kind for another); `secret_key_path` or `bridge_socket` is not absolute; or
`bridge_socket` is too long for a Unix socket address (refused once at `start`
rather than as `bridge_unreachable` on every stream). Validation happens before
the key is read.

*Proposed wording:* "Out-of-range values, a relay that is not a distinct `https`
URL with a non-zero port, an `alpn` other than `fermix/mobile/1`, and a path that
is not absolute (or a `bridge_socket` too long for a socket address) are
`bad_request`."

### B3. The peer stopping its reading (STOP_SENDING)

The *Ending* list covers finish, reset, connection loss and the daemon closing,
but not the peer stopping its read side. The helper treats it like a reset:
it closes the bridge connection (and stops reading the stream). The daemon sees
the bridge connection close.

*Proposed wording:* "When the peer resets the stream, stops reading it, or the
iroh connection is lost, the helper closes the bridge connection."

### B4. Application codes for the endings the helper starts

The contract defines code 2 (bridge unreachable). Every other stream ending the
helper starts uses code 0: stopping its read side after the daemon closed the
bridge (`STOP_SENDING` 0), resetting its send side when the stream is
abandoned after a peer reset or at shutdown, or when the peer has not taken
and acknowledged the daemon's last bytes 5 s after the daemon closed the
bridge (`RESET_STREAM` 0), and both for a
stream that arrives after the daemon's `close` named its peer, which is never
bridged. After a peer stop, noq answers with a reset carrying the peer's own
code.

*Proposed wording:* "Every other stream end the helper initiates carries
application code `0`."

### B5. A preamble that cannot be written

If the bridge socket accepts the connection but the 37-byte preamble cannot be
written (the daemon closed it at once), or connecting and writing take longer
than 5 s, the helper treats the socket as unreachable: reset with code 2,
`refused` `bridge_unreachable`, no retry.

*Proposed wording:* "When the bridge socket cannot be reached, or the preamble
cannot be written to it within 5 s, …"

### B6. Unidirectional streams and datagrams

The contract bounds bidirectional streams and the flow-control windows. The
helper also gives peers no unidirectional stream credit and accepts no QUIC
datagrams (`max_concurrent_uni_streams` 0, no datagram receive buffer): it
bridges only bidirectional streams, so nothing else may hold memory outside the
windows the daemon set. A phone never uses either.

*Proposed wording:* in *limits*, "Peers get no unidirectional stream credit and
cannot send QUIC datagrams."

### B7. When stream credit comes back

QUIC returns a bidirectional stream's credit only when both halves are closed.
After the daemon closes a bridge, the helper finishes its send half and stops
reading, but the stream stays open, and holds one of
`max_streams_per_connection`, until the peer finishes or resets its own send
half. With noq (and so iroh-ffi), a peer's `finish` after a `STOP_SENDING` is a
no-op (`noq/src/send_stream.rs:197`); only resetting or dropping its send half
releases the stream. The end-to-end test
`a_stream_past_the_per_connection_credit_waits_for_one_to_close` pins this.
This is for the phone, not the helper: on a session's end, the Android client
must drop or reset its send half, or a renewal will wait for credit.

### B8. What `path` and `relay` events report a change of

- `path` is sent when the connection's *selected path* changes identity (iroh's
  `PathId`), so two consecutive `path` events for a peer can carry the same
  fields (one direct path replaced by another). It is not sent for a path that
  is neither relay nor IP (none is configured). `dial_path` (protocol 4)
  follows the same rule for a dialed connection, from the path `dialed` named:
  `tests/dial.rs` sees a dial through the local relay move to a direct
  loopback path within a second.
- `relay` is sent after `ready` and when the home relay or its `connected`
  state changes; a new `error` text alone is not a change. The first `relay`
  often names no home relay (`null`, not connected) until iroh picks one.
- `relay` can also go back to `null`, not connected, which iroh 1.3.0 never did:
  since 1.6.0 iroh gives up a home relay that leaves the relay map
  (`iroh/src/socket.rs:1993`), so after a `set_relays` that drops it, `relay`
  names none until a relay in the new list answers. iroh 1.3.0 kept naming the
  dropped relay, connected, for as long as none did. A relay that is still in
  the list and stops answering keeps being named, not connected, as before.
  `tests/session.rs` pins it:
  `a_home_relay_set_relays_drops_is_no_longer_named`.

*Proposed wording:* in the `relay` row, "`null` before one is chosen, or after
`set_relays` drops the chosen one and until another answers".

### B9. `max_connections` counts handshaking connections

A connection holds a slot from the moment it is accepted for its handshake
until its task ends, or until a full helper gives its slot to a newer
connection (the contract's `room`), so `max_connections` bounds handshakes in
flight as well as established connections. Refused attempts hold no slot. Which
connection has gone longest with no stream open is decided in
`endpoint::Slots` under the same lock that counts a stream opened, so a
connection never loses its slot to a newer one while a stream it accepted is
being counted, nor while its task waits for the daemon to read an event about
it (`Slot::reporting`): a daemon that stops reading then fills the table and
the accept loop waits on its `busy` event, as before, instead of each new
connection leaving another task stalled on the event queue. `max_connections`
bounds places, not QUIC state: a displaced connection stays in noq's closing
state for three probe timeouts (60 s at most), and displacement can create those
at the rate new connections arrive. The helper reports making room to the
daemon's log as a `log` warning at the 1st, 10th, 100th… time, since a dropped
handshake has no event and a closed connection only `closed`.

A slot is never held for nothing (adopted in the contract, 2026-10-14, after a
review): a handshake not finished within 10 s is dropped; a connection that has
had no stream for 30 s is closed with code 0, reason `idle` (iroh's 5 s
keep-alive would otherwise keep it for as long as the peer answers); and once
half the slots are taken, a peer whose address QUIC has not validated gets a
Retry first, so forged Initials never take one. Before a slot is taken, the
memory a flood of Initials can cost is noq's own bound (65,536 pending
incomings, 100 MiB of buffered data), not anything in `start.limits`. The
timings live in `endpoint::Timings`; the hermetic suite shortens the idle one.

### B10. `closed`

Sent once per connection that had a `path`, after its last `path`, when the
connection ends for any reason, including shutdown (it is sent before the
shutdown's event flush, within the 5 s). A connection that never reported a
`path` (a failed or very short handshake) gets no `closed`.

### B11. Diagnostics the helper sends as `log`

- `info` right after `ready`: `bound UDP sockets: …`, the endpoint's local UDP
  addresses (for firewall diagnostics).
- `warn` with each `bridge_unreachable`: `bridge socket unreachable: <OS
  error>`, sanitized like relay errors.
- `warn` if shutdown has to give up on a task or on iroh's drain (`shutdown: …`).

The daemon logs these and never matches on them.

### B12. Exit statuses besides 0 and 1

`--version` prints `fermix-iroh <version> (iroh <version>)` and exits 0, for
release verification; any other argument exits 2; a runtime that cannot start
exits 3 (before `hello`); a panic in any thread exits 101 through a panic hook,
so a panicking task is never swallowed by the async runtime. A failure to read
stdin is `error` `internal`. If stdout itself fails, the helper exits 1 without
an `error` (there is nowhere to send one). All of these are crashes to the
daemon, as the contract says.

### B13. Which dial failure an unreachable peer gets

Adopted in the contract with protocol 3 (the `dial_failed` row); kept here as
the evidence for that wording.

- **Contract:** `unreachable` (no path to the peer) and `timeout` (not open and
  connected within 20 s).
- **iroh 1.7.0:** a connection to a peer whose address names a relay keeps its
  handshake pending while iroh tries that relay and any direct address. Dialing
  a key nobody holds through a relay nothing serves and a closed UDP port,
  iroh reported no failure within the dial's 20 s (the comment in
  `connect_with_opts`, `iroh/src/endpoint.rs`, promises a 10 s timeout only
  "if no reachable address is available"). So a peer that is offline, or a
  relay that cannot be reached, is answered `timeout`.
- **What the helper does:** `unreachable` is iroh refusing to start the
  connection (no address, the endpoint's own id, a closed endpoint, a QUIC
  connect error) or a handshake iroh gave up on (`TimedOut`); `refused` is the
  peer ending the connection (any close it sent, a reset, a failed TLS
  handshake: a full helper's `busy`, a peer that only dials, a foreign key);
  `timeout` is the deadline. `tests/dial.rs` pins each:
  `a_peer_nobody_answers_for_fails_timeout`,
  `a_dial_iroh_cannot_start_is_unreachable`,
  `a_helper_that_only_dials_refuses_every_connection`.
- **Proposed wording:** "`unreachable` (iroh could not start the connection:
  no address, or the handshake failed on its own); a peer that never answers
  is `timeout`."

### B14. Closing a dial's connection when the dial fails

Adopted in the contract with protocol 3 (*Dialing*, **Copying.**).

The contract names the close of a finished dial (`done`) and of shutdown
(`shutdown`). A dial that fails after its connection is made (its stream
never opened in time, its socket unreachable) closes the connection with code
0 and the failure's name as the reason (`timeout`, `bridge_unreachable`,
`refused`). The peer's daemon sees a connection close and nothing else; the
reason is diagnostic only.

*Proposed wording:* "A dial that fails once its connection is made closes it
with code `0`, reason the failure's name."

### B15. A `bind_port` is exactly that port, IPv6 left out only where the kernel has none

Adopted in the contract with protocol 4 (`bind_port`); kept here as the
evidence for that wording.

- **iroh 1.7.0:** with no bind address given, the builder binds `0.0.0.0:0`,
  required, and `[::]:0`, not required (`TransportConfig::default_ipv4` and
  `default_ipv6`, `iroh/src/socket/transports.rs`), so a host without IPv6
  still binds. A bind address the builder is given replaces that family's
  default, required unless `BindOpts::set_is_required(false)`. Each socket
  binds exactly its address: netwatch sets neither `SO_REUSEADDR` nor
  `SO_REUSEPORT`, makes the IPv6 socket IPv6-only, refuses a socket that came
  up on another port, and rebinds after a network change on the address it
  had (`SocketState::bind` and `rebind`, `netwatch/src/udp.rs`).
- **iroh cannot say which family failed:** `BindError::Sockets` carries the
  raw `io::Error` of the first required socket that failed
  (`IpTransports::bind`), with no address in it; the address reaches only a
  `debug!` trace line. Telling an IPv6 failure from an IPv4 one would rest on
  bind order, and leaving IPv6 out after it fails would be a second bind.
- **What the helper does:** with `bind_port` on every interface, it first asks
  the kernel whether it has IPv6 at all, by creating an IPv6 UDP socket on
  `[::1]:0` with the standard library and dropping it
  (`endpoint::kernel_has_ipv6`). Only "address family not supported"
  (`EAFNOSUPPORT`, 47 on macOS and 97 on Linux, constants since libc is not a
  direct dependency) plans IPv4 alone: `0.0.0.0:<port>`, required, and an
  `info` `log`, `no IPv6 on this host: UDP port <port> is bound for IPv4
  only`. Every other outcome plans `0.0.0.0:<port>` and `[::]:<port>`, both
  required (`endpoint::BindPlan`), so either one failing ends the one bind.
  The `bind_failed` message names the port and the system's reason, for
  example `UDP port 4100 could not be bound: Failed to bind sockets: Address
  already in use (os error 48)`. Without `bind_port` it binds as before. The
  hermetic suite's loopback scope binds 127.0.0.1's port alone and asks the
  kernel nothing.
- **Why IPv6 is left out only then:** the port exists so a peer can dial an
  address it recorded. A kernel with no IPv6 has no IPv6 address anyone could
  have recorded, so binding IPv4 alone loses nothing, and it is a host's
  configuration, decided before the one bind, not a retry. A helper that came
  up without its IPv6 half for any other reason (the port in use, a refusal)
  would leave a recorded IPv6 address dead with nothing but the bound-sockets
  log to say so.
