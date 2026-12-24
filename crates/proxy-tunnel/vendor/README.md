# Vendored crates

## smoltcp (`smoltcp/`, package `smoltcp-pt`)

smoltcp 0.12.0 from crates.io (0BSD, see `smoltcp/LICENSE-0BSD.txt`), with
patches to the TCP sender only. The crate's own README is unchanged; the
examples, benches and tests of the published crate are left out. Every
change carries a `proxy-tunnel:` comment. Compare against the registry copy
with `diff -r ~/.cargo/registry/src/*/smoltcp-0.12.0 vendor/smoltcp`.

### Why a patch is needed

Stock smoltcp 0.12.0 behaves badly as a bulk sender over a tunnel whose RTT
jitters (TCP-over-TCP, a busy single-threaded server such as OpenVPN, a
loaded host):

* `RTTE_MIN_RTO` is 10 ms, so any stall longer than that fires a retransmit
  timeout, and a timeout rewinds and resends the whole window (go-back-N).
* fast retransmit also rewinds `remote_last_seq` and resends everything in
  flight; SACK blocks from the peer are parsed but never used.
* the congestion window caps each burst rather than the data in flight, the
  Reno controller never reduces the window on fast retransmit, and the
  CUBIC controller works in bytes, so its K comes out in tens of seconds.
* a retransmitted segment that the receiver already holds is answered with
  a "challenge ACK" limited to one per second instead of an immediate ACK.

Measured with the interop tests (loopback, 4 shared CPUs, MB/s, three runs):

| test | stock 0.12.0 | patched |
|---|---|---|
| OpenVPN over TCP, upload (`interop_openvpn throughput`, `OVPN_PROTO=tcp`) | 48 / 44 / 38 | 187 / 183 / 191 |
| OpenVPN over UDP, upload | 94 / 88 / 53 | 95 / 93 / 93 |
| WireGuard 0.1 % loss, 20 ms RTT (`interop_wireguard lossy_throughput`) | download 2.0-3.8, upload 3-35 (does not back off) | download 3.2-4.0, upload 2.5-3.2 |
| mihomo (gVisor) on the same lossy link, for reference | download 3.3-4.1, upload 2.2-4.3 | |

The stock sender's high lossy-link upload comes from ignoring loss (it
never reduces its window), which on a real shared bottleneck only causes
more loss; the patched sender behaves like mihomo's gVisor stack there,
and does not collapse when the RTT jitters.

### Patches (all in `src/socket/tcp.rs` unless noted)

1. `RTTE_MIN_RTO` 10 ms -> 200 ms (Linux `TCP_RTO_MIN`).
2. Loss recovery: a SACK scoreboard (8 blocks) fed from the peer's SACK
   options; recovery starts at the third duplicate ACK or once 3 MSS are
   SACKed, retransmits only the holes (one segment at the first
   unacknowledged byte when the peer sends no SACK, i.e. NewReno), then
   resumes sending new data where it left off. A retransmit timeout ends
   recovery. The congestion controller hears one `on_duplicate_ack` per
   loss episode.
3. The congestion window bounds the data in flight (`remote_last_seq -
   local_seq_no`), not the size of each burst.
4. A segment entirely below the receive window (data we already have) is
   acknowledged at once (RFC 793) instead of with a rate-limited challenge
   ACK.
5. `src/socket/tcp/congestion/reno.rs`: NewReno in bytes (slow start,
   congestion avoidance, ssthresh = cwnd / 2 on loss, cwnd = 1 MSS after a
   timeout), initial window 10 segments. The upstream unit tests of the old
   controller are removed.
6. `src/socket/tcp/congestion/cubic.rs`: CUBIC (RFC 8312) computed in
   segments with the Reno-friendly region, beta 0.7, C 0.4, initial window
   10 segments.
7. `src/lib.rs`: `#![allow(warnings)]`; `Cargo.toml`: package renamed to
   `smoltcp-pt`, examples / benches / dev-dependencies dropped, `test =
   false`.

To move to a newer smoltcp, re-apply these changes (or drop the vendored
copy if upstream gains equivalent loss recovery) and re-run the two
throughput tests above.
