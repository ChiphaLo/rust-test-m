Changes against smoltcp 0.12.0 (crates.io), all in src/socket/tcp.rs:

1. `RTTE_MIN_RTO` 10 ms -> 200 ms (Linux TCP_RTO_MIN). With sub-millisecond
   RTT samples the RTO was 10 ms, so any scheduling hiccup caused a spurious
   timeout and a go-back-N resend of the whole window.
2. Fast retransmit (3 duplicate ACKs) resends only the first unacknowledged
   segment and then continues where it was (NewReno), instead of rewinding
   `remote_last_seq` and resending everything in flight.
3. The congestion controller hears `on_duplicate_ack` once per loss episode
   (at the third duplicate ACK), not for every duplicate ACK.
