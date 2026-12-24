//! Congestion controllers for quinn.
//!
//! * [`Brutal`]: Hysteria's fixed-rate sender (sing-quic `hysteria2/congestion`
//!   and mihomo `transport/hysteria/congestion`). The congestion window is
//!   `bps * rtt * k / ackRate`; sending is paced by a token bucket refilled at
//!   `bps / ackRate`. quinn has no pacing hook for controllers, so the token
//!   bucket gates through `window()`: while packets are in flight a send is only
//!   allowed when the bucket holds a full datagram (each ACK re-polls).
//! * [`Switchable`]: quic-go lets mihomo replace the controller after the
//!   handshake (`SetCongestionControl`); quinn fixes it at connection creation,
//!   so this wrapper starts with Cubic (quic-go's default) and swaps in the
//!   controller handed over through a [`CcSwitch`].

use std::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use quinn::congestion::{Controller, ControllerFactory, Cubic, CubicConfig};
use quinn_proto::RttEstimator;

const INIT_MAX_DATAGRAM: u64 = 1252;
const SLOTS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
const MAX_BURST_PACKETS: u64 = 10;
const MAX_BURST_DELAY_NANOS: u64 = 4 * 1_000_000; // 4 * minPacingDelay (1ms)

#[derive(Clone, Copy, Default, Debug)]
struct Slot {
    ts: i64,
    acks: u64,
    losses: u64,
}

/// Which upstream variant to mirror.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrutalKind {
    /// sing-quic hysteria2: rtt = smoothed, cwnd factor 2, `max(cwnd, mtu)`.
    Hy2,
    /// mihomo hysteria v1: rtt = max(latest, smoothed), cwnd factor 1.5.
    Hy1,
}

#[derive(Clone, Debug)]
pub struct Brutal {
    kind: BrutalKind,
    bps: u64,
    mtu: u64,
    ack_rate: f64,
    slots: [Slot; SLOTS],
    srtt: Duration,
    rtt_cons: Duration,
    budget_at_last_sent: u64,
    last_sent: Option<Instant>,
    in_flight: u64,
    pending_acks: u64,
    epoch: Instant,
}

impl Brutal {
    pub fn new(bps: u64, kind: BrutalKind) -> Brutal {
        Brutal {
            kind,
            bps: bps.max(1),
            mtu: INIT_MAX_DATAGRAM,
            ack_rate: 1.0,
            slots: [Slot::default(); SLOTS],
            srtt: Duration::ZERO,
            rtt_cons: Duration::ZERO,
            budget_at_last_sent: MAX_BURST_PACKETS * INIT_MAX_DATAGRAM,
            last_sent: None,
            in_flight: 0,
            pending_acks: 0,
            epoch: Instant::now(),
        }
    }

    fn bandwidth(&self) -> u64 {
        (self.bps as f64 / self.ack_rate) as u64
    }

    fn max_burst(&self) -> u64 {
        let a = (MAX_BURST_DELAY_NANOS as u128 * self.bandwidth() as u128 / 1_000_000_000) as u64;
        a.max(MAX_BURST_PACKETS * self.mtu)
    }

    fn budget(&self, now: Instant) -> u64 {
        let Some(last) = self.last_sent else { return self.max_burst() };
        let el = now.saturating_duration_since(last).as_nanos();
        let add = (self.bandwidth() as u128 * el / 1_000_000_000).min(u64::MAX as u128) as u64;
        self.max_burst().min(self.budget_at_last_sent.saturating_add(add))
    }

    pub fn cwnd(&self) -> u64 {
        match self.kind {
            BrutalKind::Hy2 => {
                if self.srtt.is_zero() {
                    return 10240;
                }
                let c = (self.bps as f64 * self.srtt.as_secs_f64() * 2.0 / self.ack_rate) as u64;
                c.max(self.mtu)
            }
            BrutalKind::Hy1 => {
                let rtt = self.rtt_cons.max(self.srtt);
                if rtt.is_zero() {
                    return 10240;
                }
                (self.bps as f64 * rtt.as_secs_f64() * 1.5 / self.ack_rate) as u64
            }
        }
    }

    fn timestamp(&self, now: Instant) -> i64 {
        now.saturating_duration_since(self.epoch).as_secs() as i64 + 1_000_000
    }

    fn record(&mut self, now: Instant, acks: u64, losses: u64) {
        let ts = self.timestamp(now);
        let slot = &mut self.slots[(ts % SLOTS as i64) as usize];
        if slot.ts == ts {
            slot.acks += acks;
            slot.losses += losses;
        } else {
            *slot = Slot { ts, acks, losses };
        }
        let min_ts = ts - SLOTS as i64;
        let (mut a, mut l) = (0u64, 0u64);
        for s in &self.slots {
            if s.ts < min_ts {
                continue;
            }
            a += s.acks;
            l += s.losses;
        }
        if a + l < MIN_SAMPLES {
            self.ack_rate = 1.0;
            return;
        }
        let rate = a as f64 / (a + l) as f64;
        self.ack_rate = if rate < MIN_ACK_RATE { MIN_ACK_RATE } else { rate };
    }

    #[cfg(test)]
    fn ack_rate(&self) -> f64 {
        self.ack_rate
    }
}

impl Controller for Brutal {
    fn on_sent(&mut self, now: Instant, bytes: u64, _last_packet_number: u64) {
        let budget = self.budget(now);
        self.budget_at_last_sent = budget.saturating_sub(bytes);
        self.last_sent = Some(now);
        self.in_flight += bytes;
    }

    fn on_ack(&mut self, _now: Instant, _sent: Instant, bytes: u64, _app_limited: bool, rtt: &RttEstimator) {
        self.srtt = rtt.get();
        self.rtt_cons = rtt.conservative();
        self.pending_acks += 1;
        self.in_flight = self.in_flight.saturating_sub(bytes);
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, _app_limited: bool, _largest: Option<u64>) {
        self.in_flight = in_flight;
        let acks = std::mem::take(&mut self.pending_acks);
        self.record(now, acks, 0);
    }

    fn on_congestion_event(&mut self, now: Instant, _sent: Instant, _persistent: bool, lost_bytes: u64) {
        if lost_bytes == 0 {
            return;
        }
        let losses = lost_bytes.div_ceil(self.mtu.max(1)).max(1);
        self.in_flight = self.in_flight.saturating_sub(lost_bytes);
        self.record(now, 0, losses);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu as u64;
    }

    fn window(&self) -> u64 {
        let cwnd = self.cwnd();
        if self.in_flight == 0 {
            return cwnd.max(self.mtu * 2);
        }
        let budget = self.budget(Instant::now());
        let paced = if budget >= self.mtu { self.in_flight + budget + 1 } else { self.in_flight.max(1) };
        // Quinn blocks when actual_in_flight + segment_size >= window.
        // on_sent also counts ACK-only packets, so our estimate can be
        // nonzero with no ACK forthcoming to reopen a closed window.
        cwnd.min(paced).max(self.mtu + 1)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        10240
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Hand-over point for replacing a connection's controller.
#[derive(Default)]
pub struct CcSwitch {
    flag: AtomicBool,
    pending: Mutex<Option<Box<dyn Controller>>>,
}

impl CcSwitch {
    pub fn new() -> Arc<CcSwitch> {
        Arc::new(CcSwitch::default())
    }
    /// Install `c` at the next controller callback.
    pub fn set(&self, c: Box<dyn Controller>) {
        *self.pending.lock() = Some(c);
        self.flag.store(true, Ordering::Release);
    }
}

pub struct Switchable {
    mtu: u16,
    inner: Box<dyn Controller>,
    switch: Arc<CcSwitch>,
}

impl Switchable {
    #[inline]
    fn poll_switch(&mut self) {
        if self.switch.flag.load(Ordering::Relaxed) {
            self.switch.flag.store(false, Ordering::Relaxed);
            if let Some(mut c) = self.switch.pending.lock().take() {
                // Path MTU discovery may have completed before authentication.
                c.on_mtu_update(self.mtu);
                self.inner = c;
            }
        }
    }
}

impl Controller for Switchable {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.poll_switch();
        self.inner.on_sent(now, bytes, last_packet_number)
    }
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, rtt: &RttEstimator) {
        self.poll_switch();
        self.inner.on_ack(now, sent, bytes, app_limited, rtt)
    }
    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, largest: Option<u64>) {
        self.poll_switch();
        self.inner.on_end_acks(now, in_flight, app_limited, largest)
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost_bytes: u64) {
        self.poll_switch();
        self.inner.on_congestion_event(now, sent, persistent, lost_bytes)
    }
    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.poll_switch();
        self.mtu = new_mtu;
        self.inner.on_mtu_update(new_mtu)
    }
    fn window(&self) -> u64 {
        self.inner.window()
    }
    fn metrics(&self) -> quinn::congestion::ControllerMetrics {
        self.inner.metrics()
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Switchable { mtu: self.mtu, inner: self.inner.clone_box(), switch: self.switch.clone() })
    }
    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Factory producing a [`Switchable`] starting from Cubic.
pub struct SwitchableFactory {
    pub switch: Arc<CcSwitch>,
}

impl ControllerFactory for SwitchableFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let inner = Arc::new(CubicConfig::default()).build(now, current_mtu);
        Box::new(Switchable { mtu: current_mtu, inner, switch: self.switch.clone() })
    }
}

/// Factory for a fixed controller built by a closure.
pub struct FnFactory<F>(pub F);

impl<F> ControllerFactory for FnFactory<F>
where
    F: Fn(Instant, u16) -> Box<dyn Controller> + Send + Sync + 'static,
{
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        (self.0)(now, current_mtu)
    }
}

/// mihomo `common.SetCongestionController` names: cubic, new_reno,
/// bbr / bbr_meta_v1 / bbr_meta_v2 (initial cwnd in packets, `bbr-profile`
/// for the congestion_v2 BBR); anything else keeps quic-go's default (Cubic).
pub fn named_controller(name: &str, cwnd_packets: u64, bbr_profile: &str, now: Instant, mtu: u16) -> Box<dyn Controller> {
    use quinn::congestion::NewRenoConfig;
    match name {
        "new_reno" => Arc::new(NewRenoConfig::default()).build(now, mtu),
        "bbr" | "bbr_meta_v1" | "bbr_meta_v2" => {
            let mut c = crate::bbr::BbrConfig::default();
            c.initial_window(cwnd_packets.max(1) * INIT_MAX_DATAGRAM);
            // bbr_meta_v1 is congestion (v1), which has no profiles
            c.profile(crate::bbr::Profile::named(if name == "bbr_meta_v1" { "" } else { bbr_profile }));
            Arc::new(c).build(now, mtu)
        }
        _ => {
            let _ = Cubic::new;
            Arc::new(CubicConfig::default()).build(now, mtu)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brutal_allows_progress_after_ack_only_send() {
        let mut b = Brutal::new(8_000_000, BrutalKind::Hy2);
        b.on_mtu_update(1452);
        b.srtt = Duration::from_micros(50);
        let now = Instant::now();
        b.on_end_acks(now, 0, false, None);
        // Quinn reports even ACK-only packets to on_sent. Such packets do not
        // count towards Quinn's bytes in flight and need not elicit another ACK.
        b.on_sent(now, 48, 1);
        assert!(b.window() > b.mtu, "Quinn blocks a full segment at equality");
    }

    #[test]
    fn brutal_ack_rate_and_window() {
        let mut b = Brutal::new(1_000_000, BrutalKind::Hy2);
        assert_eq!(b.cwnd(), 10240);
        let now = Instant::now();
        b.record(now, 40, 20);
        assert!((b.ack_rate() - 0.8).abs() < 1e-9); // 40/60 clamped
        b.record(now, 100, 0);
        assert!((b.ack_rate() - 140.0 / 160.0).abs() < 1e-9);
        b.srtt = Duration::from_millis(100);
        let expect = (1_000_000f64 * 0.1 * 2.0 / b.ack_rate) as u64;
        assert_eq!(b.cwnd(), expect);
        // pacing: after spending the burst budget, a send is gated while in flight
        b.on_sent(now, b.max_burst(), 0);
        assert!(b.window() <= b.in_flight.max(1) + 1 || b.budget(Instant::now()) >= b.mtu);
    }

    #[test]
    fn brutal_hy1_cwnd() {
        let mut b = Brutal::new(2_000_000, BrutalKind::Hy1);
        b.srtt = Duration::from_millis(50);
        b.rtt_cons = Duration::from_millis(80);
        assert_eq!(b.cwnd(), (2_000_000f64 * 0.08 * 1.5) as u64);
    }
}
