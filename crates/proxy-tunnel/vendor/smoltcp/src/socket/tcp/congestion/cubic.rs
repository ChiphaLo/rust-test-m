// proxy-tunnel: CUBIC (RFC 8312) computed in segments, replacing smoltcp's
// byte-unit version whose K came out in the tens of seconds.
use crate::time::Instant;

use super::Controller;

const BETA_CUBIC: f64 = 0.7;
const C: f64 = 0.4;

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Cubic {
    cwnd: usize,
    mss: usize,
    ssthresh: usize,
    w_max: f64,
    k: f64,
    epoch: Option<Instant>,
    rwnd: usize,
    // Reno-friendly estimate (RFC 8312 section 4.2), in segments
    w_est: f64,
}

impl Cubic {
    pub fn new() -> Cubic {
        Cubic { cwnd: 10 * 1460, mss: 1460, ssthresh: usize::MAX, w_max: 0.0, k: 0.0, epoch: None, rwnd: 64 * 1024, w_est: 0.0 }
    }

    fn reduce(&mut self) {
        let seg = self.cwnd as f64 / self.mss as f64;
        self.w_max = seg;
        self.ssthresh = ((self.cwnd as f64 * BETA_CUBIC) as usize).max(2 * self.mss);
        self.epoch = None;
    }
}

impl Controller for Cubic {
    fn window(&self) -> usize {
        self.cwnd
    }

    fn on_retransmit(&mut self, _now: Instant) {
        self.reduce();
        self.cwnd = self.mss;
    }

    fn on_duplicate_ack(&mut self, _now: Instant) {
        self.reduce();
        self.cwnd = self.ssthresh;
    }

    fn set_remote_window(&mut self, remote_window: usize) {
        if self.rwnd < remote_window {
            self.rwnd = remote_window;
        }
    }

    fn on_ack(&mut self, now: Instant, len: usize, rtt: &crate::socket::tcp::RttEstimator) {
        if len == 0 {
            return;
        }
        let cap = self.rwnd.max(2 * self.mss);
        if self.cwnd < self.ssthresh {
            self.cwnd = (self.cwnd + len.min(2 * self.mss)).min(cap);
            return;
        }
        let mss = self.mss as f64;
        let cwnd_seg = self.cwnd as f64 / mss;
        let epoch = match self.epoch {
            Some(e) => e,
            None => {
                self.epoch = Some(now);
                if self.w_max < cwnd_seg {
                    self.w_max = cwnd_seg;
                    self.k = 0.0;
                } else {
                    self.k = ((self.w_max - cwnd_seg) / C).cbrt();
                }
                self.w_est = cwnd_seg;
                now
            }
        };
        let rtt_s = rtt.rtt as f64 / 1000.0;
        let t = (now - epoch).total_millis() as f64 / 1000.0 + rtt_s;
        let target = C * (t - self.k).powi(3) + self.w_max;
        // Reno-friendly region
        let acked_seg = len as f64 / mss;
        self.w_est += 3.0 * (1.0 - BETA_CUBIC) / (1.0 + BETA_CUBIC) * acked_seg / cwnd_seg;
        let target = target.max(self.w_est);
        let inc = if target > cwnd_seg {
            ((target - cwnd_seg) / cwnd_seg * acked_seg).min(acked_seg)
        } else {
            acked_seg / (100.0 * cwnd_seg)
        };
        self.cwnd = (((cwnd_seg + inc) * mss) as usize).min(cap).max(self.mss);
    }

    fn set_mss(&mut self, mss: usize) {
        if mss > 0 {
            if self.cwnd == 10 * self.mss {
                self.cwnd = 10 * mss;
            }
            self.mss = mss;
        }
    }
}
