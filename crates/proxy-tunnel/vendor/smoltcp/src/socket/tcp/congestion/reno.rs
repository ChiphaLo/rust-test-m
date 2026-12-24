// proxy-tunnel: NewReno (RFC 5681 / 6582) in bytes, replacing smoltcp's
// Reno, which never reduced the window on fast retransmit.
use crate::{socket::tcp::RttEstimator, time::Instant};

use super::Controller;

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Reno {
    cwnd: usize,
    mss: usize,
    ssthresh: usize,
    rwnd: usize,
    acked: usize,
}

impl Reno {
    pub fn new() -> Self {
        Reno { cwnd: 10 * 1460, mss: 1460, ssthresh: usize::MAX, rwnd: 64 * 1024, acked: 0 }
    }
}

impl Controller for Reno {
    fn window(&self) -> usize {
        self.cwnd
    }

    fn on_ack(&mut self, _now: Instant, len: usize, _rtt: &RttEstimator) {
        if len == 0 {
            return;
        }
        if self.cwnd < self.ssthresh {
            self.cwnd += len.min(2 * self.mss);
        } else {
            self.acked += len;
            if self.acked >= self.cwnd {
                self.acked -= self.cwnd;
                self.cwnd += self.mss;
            }
        }
        self.cwnd = self.cwnd.min(self.rwnd.max(2 * self.mss)).max(self.mss);
    }

    fn on_duplicate_ack(&mut self, _now: Instant) {
        self.ssthresh = (self.cwnd / 2).max(2 * self.mss);
        self.cwnd = self.ssthresh;
        self.acked = 0;
    }

    fn on_retransmit(&mut self, _now: Instant) {
        self.ssthresh = (self.cwnd / 2).max(2 * self.mss);
        self.cwnd = self.mss;
        self.acked = 0;
    }

    fn set_mss(&mut self, mss: usize) {
        if mss > 0 {
            if self.cwnd == 10 * self.mss {
                self.cwnd = 10 * mss;
            }
            self.mss = mss;
        }
    }

    fn set_remote_window(&mut self, remote_window: usize) {
        if self.rwnd < remote_window {
            self.rwnd = remote_window;
        }
    }
}
