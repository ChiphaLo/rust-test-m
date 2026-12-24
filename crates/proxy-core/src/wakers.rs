//! Wake-ups across the two halves of a split stream: when the read side
//! pushes pending write-side bytes (a request header sent before the first
//! write), both tasks may wait on the same write; whoever finishes it wakes
//! the other.

use std::task::{Context, Poll, Waker};

#[derive(Default)]
pub struct Waiters(Vec<Waker>);

impl Waiters {
    /// A split reader may help drain records and replace the writer's socket
    /// waker. Notify both halves when the drain completes, including on error.
    pub fn track<T>(&mut self, cx: &Context<'_>, result: Poll<T>) -> Poll<T> {
        match result {
            Poll::Pending => self.register(cx.waker()),
            Poll::Ready(_) => self.wake_all(),
        }
        result
    }

    pub fn register(&mut self, w: &Waker) {
        if !self.0.iter().any(|x| x.will_wake(w)) {
            self.0.push(w.clone());
        }
    }
    pub fn wake_all(&mut self) {
        for w in self.0.drain(..) {
            w.wake();
        }
    }
}
