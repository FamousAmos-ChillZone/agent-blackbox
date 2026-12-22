//! The main loop's plan read, on a thread of its own, so a stop never waits on it (BB-LINUX-126).
//!
//! WHY: a plan read can wait up to `PLAN_TIMEOUT` (120 s) on a dashboard that is slow to build the
//! plan (measured on a Linux test droplet after an install, while the threat graph loads: 12 s to
//! over 130 s). The main loop checked for a stop only between passes, so a SIGTERM waited for the
//! read: an upgrade's install step gave up on its 10 s `systemctl` call and kept the old helper, and
//! past systemd's 90 s stop timeout the helper was SIGKILLed before its own stop could put DNS
//! back, leaving the machine's DNS on a resolver that was gone.
//!
//! [`read_or_stop`] runs the read on a named thread and waits for it while watching for the stop.
//! On a stop it answers None at once and the read is left to end with the process. A read that
//! comes back after the stop was asked is not handed on either, so nothing is applied once
//! stopping has begun.
//!
//! Usage:
//!
//! ```text
//! let reader = helper.clone();
//! if let Some(read) = read_or_stop(move || reader.read_plan(), || STOPPING.load(Ordering::SeqCst)) {
//!     helper.take_plan(read);
//! }
//! ```

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// How often the wait looks at the stop flag. A stop is acted on within this.
pub const STOP_POLL: Duration = Duration::from_millis(200);

/// Runs *read* on its own thread and waits for it, looking at *stopping* every [`STOP_POLL`]:
/// the read's answer, or None when a stop was asked first (or the read's thread died).
pub fn read_or_stop<T: Send + 'static>(read: impl FnOnce() -> T + Send + 'static, stopping: impl Fn() -> bool) -> Option<T> {
    let (answer, answered) = mpsc::channel();
    let started = thread::Builder::new().name("blackbox-netd-plan".into()).spawn(move || {
        let _ = answer.send(read());   // the waiter may be gone (a stop): nothing to hand it to
    });
    if started.is_err() {
        return None;   // no thread for the read: this pass reads nothing, the next one tries again
    }
    loop {
        match answered.recv_timeout(STOP_POLL) {
            Ok(value) => return if stopping() { None } else { Some(value) },
            Err(mpsc::RecvTimeoutError::Timeout) if stopping() => return None,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return None,   // the read's thread died
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    /// A real blocking read on a real socket: a server that accepts and never answers, as a
    /// dashboard busy building the plan does. The read would wait out its whole timeout.
    fn a_read_that_never_answers(timeout: Duration) -> impl FnOnce() -> usize + Send + 'static {
        let server = TcpListener::bind("127.0.0.1:0").expect("a local port");
        let address = server.local_addr().unwrap();
        move || {
            let _server = server;   // kept open, never answered
            let mut stream = TcpStream::connect(address).expect("connect");
            stream.set_read_timeout(Some(timeout)).unwrap();
            let mut buffer = [0u8; 16];
            stream.read(&mut buffer).unwrap_or(0)
        }
    }

    fn stop_after(after: Duration) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        let set = flag.clone();
        thread::spawn(move || {
            thread::sleep(after);
            set.store(true, Ordering::SeqCst);
        });
        flag
    }

    #[test]
    fn a_stop_during_a_read_that_never_answers_is_acted_on_at_once() {
        let stopping = stop_after(Duration::from_millis(300));
        let started = Instant::now();
        let read = read_or_stop(a_read_that_never_answers(Duration::from_secs(8)), move || stopping.load(Ordering::SeqCst));
        assert!(read.is_none());
        assert!(started.elapsed() < Duration::from_secs(3), "the stop waited {:?} for the read", started.elapsed());
    }

    #[test]
    fn a_read_that_answers_is_handed_on() {
        assert_eq!(read_or_stop(|| 7, || false), Some(7));
    }

    /// Nothing is applied once stopping has begun: a read that ends after the stop was asked is
    /// dropped, never handed on.
    #[test]
    fn a_read_that_ends_after_the_stop_was_asked_is_not_handed_on() {
        let stopping = Arc::new(AtomicBool::new(false));
        let set = stopping.clone();
        let read = read_or_stop(move || { set.store(true, Ordering::SeqCst); 7 }, move || stopping.load(Ordering::SeqCst));
        assert_eq!(read, None);
    }

    #[test]
    fn a_read_whose_thread_dies_is_none_and_the_wait_ends() {
        let read: Option<u8> = read_or_stop(|| panic!("the read failed"), || false);
        assert_eq!(read, None);
    }
}
