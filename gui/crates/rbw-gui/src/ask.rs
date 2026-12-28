//! What waits, on threads of its own: what is asked of the node, and an alarm clock. The window must not wait for them,
//! or it stands still.

use std::io;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

use iced::Task;
use iced::futures::channel::mpsc::{UnboundedReceiver, unbounded};
use iced::futures::channel::oneshot;

/// Why nothing came of some work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lost {
    /// The system gives the program no more threads.
    NoThread,
    /// The program's own code broke there. The standard error has the details.
    Broke,
}

/// Does this elsewhere.
pub(crate) fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Task<Result<T, Lost>> {
    match start(work) {
        // The thread's end goes away without a word when the thread does.
        Ok(answer) => Task::perform(answer, |answer| answer.map_err(|_| Lost::Broke)),
        Err(_) => Task::done(Err(Lost::NoThread)),
    }
}

fn start<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> io::Result<oneshot::Receiver<T>> {
    let (sender, receiver) = oneshot::channel();
    let thread = thread::Builder::new().name("ask".to_owned());
    thread.spawn(move || sender.send(work()))?;
    Ok(receiver)
}

/// Rings once at a time that can still be changed.
#[derive(Debug)]
pub(crate) struct Alarm {
    times: Sender<Option<i64>>,
}

impl Alarm {
    /// An alarm by this clock, which nobody may set, and its ringing.
    pub(crate) fn new(clock: fn() -> i64) -> io::Result<(Alarm, UnboundedReceiver<()>)> {
        let (times, new) = mpsc::channel();
        let (ring, rings) = unbounded();
        let wait = move || {
            let mut until: Option<i64> = None;
            loop {
                let next = match until {
                    None => new.recv().map_err(RecvTimeoutError::from),
                    Some(until) => new.recv_timeout(left(until, clock())),
                };
                until = match next {
                    Ok(until) => until,
                    Err(RecvTimeoutError::Timeout) if ring.unbounded_send(()).is_ok() => None,
                    Err(_) => return,
                };
            }
        };
        thread::Builder::new()
            .name("alarm".to_owned())
            .spawn(wait)?;
        Ok((Alarm { times }, rings))
    }

    /// Rings at this time and at no other, or not at all.
    pub(crate) fn set(&self, at: Option<i64>) {
        // The thread is there for as long as somebody hears it.
        let _ = self.times.send(at);
    }
}

fn left(until: i64, now: i64) -> Duration {
    let left = until.saturating_sub(now).max(0);
    Duration::from_millis(left.unsigned_abs())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use iced::futures::StreamExt;
    use iced::futures::executor::block_on;

    use super::*;
    use crate::clock;

    fn millis() -> i64 {
        clock::now().millis
    }

    #[test]
    fn work_elsewhere_gives_its_answer_or_nothing() {
        let answer = start(|| 7).expect("a thread");
        assert_eq!(block_on(answer), Ok(7));
        let broken = start(|| -> u8 { panic!("this is meant to be seen in the test's output") });
        assert!(block_on(broken.expect("a thread")).is_err());
    }

    #[test]
    fn the_alarm_rings_once_at_the_last_time_it_was_given() {
        let (alarm, mut rings) = Alarm::new(millis).expect("a thread");
        let start = millis();
        // The first one would take a minute, the second one is not to ring at all.
        alarm.set(Some(start + 60_000));
        alarm.set(None);
        alarm.set(Some(start + 50));
        block_on(rings.next()).expect("a ring");
        assert!(millis() >= start + 50);
        assert!(rings.try_recv().is_err());
        // One that is over rings at once.
        alarm.set(Some(i64::MIN));
        block_on(rings.next()).expect("a ring");
        // Nobody can wait so long, and nothing breaks.
        alarm.set(Some(i64::MAX));
        let asked = Instant::now();
        alarm.set(Some(millis()));
        block_on(rings.next()).expect("a ring");
        assert!(asked.elapsed() < Duration::from_secs(30));
        // Its thread ends with it.
        drop(alarm);
        assert_eq!(block_on(rings.next()), None);
    }
}
