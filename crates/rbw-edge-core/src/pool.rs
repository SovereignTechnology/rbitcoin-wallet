//! The worker threads: a port of Core's `ThreadPool` (`core:src/util/threadpool.h:47`), as far as the
//! HTTP server uses it.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::mem;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

/// Locks a mutex whether or not a thread panicked while holding it. Every structure guarded in this
/// crate is left consistent at each step, so a poisoned lock holds usable data, and the process must
/// not die of one bad request.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why a task was not taken. Port of `ThreadPool::SubmitError` (`core:src/util/threadpool.h:155`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubmitError {
    /// The pool has no workers: never started, or stopped.
    Inactive,
    /// The pool was interrupted and takes no more tasks.
    Interrupted,
}

impl fmt::Display for SubmitError {
    /// Port of `SubmitErrorString` (`core:src/util/threadpool.h:285`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Inactive => "No active workers",
            Self::Interrupted => "Interrupted",
        })
    }
}

struct State<T> {
    /// Core's `m_work_queue`. Its length is bounded by the caller (`-rpcworkqueue`,
    /// `core:src/httpserver.cpp:166`), and by one request in flight per connection.
    queue: VecDeque<T>,
    /// Core's `m_interrupt`.
    interrupt: bool,
    /// Core's `m_workers`.
    workers: Vec<JoinHandle<()>>,
}

struct Shared<T> {
    state: Mutex<State<T>>,
    cv: Condvar,
    /// What a worker does with a task. It must not panic: a worker that unwinds is gone.
    run: Box<dyn Fn(T) + Send + Sync>,
}

/// A fixed number of threads that run queued tasks in order. Port of `ThreadPool`
/// (`core:src/util/threadpool.h:47`): `Start`, `Submit`, `Interrupt`, `Stop`, `WorkQueueSize`. Core
/// queues closures; this queues values of one type and runs each through the function given to
/// [`Self::new`], so that a task that was refused comes back to the caller, who still has to answer
/// it.
pub(crate) struct ThreadPool<T: Send + 'static> {
    name: &'static str,
    shared: Arc<Shared<T>>,
}

impl<T: Send + 'static> ThreadPool<T> {
    /// A pool without threads. `name` is the prefix of the thread names (`http.00`, `http.01`, ...,
    /// `core:src/util/threadpool.h:115`).
    pub(crate) fn new(name: &'static str, run: impl Fn(T) + Send + Sync + 'static) -> Self {
        Self {
            name,
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    queue: VecDeque::new(),
                    interrupt: false,
                    workers: Vec::new(),
                }),
                cv: Condvar::new(),
                run: Box::new(run),
            }),
        }
    }

    /// Port of `ThreadPool::Start` (`core:src/util/threadpool.h:105`). Where Core throws (a pool that
    /// is interrupted or already started) and where the system refuses a thread, this returns the
    /// error; threads started before it stay and are joined by [`Self::stop`].
    pub(crate) fn start(&self, num_workers: usize) -> io::Result<()> {
        let mut state = lock(&self.shared.state);
        if state.interrupt || !state.workers.is_empty() {
            return Err(io::Error::other("Thread pool already started or stopping"));
        }
        for i in 0..num_workers {
            let shared = Arc::clone(&self.shared);
            let worker = thread::Builder::new()
                .name(format!("{}.{i:02}", self.name))
                .spawn(move || worker_thread(&shared))?;
            state.workers.push(worker);
        }
        Ok(())
    }

    /// Port of `ThreadPool::Submit` (`core:src/util/threadpool.h:184`). A refused task is handed back.
    pub(crate) fn submit(&self, task: T) -> Result<(), (SubmitError, T)> {
        {
            let mut state = lock(&self.shared.state);
            if state.workers.is_empty() {
                return Err((SubmitError::Inactive, task));
            }
            if state.interrupt {
                return Err((SubmitError::Interrupted, task));
            }
            state.queue.push_back(task);
        }
        self.shared.cv.notify_one();
        Ok(())
    }

    /// Port of `ThreadPool::Interrupt` (`core:src/util/threadpool.h:268`): no new tasks; the workers
    /// finish the queued ones and exit.
    pub(crate) fn interrupt(&self) {
        lock(&self.shared.state).interrupt = true;
        self.shared.cv.notify_all();
    }

    /// Port of `ThreadPool::Stop` (`core:src/util/threadpool.h:128`): no new tasks, the queued ones
    /// are run (this thread helps), and every worker is joined. Call it from a thread that is not a
    /// worker.
    pub(crate) fn stop(&self) {
        let threads_to_join = {
            let mut state = lock(&self.shared.state);
            state.interrupt = true;
            mem::take(&mut state.workers)
        };
        self.shared.cv.notify_all();
        // Help draining queue
        while self.process_task() {}
        for worker in threads_to_join {
            let _ = worker.join();
        }
        // Re-allow Start() now that all workers have exited
        lock(&self.shared.state).interrupt = false;
    }

    /// Port of `ThreadPool::WorkQueueSize` (`core:src/util/threadpool.h:274`): the tasks that wait.
    /// A task a worker is running is not counted.
    pub(crate) fn work_queue_size(&self) -> usize {
        lock(&self.shared.state).queue.len()
    }

    /// Port of `ThreadPool::ProcessTask` (`core:src/util/threadpool.h:243`).
    fn process_task(&self) -> bool {
        let task = lock(&self.shared.state).queue.pop_front();
        match task {
            Some(task) => {
                (self.shared.run)(task);
                true
            }
            None => false,
        }
    }
}

/// Port of `ThreadPool::WorkerThread` (`core:src/util/threadpool.h:60`).
fn worker_thread<T>(shared: &Shared<T>) {
    let mut state = lock(&shared.state);
    loop {
        // Block until the pool is interrupted or a task is available.
        while !state.interrupt && state.queue.is_empty() {
            state = shared
                .cv
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        // If stopped and no work left, exit worker
        let Some(task) = state.queue.pop_front() else {
            return;
        };
        // Execute the task without the lock
        drop(state);
        (shared.run)(task);
        state = lock(&shared.state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    const PATIENCE: Duration = Duration::from_secs(60);

    #[test]
    fn tasks_run_and_a_stopped_pool_refuses() {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let pool = ThreadPool::new("test", move |n: u32| {
            let _ = lock(&tx).send(n);
        });
        // `core:src/util/threadpool.h:190`: no workers yet.
        assert_eq!(pool.submit(1), Err((SubmitError::Inactive, 1)));
        pool.start(2).unwrap();
        assert!(pool.start(1).is_err());
        for n in 0..20 {
            pool.submit(n).unwrap();
        }
        let mut got: Vec<u32> = (0..20)
            .map(|_| rx.recv_timeout(PATIENCE).unwrap())
            .collect();
        got.sort_unstable();
        assert_eq!(got, (0..20).collect::<Vec<_>>());
        pool.stop();
        assert_eq!(pool.submit(7), Err((SubmitError::Inactive, 7)));
        assert_eq!(SubmitError::Inactive.to_string(), "No active workers");
        assert_eq!(SubmitError::Interrupted.to_string(), "Interrupted");
    }

    /// `core:src/util/threadpool.h:268-272` and `:128-150`: after `Interrupt` nothing new is taken,
    /// what waits is still run, and `Stop` returns once it has been.
    #[test]
    fn interrupt_refuses_new_tasks_and_stop_drains_the_queue() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel();
        let channels = Mutex::new((started_tx, release_rx, done_tx));
        let pool = ThreadPool::new("test", move |n: u32| {
            let channels = lock(&channels);
            let _ = channels.0.send(n);
            if n == 0 {
                let _ = channels.1.recv_timeout(PATIENCE);
            }
            let _ = channels.2.send(n);
        });
        pool.start(1).unwrap();
        pool.submit(0).unwrap();
        assert_eq!(started_rx.recv_timeout(PATIENCE).unwrap(), 0);
        // The one worker is busy: the next two wait, and only they are counted.
        pool.submit(1).unwrap();
        pool.submit(2).unwrap();
        assert_eq!(pool.work_queue_size(), 2);
        pool.interrupt();
        assert_eq!(pool.submit(3), Err((SubmitError::Interrupted, 3)));
        release_tx.send(()).unwrap();
        pool.stop();
        assert_eq!(pool.work_queue_size(), 0);
        // The two that waited ran after the first, on the worker or on this thread, in either order.
        let mut done: Vec<u32> = done_rx.try_iter().collect();
        assert_eq!(done.first(), Some(&0));
        done.sort_unstable();
        assert_eq!(done, [0, 1, 2]);
    }
}
