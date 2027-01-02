//! Unified periodic cleanup scheduler.
//!
//! Retention and GC used to run as two independent tasks with the same
//! default interval, sharing one `cleanup_lock`. Both ticked at the same
//! instant every cycle and the periodic path used `try_lock`: GC won the
//! race every time and retention logged "cleanup lock held ... skipping"
//! with no retry, so age-based retention never ran on a default schedule.
//!
//! One task removes that race by construction — every due pass runs in
//! order under a single lock acquisition, and the acquisition waits instead
//! of skipping. Retention runs before GC because retention deletes expired
//! versions, which creates the orphans GC then sweeps: one cycle now
//! reclaims what the split design needed two cycles for.

use futures::future::BoxFuture;
use futures::FutureExt;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

pub(crate) struct CleanupPass {
    pub name: &'static str,
    pub interval: Duration,
    /// Runs one pass. Owns its own start/done logging.
    pub run: Box<dyn Fn() -> BoxFuture<'static, ()> + Send + Sync>,
}

/// The scheduler as a task of its own, for the tests of the schedule; the server runs
/// [`run_cleanup_scheduler`] under its supervisor.
#[cfg(test)]
pub(crate) fn spawn_cleanup_scheduler(
    passes: Vec<CleanupPass>,
    cleanup_lock: Arc<tokio::sync::Mutex<()>>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_cleanup_scheduler(
        Arc::new(passes),
        cleanup_lock,
        None,
        cancel,
    ))
}

/// Run every due pass, in order, under one acquisition of `cleanup_lock`, until `cancel`.
/// Every pass is due when this starts, so a restart runs them again.
///
/// `volume` is the storage's cross-process lock directory when the operator asked for
/// coordination (#796). With it, one process runs a cycle and the others skip it: two
/// retention passes and two GC sweeps at the same moment would delete the same keys (harmless,
/// each delete tolerates absence) and rewrite the same metadata from two snapshots (not
/// harmless — the later writer drops what the other just added). The lease is taken per cycle,
/// not for the process's lifetime, so whichever replica is up runs the next one: the lock dies
/// with the process that holds it.
pub(crate) async fn run_cleanup_scheduler(
    passes: Arc<Vec<CleanupPass>>,
    cleanup_lock: Arc<tokio::sync::Mutex<()>>,
    volume: Option<Arc<crate::coordination::FilesystemLocks>>,
    cancel: CancellationToken,
) {
    {
        // Every pass is due at boot: a process restarting more often than its
        // interval must still clean.
        let mut due: Vec<Instant> = vec![Instant::now(); passes.len()];

        loop {
            let Some(next) = due.iter().min().copied() else {
                return;
            };

            // CANCEL-SAFETY: sleep_until and cancelled() hold no state between
            // polls, and pass work runs to completion inside one iteration.
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep_until(next) => {}
            }

            // Advance the schedule before anything can skip: a cycle this process does not
            // run is still a cycle that has passed, or two replicas would take turns waking
            // each other up for work neither of them does.
            let now = Instant::now();
            let mut running: Vec<usize> = Vec::new();
            for (i, pass) in passes.iter().enumerate() {
                if due[i] <= now {
                    // Wake-time based, so same-interval passes stay phase-locked
                    // and a pass overrunning its interval fires on the next loop.
                    due[i] = now + pass.interval;
                    running.push(i);
                }
            }
            if running.is_empty() {
                continue;
            }

            // One process runs the cycle. Taken before the in-process lock so a skipped cycle
            // costs one syscall and nothing else.
            let lease = match &volume {
                None => None,
                Some(locks) => {
                    let locks = Arc::clone(locks);
                    let taken = tokio::task::spawn_blocking(move || {
                        locks.try_exclusive(crate::coordination::SCHEDULER_LOCK)
                    })
                    .await;
                    match taken {
                        Ok(Ok(Some(lease))) => Some(lease),
                        // A peer runs this cycle: skip it, with the schedule already advanced.
                        Ok(Ok(None)) => {
                            debug!(
                                passes = running.len(),
                                "cleanup: another instance holds this cycle; skipping it"
                            );
                            continue;
                        }
                        Ok(Err(e)) => {
                            warn!(error = %e, "cleanup: the volume lease could not be taken; \
                                 running this cycle unserialized");
                            None
                        }
                        Err(e) => {
                            warn!(error = %e, "cleanup: the volume-lease task failed; \
                                 running this cycle unserialized");
                            None
                        }
                    }
                }
            };

            // Waiting on the lock cannot starve the cycle: this task is the
            // only periodic contender. Racing the wait against cancellation
            // keeps SIGTERM prompt when a manual cleanup holds the lock.
            let guard = tokio::select! {
                _ = cancel.cancelled() => return,
                g = cleanup_lock.lock() => g,
            };

            for i in running {
                let pass = &passes[i];
                // A panicking pass is reported like a task panic, and the others still run.
                if let Err(panic) = std::panic::AssertUnwindSafe((pass.run)())
                    .catch_unwind()
                    .await
                {
                    crate::supervise::report_panic("cleanup", &panic);
                    warn!(
                        pass = pass.name,
                        "cleanup pass panicked — continuing with remaining passes"
                    );
                }
            }

            drop(guard);
            drop(lease);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    type Recorder = Arc<parking_lot::Mutex<Vec<&'static str>>>;

    fn recorder() -> Recorder {
        Arc::new(parking_lot::Mutex::new(Vec::new()))
    }

    fn recording_pass(name: &'static str, interval: Duration, rec: &Recorder) -> CleanupPass {
        let rec = rec.clone();
        CleanupPass {
            name,
            interval,
            run: Box::new(move || {
                let rec = rec.clone();
                async move {
                    rec.lock().push(name);
                }
                .boxed()
            }),
        }
    }

    fn panicking_pass(name: &'static str, interval: Duration, rec: &Recorder) -> CleanupPass {
        let rec = rec.clone();
        CleanupPass {
            name,
            interval,
            run: Box::new(move || {
                let rec = rec.clone();
                async move {
                    rec.lock().push(name);
                    panic!("pass exploded");
                }
                .boxed()
            }),
        }
    }

    async fn wait_for(rec: &Recorder, count: usize) -> Vec<&'static str> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let seen = rec.lock().clone();
            if seen.len() >= count {
                return seen;
            }
            assert!(Instant::now() < deadline, "only recorded {seen:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The first cycle runs at boot and chains retention → GC in order.
    #[tokio::test]
    async fn cycle_runs_passes_in_order_at_boot() {
        let rec = recorder();
        let interval = Duration::from_secs(10);
        let cancel = CancellationToken::new();
        let start = Instant::now();
        let handle = spawn_cleanup_scheduler(
            vec![
                recording_pass("retention", interval, &rec),
                recording_pass("gc", interval, &rec),
            ],
            Arc::new(tokio::sync::Mutex::new(())),
            cancel.clone(),
        );

        let seen = wait_for(&rec, 2).await;
        assert_eq!(&seen[..2], &["retention", "gc"]);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "boot cycle waited for the interval"
        );

        cancel.cancel();
        handle.await.unwrap();
    }

    /// A panicking pass must not skip the later passes of its own cycle, nor
    /// kill the scheduler.
    #[tokio::test]
    async fn pass_panic_does_not_prevent_later_passes() {
        let (log, _capture) = crate::test_helpers::LogCapture::start();
        let panics = || crate::supervise::panics_counted("cleanup");
        let before = panics();
        let rec = recorder();
        let interval = Duration::from_millis(100);
        let cancel = CancellationToken::new();
        let handle = spawn_cleanup_scheduler(
            vec![
                panicking_pass("retention", interval, &rec),
                recording_pass("gc", interval, &rec),
            ],
            Arc::new(tokio::sync::Mutex::new(())),
            cancel.clone(),
        );

        let seen = wait_for(&rec, 4).await;
        assert_eq!(&seen[..4], &["retention", "gc", "retention", "gc"]);

        cancel.cancel();
        handle.await.unwrap();
        // Each panic is reported like a task's: counted, and an error naming the task.
        assert!(
            panics() >= before + 2,
            "{} panics counted",
            panics() - before
        );
        let errors: Vec<_> = log
            .text()
            .lines()
            .filter(|line| line.contains("ERROR") && line.contains("task=\"cleanup\""))
            .map(str::to_owned)
            .collect();
        assert!(errors.len() >= 2, "{}", log.text());
    }

    /// The periodic cycle parks on a held cleanup lock instead of skipping —
    /// the starvation the split schedulers had is gone.
    #[tokio::test]
    async fn cycle_waits_for_cleanup_lock_instead_of_skipping() {
        let rec = recorder();
        let interval = Duration::from_millis(100);
        let cleanup_lock = Arc::new(tokio::sync::Mutex::new(()));
        let held = cleanup_lock.clone().lock_owned().await;

        let cancel = CancellationToken::new();
        let handle = spawn_cleanup_scheduler(
            vec![
                recording_pass("retention", interval, &rec),
                recording_pass("gc", interval, &rec),
            ],
            cleanup_lock,
            cancel.clone(),
        );

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(rec.lock().is_empty(), "ran while the lock was held");

        drop(held);
        let seen = wait_for(&rec, 2).await;
        assert_eq!(&seen[..2], &["retention", "gc"]);

        cancel.cancel();
        handle.await.unwrap();
    }

    /// A shutdown requested while the cycle is parked on the lock must break
    /// promptly, not wait out the holder.
    #[tokio::test]
    async fn cancel_while_parked_on_lock_stops_scheduler() {
        let rec = recorder();
        let cleanup_lock = Arc::new(tokio::sync::Mutex::new(()));
        let held = cleanup_lock.clone().lock_owned().await;

        let cancel = CancellationToken::new();
        let handle = spawn_cleanup_scheduler(
            vec![recording_pass(
                "retention",
                Duration::from_millis(100),
                &rec,
            )],
            cleanup_lock,
            cancel.clone(),
        );

        tokio::time::sleep(Duration::from_millis(300)).await;
        cancel.cancel();

        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("scheduler did not stop when cancelled while parked on the lock")
            .unwrap();

        assert!(rec.lock().is_empty());
        drop(held);
    }

    /// #796: one instance runs a cycle. While a peer holds the volume lease, this process must
    /// skip the cycle instead of running a second retention pass and a second GC sweep.
    #[tokio::test]
    async fn a_cycle_another_instance_holds_is_skipped() {
        let dir = tempfile::TempDir::new().unwrap();
        let volume = crate::coordination::FilesystemLocks::open(dir.path()).unwrap();
        // A second registry is a second process: the lock is refcounted within one, so the
        // peer must not share this one.
        let peer_locks = crate::coordination::FilesystemLocks::open(dir.path()).unwrap();
        let peer = peer_locks
            .try_exclusive(crate::coordination::SCHEDULER_LOCK)
            .unwrap()
            .expect("the peer holds the lease");

        let rec = recorder();
        let cancel = CancellationToken::new();
        let handle = tokio::spawn(run_cleanup_scheduler(
            Arc::new(vec![recording_pass(
                "retention",
                Duration::from_secs(60),
                &rec,
            )]),
            Arc::new(tokio::sync::Mutex::new(())),
            Some(Arc::clone(&volume)),
            cancel.clone(),
        ));

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            rec.lock().is_empty(),
            "the boot cycle must be skipped while a peer holds the lease"
        );

        drop(peer);
        cancel.cancel();
        handle.await.unwrap();
    }

    /// The same scheduler runs the cycle once the lease is free: the lease gates who runs it,
    /// not whether anyone does.
    #[tokio::test]
    async fn a_cycle_runs_when_the_lease_is_free() {
        let dir = tempfile::TempDir::new().unwrap();
        let volume = crate::coordination::FilesystemLocks::open(dir.path()).unwrap();
        let rec = recorder();
        let cancel = CancellationToken::new();
        let handle = tokio::spawn(run_cleanup_scheduler(
            Arc::new(vec![recording_pass(
                "retention",
                Duration::from_secs(60),
                &rec,
            )]),
            Arc::new(tokio::sync::Mutex::new(())),
            Some(volume),
            cancel.clone(),
        ));

        let seen = wait_for(&rec, 1).await;
        assert_eq!(seen, vec!["retention"]);
        cancel.cancel();
        handle.await.unwrap();
    }
}
