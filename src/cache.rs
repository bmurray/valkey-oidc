//! The cached key set, and the one background thread that refreshes it.
//!
//! All network I/O happens on that thread. Valkey's main thread only reads
//! the cache, and on an unknown `kid` asks for an early refetch, parking a
//! waiter (a blocked client) that is released when the fetch finishes.
//! Early refetches are coalesced (every waiter that arrives while one is
//! pending or running shares it) and rate-limited to one per `cooldown`.

use std::mem;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::jwks::KeySet;

/// Fetches a fresh key set. Runs on the refresher thread only.
pub type Fetch = Box<dyn FnMut() -> Result<KeySet, String> + Send>;

pub struct Cache<W> {
    state: Mutex<State<W>>,
    wake: Condvar,
    refresh: Duration,
    cooldown: Duration,
}

struct State<W> {
    keys: Option<Arc<KeySet>>,
    /// When the latest fetch started.
    last_fetch: Option<Instant>,
    /// When the next periodic fetch is due.
    next_fetch: Instant,
    /// An early fetch was asked for and hasn't started yet.
    requested: bool,
    /// A fetch is running.
    fetching: bool,
    /// Released (dropped) when the next fetch finishes.
    waiters: Vec<W>,
}

impl<W: Send + 'static> Cache<W> {
    /// `refresh` is the periodic refetch interval. After a failed fetch the
    /// next try comes after `cooldown`, the minimum gap between fetches.
    pub fn new(refresh: Duration, cooldown: Duration) -> Arc<Cache<W>> {
        Arc::new(Cache {
            state: Mutex::new(State {
                keys: None,
                last_fetch: None,
                next_fetch: Instant::now(),
                requested: false,
                fetching: false,
                waiters: Vec::new(),
            }),
            wake: Condvar::new(),
            refresh,
            cooldown,
        })
    }

    fn lock(&self) -> MutexGuard<'_, State<W>> {
        // The lock guards plain data, so a panic elsewhere can't leave it
        // inconsistent; keep going rather than poisoning every AUTH.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The current key set, or `None` if no fetch has succeeded yet.
    pub fn keys(&self) -> Option<Arc<KeySet>> {
        self.lock().keys.clone()
    }

    /// Asks for an early refetch, and parks the waiter `make_waiter`
    /// returns until it finishes. Joins a refetch that is already pending or
    /// running. Returns `false`, without calling `make_waiter`, if the
    /// cooldown since the last fetch hasn't passed.
    pub fn refetch_and_wait(&self, make_waiter: impl FnOnce() -> W) -> bool {
        let mut st = self.lock();
        if !(st.requested || st.fetching || self.cooldown_passed(&st)) {
            return false;
        }
        // Under the lock, so the fetch can't finish between this check and
        // the push and strand the waiter.
        st.waiters.push(make_waiter());
        self.request(&mut st);
        true
    }

    /// Asks for an early refetch without waiting for it, if the cooldown
    /// allows one. Returns whether one is pending or running.
    pub fn refetch_soon(&self) -> bool {
        let mut st = self.lock();
        if st.requested || st.fetching || self.cooldown_passed(&st) {
            self.request(&mut st);
            true
        } else {
            false
        }
    }

    fn cooldown_passed(&self, st: &State<W>) -> bool {
        st.last_fetch.is_none_or(|t| t.elapsed() >= self.cooldown)
    }

    fn request(&self, st: &mut State<W>) {
        if !st.fetching {
            st.requested = true;
            self.wake.notify_one();
        }
    }

    /// Starts the refresher thread, which fetches straight away and then
    /// every `refresh`, or early on request.
    pub fn spawn(self: &Arc<Self>, mut fetch: Fetch) -> std::io::Result<()> {
        let cache = Arc::clone(self);
        thread::Builder::new()
            .name("oidc-jwks".into())
            .spawn(move || {
                loop {
                    cache.run_once(&mut fetch);
                }
            })?;
        Ok(())
    }

    /// Waits until a fetch is due or requested, then runs it.
    fn run_once(&self, fetch: &mut Fetch) {
        let mut st = self.lock();
        while !st.requested {
            let now = Instant::now();
            if now >= st.next_fetch {
                break;
            }
            let timeout = st.next_fetch - now;
            st = self
                .wake
                .wait_timeout(st, timeout)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        st.requested = false;
        st.fetching = true;
        st.last_fetch = Some(Instant::now());
        drop(st);

        // No lock held: the main thread keeps serving from the old keys.
        let result = fetch();

        let mut st = self.lock();
        st.fetching = false;
        st.next_fetch = match result {
            Ok(keys) => {
                st.keys = Some(Arc::new(keys));
                Instant::now() + self.refresh
            }
            // Keep any keys we had; retry sooner than a normal refresh.
            Err(_) => Instant::now() + self.cooldown.min(self.refresh),
        };
        let waiters = mem::take(&mut st.waiters);
        drop(st);
        // Released outside the lock: for a blocked client this unblocks it,
        // and its reply callback reads the cache again.
        drop(waiters);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    /// A waiter that reports when it is released.
    struct Waiter(mpsc::Sender<()>);
    impl Drop for Waiter {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }

    /// A fetch that counts calls, and blocks each call until `go` sends.
    fn gated_fetch(calls: Arc<AtomicUsize>, go: mpsc::Receiver<()>) -> Fetch {
        Box::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            go.recv().map_err(|_| "stopped".to_string())?;
            Ok(KeySet::default())
        })
    }

    const LONG: Duration = Duration::from_secs(3600);
    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn first_fetch_happens_at_start_and_fills_the_cache() {
        let cache = Cache::<Waiter>::new(LONG, LONG);
        let calls = Arc::new(AtomicUsize::new(0));
        let (go, gate) = mpsc::channel();
        cache.spawn(gated_fetch(calls.clone(), gate)).unwrap();
        assert!(cache.keys().is_none());
        // Waiters that arrive during the first fetch join it.
        let (tx, released) = mpsc::channel();
        assert!(cache.refetch_and_wait(|| Waiter(tx)));
        go.send(()).unwrap();
        released.recv_timeout(WAIT).unwrap();
        assert!(cache.keys().is_some());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn concurrent_refetches_coalesce_and_cooldown_limits_them() {
        let cache = Cache::<Waiter>::new(LONG, Duration::from_millis(300));
        let calls = Arc::new(AtomicUsize::new(0));
        let (go, gate) = mpsc::channel();
        cache.spawn(gated_fetch(calls.clone(), gate)).unwrap();
        go.send(()).unwrap(); // initial fetch
        while cache.keys().is_none() {
            thread::sleep(Duration::from_millis(5));
        }

        // Inside the cooldown: no refetch, and the waiter is never made.
        assert!(!cache.refetch_and_wait(|| unreachable!()));
        assert!(!cache.refetch_soon());

        thread::sleep(Duration::from_millis(350));
        let (tx, released) = mpsc::channel();
        for _ in 0..3 {
            let tx = tx.clone();
            assert!(cache.refetch_and_wait(|| Waiter(tx)));
        }
        go.send(()).unwrap();
        for _ in 0..3 {
            released.recv_timeout(WAIT).unwrap();
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "three waiters, one refetch"
        );
        assert!(!cache.refetch_soon(), "cooldown applies again");
    }

    #[test]
    fn failed_fetch_releases_waiters_and_keeps_old_keys() {
        let cache = Cache::<Waiter>::new(LONG, Duration::from_millis(50));
        let results = Arc::new(Mutex::new(vec![
            Err("down".to_string()),
            Ok(KeySet::default()),
        ]));
        let r = results.clone();
        let (tx, released) = mpsc::channel();
        assert!(cache.refetch_and_wait(|| Waiter(tx)));
        cache
            .spawn(Box::new(move || {
                r.lock().unwrap().pop().unwrap_or(Err("done".into()))
            }))
            .unwrap();
        released.recv_timeout(WAIT).unwrap();
        assert!(cache.keys().is_some());

        // The next (failing) fetch is retried after the cooldown, and the
        // keys from the earlier success stay.
        let (tx, released) = mpsc::channel();
        thread::sleep(Duration::from_millis(60));
        assert!(cache.refetch_and_wait(|| Waiter(tx)));
        released.recv_timeout(WAIT).unwrap();
        assert!(cache.keys().is_some());
    }
}
