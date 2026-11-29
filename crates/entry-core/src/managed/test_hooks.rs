use std::collections::HashMap;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use tokio::sync::oneshot;

type Key = (PathBuf, String);
type Gate = (oneshot::Sender<()>, oneshot::Receiver<()>);

static HOOKS: LazyLock<Mutex<HashMap<Key, Weak<Hooks>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Default)]
pub(super) struct Event(Mutex<Option<oneshot::Sender<()>>>);

impl Event {
    pub fn listen(&self) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        *self.0.lock().unwrap() = Some(tx);
        rx
    }

    pub fn notify(&self) {
        let sender = self.0.lock().unwrap().take();
        if let Some(sender) = sender {
            let _ = sender.send(());
        }
    }
}

#[derive(Default)]
pub(super) struct Fault {
    remaining: AtomicUsize,
    pub observed: AtomicUsize,
    pub event: Event,
}

impl Fault {
    pub fn fail_next(&self, count: usize) {
        self.remaining.store(count, Ordering::SeqCst);
    }

    pub fn take(&self) -> bool {
        let mut current = self.remaining.load(Ordering::SeqCst);
        loop {
            let Some(next) = current.checked_sub(1) else {
                return false;
            };
            match self.remaining.compare_exchange_weak(
                current,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        self.observed.fetch_add(1, Ordering::SeqCst);
        self.event.notify();
        true
    }
}

#[derive(Default)]
pub(super) struct Hooks {
    pub intent_write: Fault,
    pub outcome_write: Fault,
    pub upload_mark: Fault,
    pub agent_spool_write: Fault,
    pub command_preview: Fault,
    pub cancel_seen: Event,
    before_spawn: Mutex<Option<Gate>>,
}

impl Hooks {
    pub fn gate_spawn(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (hit, observed) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        *self.before_spawn.lock().unwrap() = Some((hit, wait));
        (observed, release)
    }

    pub async fn before_spawn(&self) {
        let gate = self.before_spawn.lock().unwrap().take();
        if let Some((hit, wait)) = gate {
            let _ = hit.send(());
            let _ = wait.await;
        }
    }
}

pub(super) struct Scope {
    key: Key,
    hooks: Arc<Hooks>,
}

impl Deref for Scope {
    type Target = Hooks;

    fn deref(&self) -> &Hooks {
        &self.hooks
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        HOOKS.lock().unwrap().remove(&self.key);
    }
}

fn key(root: &Path, task_id: &str) -> Key {
    (
        root.canonicalize().unwrap_or_else(|_| root.to_path_buf()),
        task_id.to_owned(),
    )
}

pub(super) fn install(root: &Path, task_id: &str) -> Scope {
    let key = key(root, task_id);
    let hooks = Arc::new(Hooks::default());
    let mut entries = HOOKS.lock().unwrap();
    assert!(entries.get(&key).and_then(Weak::upgrade).is_none());
    entries.insert(key.clone(), Arc::downgrade(&hooks));
    Scope { key, hooks }
}

pub(super) fn get(root: &Path, task_id: &str) -> Option<Arc<Hooks>> {
    let key = key(root, task_id);
    HOOKS.lock().unwrap().get(&key).and_then(Weak::upgrade)
}
