//! One in-flight file operation and one replaceable snapshot. No I/O under
//! the mailbox lock. Absolute counters make skipped or repeated sends harmless.
use guardian_config::{History, Store};
use std::{
    io,
    sync::{
        mpsc::{self, SyncSender},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
};

type Pending = Arc<Mutex<Option<History>>>;
type Warning = Arc<Mutex<Option<String>>>;

pub(crate) struct HistorySink {
    pending: Pending,
    notify: SyncSender<()>,
}

impl HistorySink {
    pub fn submit(&self, h: History) {
        if let Ok(mut next) = self.pending.lock() {
            *next = Some(h);
            let _ = self.notify.try_send(());
        }
    }
}

pub(crate) struct HistoryWriter {
    pub previous: Option<History>,
    error: Warning,
    worker: Option<JoinHandle<()>>,
}

impl HistoryWriter {
    pub fn start(store: Store) -> io::Result<(Self, HistorySink)> {
        let (previous, warning) = match store.history() {
            Ok(h) => (h, None),
            Err(e) => (None, Some(e.to_string())),
        };
        let mut expected = previous.clone();
        let error = Arc::new(Mutex::new(warning));
        let result = error.clone();
        let pending = Pending::default();
        let mailbox = pending.clone();
        let (notify, rx) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("ng-history".into())
            .spawn(move || {
                while rx.recv().is_ok() {
                    let Some(next) = mailbox.lock().ok().and_then(|mut h| h.take()) else {
                        continue;
                    };
                    let saved = store.save_history(expected.as_ref(), &next);
                    if saved.is_ok() {
                        expected = Some(next)
                    }
                    if let Ok(mut warning) = result.lock() {
                        *warning = saved.err().map(|e| e.to_string());
                    }
                }
            })?;
        Ok((
            Self {
                previous,
                error,
                worker: Some(worker),
            },
            HistorySink { pending, notify },
        ))
    }

    pub fn error(&self) -> Option<String> {
        self.error.lock().ok()?.clone()
    }

    // The dispatcher drops the only sender before this join.
    pub fn finish(&mut self) -> io::Result<()> {
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| io::Error::other("Сбой записи истории"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_config::{LastSeen, HISTORY_VERSION};

    #[test]
    fn delayed_consumer_gets_one_wakeup_and_latest_absolute_counts() {
        let (notify, rx) = mpsc::sync_channel(1);
        let sink = HistorySink {
            pending: Pending::default(),
            notify,
        };
        for exits in [1, 1, 2, 2, 3, 3] {
            sink.submit(History {
                version: HISTORY_VERSION,
                config_revision: 5,
                routes: vec![LastSeen {
                    id: 9,
                    generation: 3,
                    exits,
                }],
            });
        }
        rx.try_recv().unwrap();
        assert!(rx.try_recv().is_err());
        assert_eq!(
            sink.pending.lock().unwrap().take().unwrap().routes[0].exits,
            3
        );
    }
}
