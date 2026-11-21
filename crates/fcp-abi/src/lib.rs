#![forbid(unsafe_code)]

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicI32, Ordering},
    },
    thread,
    time::Duration,
};

use fcp_engine::{config::Config, router::run};
use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;

pub const ABI_VERSION: u32 = 3;

pub const STATUS_INVALID_ARGUMENT: i32 = 1;
pub const STATUS_INVALID_HANDLE: i32 = 2;
pub const STATUS_TRANSPORT_ERROR: i32 = 3;
pub const STATUS_INTERNAL_ERROR: i32 = 4;

pub const STATE_STOPPED: i32 = 0;
pub const STATE_RUNNING: i32 = 1;
pub const STATE_FAILED: i32 = 2;

#[derive(Debug)]
#[allow(clippy::exhaustive_structs)]
pub struct Error {
    pub status: i32,
    pub message: String,
}

impl Error {
    #[must_use]
    pub fn new(status: i32, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (status {})", self.message, self.status)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub struct Transport {
    shutdown: CancellationToken,
    state: AtomicI32,
    error: Mutex<Option<String>>,
    thread: Mutex<Option<thread::JoinHandle<()>>>,
}

impl Transport {
    pub fn from_config_json(config_json: &str) -> Result<Arc<Self>> {
        Self::from_config(serde_json::from_str(config_json).map_err(|error| {
            Error::new(
                STATUS_INVALID_ARGUMENT,
                format!("invalid config JSON: {error}"),
            )
        })?)
    }

    pub fn from_config(config: Config) -> Result<Arc<Self>> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|error| {
                Error::new(
                    STATUS_TRANSPORT_ERROR,
                    format!("failed to build runtime: {error}"),
                )
            })?;
        let transport = Arc::new(Self {
            shutdown: CancellationToken::new(),
            state: AtomicI32::new(STATE_RUNNING),
            error: Mutex::new(None),
            thread: Mutex::new(None),
        });
        let worker = Arc::clone(&transport);
        let thread = thread::Builder::new()
            .name("fcp-transport".to_owned())
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(|| {
                    runtime.block_on(run(config, worker.shutdown.clone()))
                }));
                runtime.shutdown_timeout(Duration::from_secs(1));
                match result {
                    Ok(Ok(())) => worker.state.store(STATE_STOPPED, Ordering::Release),
                    result => {
                        *worker.error.lock() = Some(match result {
                            Ok(Err(error)) => format!("{error:#}"),
                            _ => "transport worker panicked".to_owned(),
                        });
                        worker.state.store(STATE_FAILED, Ordering::Release);
                    }
                }
            })
            .map_err(|error| {
                Error::new(
                    STATUS_TRANSPORT_ERROR,
                    format!("failed to spawn transport worker: {error}"),
                )
            })?;
        *transport.thread.lock() = Some(thread);
        Ok(transport)
    }

    #[must_use]
    pub fn state(&self) -> i32 {
        self.state.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn error(&self) -> Option<String> {
        self.error.lock().clone()
    }

    pub fn stop(&self) -> Result<()> {
        self.shutdown.cancel();
        let worker = self.thread.lock().take();
        if let Some(worker) = worker
            && worker.join().is_err()
        {
            return Err(Error::new(
                STATUS_INTERNAL_ERROR,
                "transport worker thread failed to join",
            ));
        }
        Ok(())
    }
}
