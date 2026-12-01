//! Isolated analysis workers. Cancellation kills a child process rather than
//! abandoning an in-process scan, and large output is spooled to a private file.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::model::TableData;

const MAX_LOG_BYTES: usize = 256 * 1024;
const MAX_PARSE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStatus {
    Success,
    Failed,
    Cancelled,
}

pub struct ScanResult {
    pub status: RunStatus,
    pub table: Option<TableData>,
    pub stdout_path: PathBuf,
    pub stderr: String,
    pub error: Option<String>,
    pub preview_note: Option<String>,
    pub elapsed: Duration,
    _capture: Arc<Capture>,
}

/// The file is removed only after the worker, result and any in-flight parser
/// release it. No scan output is retained after its result is discarded.
struct Capture {
    path: PathBuf,
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Default)]
struct LogBuffer {
    bytes: VecDeque<u8>,
    revision: u64,
    truncated: bool,
}

impl LogBuffer {
    fn append(&mut self, data: &[u8]) {
        let overflow = self
            .bytes
            .len()
            .saturating_add(data.len())
            .saturating_sub(MAX_LOG_BYTES);
        if overflow != 0 {
            self.truncated = true;
            let discarded = overflow.min(self.bytes.len());
            self.bytes.drain(..discarded);
        }
        self.bytes.extend(
            data.iter()
                .skip(data.len().saturating_sub(MAX_LOG_BYTES))
                .copied(),
        );
        self.revision = self.revision.wrapping_add(1);
    }

    fn text(&self) -> String {
        let bytes: Vec<_> = self.bytes.iter().copied().collect();
        let text = String::from_utf8_lossy(&bytes);
        if self.truncated {
            format!("[Earlier log output omitted; showing the latest 256 KiB]\n{text}")
        } else {
            text.into_owned()
        }
    }
}

pub struct ScanWorker {
    child: Arc<Mutex<Option<Child>>>,
    cancelled: Arc<AtomicBool>,
    log_buffer: Arc<Mutex<LogBuffer>>,
    log_revision: u64,
    logs: String,
    receiver: mpsc::Receiver<ScanResult>,
    started: Instant,
    finished: bool,
    capture: Arc<Capture>,
}

impl ScanWorker {
    pub fn start(arguments: Vec<String>, columns: Vec<String>) -> Result<Self, String> {
        // Preparing the extraction directory happens only when a run is started,
        // never while the user is editing or previewing its command.
        if let Some(directory) = arguments
            .iter()
            .find_map(|argument| argument.strip_prefix("-o="))
        {
            std::fs::create_dir_all(directory)
                .map_err(|error| format!("Could not create the output directory: {error}"))?;
        }
        let executable = std::env::current_exe()
            .map_err(|error| format!("Could not locate the analysis executable: {error}"))?;
        let mut worker_arguments = vec!["--cli-worker".to_string()];
        worker_arguments.extend(arguments);
        Self::start_process(&executable, &worker_arguments, columns)
    }

    fn start_process(
        executable: &Path,
        arguments: &[String],
        columns: Vec<String>,
    ) -> Result<Self, String> {
        let (capture, file) = create_capture()?;
        let mut command = Command::new(executable);
        command
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW keeps the GUI's worker from opening a console.
            command.creation_flags(0x0800_0000);
        }
        let mut child = command
            .spawn()
            .map_err(|error| format!("Could not start analysis: {error}"))?;
        let stderr = child
            .stderr
            .take()
            .expect("stderr was configured as a pipe");
        let child = Arc::new(Mutex::new(Some(child)));
        let cancelled = Arc::new(AtomicBool::new(false));
        let log_buffer = Arc::new(Mutex::new(LogBuffer::default()));
        let reader_buffer = Arc::clone(&log_buffer);
        let stderr_reader = thread::spawn(move || {
            let mut stderr = stderr;
            let mut chunk = [0_u8; 8192];
            loop {
                match stderr.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(count) => reader_buffer.lock().unwrap().append(&chunk[..count]),
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        reader_buffer
                            .lock()
                            .unwrap()
                            .append(format!("\n[Log read failed: {error}]\n").as_bytes());
                        break;
                    }
                }
            }
        });

        let started = Instant::now();
        let (sender, receiver) = mpsc::channel();
        let watched_child = Arc::clone(&child);
        let cancellation = Arc::clone(&cancelled);
        let result_logs = Arc::clone(&log_buffer);
        let result_capture = Arc::clone(&capture);
        thread::spawn(move || {
            let exit = wait_for_child(&watched_child, &cancellation);
            // Both output streams are now closed. Reading stderr separately
            // throughout the run prevents pipe backpressure and deadlocks.
            let _ = stderr_reader.join();
            let stderr = result_logs.lock().unwrap().text();
            let mut result = finish_result(
                exit,
                cancellation.as_ref(),
                result_capture,
                columns,
                stderr,
                started.elapsed(),
            );
            result.elapsed = started.elapsed();
            let _ = sender.send(result);
        });

        Ok(Self {
            child,
            cancelled,
            log_buffer,
            log_revision: 0,
            logs: String::new(),
            receiver,
            started,
            finished: false,
            capture,
        })
    }

    /// This only copies a bounded log and checks a channel. JSON reading and
    /// parsing always run on the background controller thread.
    pub fn poll(&mut self) -> Option<ScanResult> {
        let buffer = self.log_buffer.lock().unwrap();
        if buffer.revision != self.log_revision {
            self.logs = buffer.text();
            self.log_revision = buffer.revision;
        }
        drop(buffer);
        if self.finished {
            return None;
        }
        match self.receiver.try_recv() {
            Ok(result) => {
                self.finished = true;
                self.logs = result.stderr.clone();
                Some(result)
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.finished = true;
                self.cancel();
                Some(ScanResult {
                    status: RunStatus::Failed,
                    table: None,
                    stdout_path: self.capture.path.clone(),
                    stderr: self.logs.clone(),
                    error: Some("The analysis worker stopped unexpectedly".to_string()),
                    preview_note: None,
                    elapsed: self.started.elapsed(),
                    _capture: Arc::clone(&self.capture),
                })
            }
        }
    }

    pub fn logs(&self) -> &str {
        &self.logs
    }

    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    pub fn cancel(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        if let Ok(mut child) = self.child.lock() {
            if let Some(child) = child.as_mut() {
                let _ = child.kill();
            }
        }
    }
}

impl Drop for ScanWorker {
    fn drop(&mut self) {
        if !self.finished {
            self.cancel();
            // On clean window close the process may exit before the detached
            // controller wakes again. Reap now so Windows has closed stdout,
            // then remove the capture explicitly rather than relying on that
            // thread's Arc destructor to run before application shutdown.
            if let Ok(mut holder) = self.child.lock() {
                if let Some(mut child) = holder.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
            let _ = std::fs::remove_file(&self.capture.path);
        }
        // An in-flight parser is not joined: cancellation prevents its result
        // from being used, and closing the window need not await that parsing.
    }
}

fn wait_for_child(
    process: &Mutex<Option<Child>>,
    cancelled: &AtomicBool,
) -> Result<ExitStatus, String> {
    loop {
        {
            let mut holder = process
                .lock()
                .map_err(|_| "Analysis process lock failed".to_string())?;
            let child = holder
                .as_mut()
                .ok_or_else(|| "Analysis process disappeared".to_string())?;
            if cancelled.load(Ordering::Acquire) {
                let _ = child.kill();
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    holder.take();
                    return Ok(status);
                }
                Ok(None) => {}
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    holder.take();
                    return Err(format!("Could not wait for analysis: {error}"));
                }
            }
        }
        thread::sleep(Duration::from_millis(35));
    }
}

fn finish_result(
    exit: Result<ExitStatus, String>,
    cancelled: &AtomicBool,
    capture: Arc<Capture>,
    columns: Vec<String>,
    stderr: String,
    elapsed: Duration,
) -> ScanResult {
    let mut result = ScanResult {
        status: RunStatus::Failed,
        table: None,
        stdout_path: capture.path.clone(),
        stderr,
        error: None,
        preview_note: None,
        elapsed,
        _capture: capture,
    };
    if cancelled.load(Ordering::Acquire) {
        result.status = RunStatus::Cancelled;
        return result;
    }
    match exit {
        Err(error) => {
            result.error = Some(error);
            return result;
        }
        Ok(status) if !status.success() => {
            let code = status
                .code()
                .map(|code| code.to_string())
                .unwrap_or_else(|| "terminated".to_string());
            let details = read_excerpt(&result.stdout_path);
            result.error = Some(if details.trim().is_empty() {
                format!("Analysis failed (exit {code}). See the diagnostic log.")
            } else {
                format!("Analysis failed (exit {code}).\n{}", details.trim())
            });
            return result;
        }
        Ok(_) => {}
    }
    let size = match std::fs::metadata(&result.stdout_path) {
        Ok(metadata) => metadata.len(),
        Err(error) => {
            result.error = Some(format!("Could not read results: {error}"));
            return result;
        }
    };
    if size > MAX_PARSE_BYTES {
        result.status = RunStatus::Success;
        result.preview_note = Some(format!(
            "Analysis completed. The {:.1} MiB result exceeds the 128 MiB table preview limit. Export raw JSON to inspect all results.",
            size as f64 / (1024.0 * 1024.0)
        ));
        return result;
    }
    let text = match std::fs::read_to_string(&result.stdout_path) {
        Ok(text) => text,
        Err(error) => {
            result.error = Some(format!("Could not read results: {error}"));
            return result;
        }
    };
    match TableData::parse(&text, &columns) {
        Ok(mut table) => {
            table.source_path = Some(result.stdout_path.clone());
            if table.truncated {
                result.preview_note = Some(format!(
                    "Showing the first {} of {} rows. JSON export includes every row; CSV export is unavailable for this limited preview.",
                    table.rows.len(),
                    table.total_rows
                ));
            }
            result.status = RunStatus::Success;
            result.table = Some(table);
        }
        Err(error) => {
            let excerpt: String = text.chars().take(4096).collect();
            result.error = Some(format!("{error}\n{}", excerpt.trim()));
        }
    }
    if cancelled.load(Ordering::Acquire) {
        result.status = RunStatus::Cancelled;
        result.table = None;
        result.error = None;
        result.preview_note = None;
    }
    result
}

fn read_excerpt(path: &Path) -> String {
    let mut bytes = Vec::new();
    if let Ok(file) = File::open(path) {
        let _ = file.take(16 * 1024).read_to_end(&mut bytes);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn create_capture() -> Result<(Arc<Capture>, File), String> {
    static NEXT_CAPTURE: AtomicU64 = AtomicU64::new(0);
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for _ in 0..20 {
        let number = NEXT_CAPTURE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "vol-rs-gui-{}-{epoch}-{number}.json",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((Arc::new(Capture { path }), file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "Could not create a temporary results file: {error}"
                ));
            }
        }
    }
    Err("Could not allocate a unique temporary results file".to_string())
}
