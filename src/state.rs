use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::error::{Qlhe2Error, Result};

/// Conservative engineering cap for large records; not a formal AEAD bound.
pub const DEFAULT_MAX_RECORDS_PER_EPOCH: u64 = 1u64 << 10;

/// Durable integrity failure circuit breaker: after 64 failed AEAD decryptions, permanently retire the epoch.
pub const DEFAULT_MAX_FAILED_AUTH_PER_EPOCH: u32 = 64;

/// Replay window width in packets (64-bit sliding bitmap).
pub const REPLAY_WINDOW_SIZE: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochState {
    pub epoch: u32,
    pub send_seq: u64,
    pub recv_max_seq: u64,
    pub recv_bitmap: u64,
    pub failed_auth_count: u32,
    pub retired: bool,
}

impl EpochState {
    pub fn new(epoch: u32) -> Self {
        Self {
            epoch,
            send_seq: 0,
            recv_max_seq: 0,
            recv_bitmap: 0,
            failed_auth_count: 0,
            retired: false,
        }
    }
}

/// Abstract durable state backend for replay protection, sequence counters, and failure circuit breakers.
pub trait StateStore: Send + Sync {
    fn next_send_seq(&self, session_id: &[u8; 32], epoch: u32, max_records: u64) -> Result<u64>;
    fn check_and_mark_recv(&self, session_id: &[u8; 32], epoch: u32, seq: u64) -> Result<()>;
    fn record_auth_failure(&self, session_id: &[u8; 32], epoch: u32, max_failures: u32) -> Result<u32>;
    fn retire_epoch(&self, session_id: &[u8; 32], epoch: u32) -> Result<()>;
    fn is_epoch_retired(&self, session_id: &[u8; 32], epoch: u32) -> Result<bool>;
}

/// Module 5: Pluggable Hardware Anti-Rollback Trait Boundary (TPM 2.0 / HSM / Replicated Quorum).
///
/// Protects `FileStateStore` against VM snapshot rollback attacks by binding state transitions
/// to an external hardware or quorum monotonic counter.
pub trait MonotonicCounterBackend: Send + Sync {
    fn read_counter(&self, namespace: &[u8; 32]) -> Result<u64>;
    fn advance_counter(&self, namespace: &[u8; 32], minimum_next: u64) -> Result<u64>;
}

/// Portable default no-op counter when no TPM/HSM is attached.
#[derive(Default, Debug)]
pub struct NoopMonotonicCounter;

impl MonotonicCounterBackend for NoopMonotonicCounter {
    fn read_counter(&self, _namespace: &[u8; 32]) -> Result<u64> {
        Ok(0)
    }

    fn advance_counter(&self, _namespace: &[u8; 32], minimum_next: u64) -> Result<u64> {
        Ok(minimum_next)
    }
}

/// Wrapper combining any `StateStore` with a `MonotonicCounterBackend` to detect VM snapshot rollback.
pub struct AntiRollbackStateStore<S: StateStore, M: MonotonicCounterBackend> {
    inner: S,
    counter: M,
}

impl<S: StateStore, M: MonotonicCounterBackend> AntiRollbackStateStore<S, M> {
    pub fn new(inner: S, counter: M) -> Self {
        Self { inner, counter }
    }
}

impl<S: StateStore, M: MonotonicCounterBackend> StateStore for AntiRollbackStateStore<S, M> {
    fn next_send_seq(&self, session_id: &[u8; 32], epoch: u32, max_records: u64) -> Result<u64> {
        let namespace = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(b"QLHE2-counter-epoch-v1");
            h.update(session_id);
            h.update(epoch.to_be_bytes());
            <[u8; 32]>::from(h.finalize())
        };
        let hw_floor = self.counter.read_counter(&namespace)?;
        let seq = self.inner.next_send_seq(session_id, epoch, max_records)?;
        if seq < hw_floor {
            return Err(Qlhe2Error::RollbackDetected);
        }
        self.counter.advance_counter(&namespace, seq.saturating_add(1))?;
        Ok(seq)
    }

    fn check_and_mark_recv(&self, session_id: &[u8; 32], epoch: u32, seq: u64) -> Result<()> {
        self.inner.check_and_mark_recv(session_id, epoch, seq)
    }

    fn record_auth_failure(&self, session_id: &[u8; 32], epoch: u32, max_failures: u32) -> Result<u32> {
        self.inner.record_auth_failure(session_id, epoch, max_failures)
    }

    fn retire_epoch(&self, session_id: &[u8; 32], epoch: u32) -> Result<()> {
        self.inner.retire_epoch(session_id, epoch)
    }

    fn is_epoch_retired(&self, session_id: &[u8; 32], epoch: u32) -> Result<bool> {
        self.inner.is_epoch_retired(session_id, epoch)
    }
}

/// In-memory `StateStore` for ephemeral benchmarks and unit tests.
#[derive(Default)]
pub struct MemoryStateStore {
    inner: Mutex<HashMap<([u8; 32], u32), EpochState>>,
}

impl MemoryStateStore {
    pub fn new() -> Self {
        Self::default()
    }
}

fn apply_next_send(st: &mut EpochState, max_records: u64) -> Result<u64> {
    if st.retired {
        return Err(Qlhe2Error::EpochRetired { epoch: st.epoch });
    }
    if st.send_seq >= max_records {
        return Err(Qlhe2Error::RekeyRequired { epoch: st.epoch });
    }
    let seq = st.send_seq;
    st.send_seq = st.send_seq.checked_add(1).ok_or(Qlhe2Error::RekeyRequired {
        epoch: st.epoch,
    })?;
    Ok(seq)
}

fn apply_recv_check(st: &mut EpochState, seq: u64) -> Result<()> {
    if st.retired {
        return Err(Qlhe2Error::EpochRetired { epoch: st.epoch });
    }
    if st.recv_bitmap == 0 && st.recv_max_seq == 0 {
        st.recv_max_seq = seq;
        st.recv_bitmap = 1;
        return Ok(());
    }
    if seq > st.recv_max_seq {
        let shift = seq - st.recv_max_seq;
        if shift >= REPLAY_WINDOW_SIZE {
            st.recv_bitmap = 1;
        } else {
            st.recv_bitmap = (st.recv_bitmap << shift) | 1;
        }
        st.recv_max_seq = seq;
        return Ok(());
    }
    let diff = st.recv_max_seq - seq;
    if diff >= REPLAY_WINDOW_SIZE {
        return Err(Qlhe2Error::ReplayDetected { seq });
    }
    let mask = 1u64 << diff;
    if (st.recv_bitmap & mask) != 0 {
        return Err(Qlhe2Error::ReplayDetected { seq });
    }
    st.recv_bitmap |= mask;
    Ok(())
}

fn apply_auth_failure(st: &mut EpochState, max_failures: u32) -> Result<u32> {
    st.failed_auth_count = st.failed_auth_count.saturating_add(1);
    if st.failed_auth_count >= max_failures {
        st.retired = true;
        return Err(Qlhe2Error::IntegrityLimitExceeded { epoch: st.epoch });
    }
    Ok(st.failed_auth_count)
}

impl StateStore for MemoryStateStore {
    fn next_send_seq(&self, session_id: &[u8; 32], epoch: u32, max_records: u64) -> Result<u64> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| Qlhe2Error::StatePersistence("memory store mutex poisoned".into()))?;
        let st = guard
            .entry((*session_id, epoch))
            .or_insert_with(|| EpochState::new(epoch));
        apply_next_send(st, max_records)
    }

    fn check_and_mark_recv(&self, session_id: &[u8; 32], epoch: u32, seq: u64) -> Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| Qlhe2Error::StatePersistence("memory store mutex poisoned".into()))?;
        let st = guard
            .entry((*session_id, epoch))
            .or_insert_with(|| EpochState::new(epoch));
        apply_recv_check(st, seq)
    }

    fn record_auth_failure(&self, session_id: &[u8; 32], epoch: u32, max_failures: u32) -> Result<u32> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| Qlhe2Error::StatePersistence("memory store mutex poisoned".into()))?;
        let st = guard
            .entry((*session_id, epoch))
            .or_insert_with(|| EpochState::new(epoch));
        apply_auth_failure(st, max_failures)
    }

    fn retire_epoch(&self, session_id: &[u8; 32], epoch: u32) -> Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| Qlhe2Error::StatePersistence("memory store mutex poisoned".into()))?;
        let st = guard
            .entry((*session_id, epoch))
            .or_insert_with(|| EpochState::new(epoch));
        st.retired = true;
        Ok(())
    }

    fn is_epoch_retired(&self, session_id: &[u8; 32], epoch: u32) -> Result<bool> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| Qlhe2Error::StatePersistence("memory store mutex poisoned".into()))?;
        Ok(guard.get(&(*session_id, epoch)).is_some_and(|s| s.retired))
    }
}

/// Crash-durable, cross-process `FileStateStore`.
///
/// Uses an in-process `Mutex<()>` combined with Rust 1.89+ `std::fs::File::lock()` on a stable
/// `.qlhe2.lock` file, atomic temp-file write + `sync_all()` + `fs::rename` + parent-directory
/// `sync_all()` on Unix so server crashes or multi-worker restarts never reuse AEAD nonces.
pub struct FileStateStore {
    dir: PathBuf,
    in_proc_lock: Mutex<()>,
}

impl FileStateStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)
            .map_err(|e| Qlhe2Error::StatePersistence(format!("create_dir_all failed: {e}")))?;
        Ok(Self {
            dir,
            in_proc_lock: Mutex::new(()),
        })
    }

    fn state_path(&self, session_id: &[u8; 32], epoch: u32) -> PathBuf {
        let mut hex = String::with_capacity(64);
        for b in session_id {
            hex.push_str(&format!("{b:02x}"));
        }
        self.dir.join(format!("qlhe2_{hex}_{epoch}.state"))
    }

    fn lock_path(&self) -> PathBuf {
        self.dir.join(".qlhe2.lock")
    }

    fn encode_state(st: &EpochState) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0..4].copy_from_slice(&st.epoch.to_be_bytes());
        out[4..12].copy_from_slice(&st.send_seq.to_be_bytes());
        out[12..20].copy_from_slice(&st.recv_max_seq.to_be_bytes());
        out[20..28].copy_from_slice(&st.recv_bitmap.to_be_bytes());
        out[28..32].copy_from_slice(&st.failed_auth_count.to_be_bytes());
        out[32] = u8::from(st.retired);
        out
    }

    fn decode_state(raw: &[u8]) -> Result<EpochState> {
        if raw.len() != 33 || raw[32] > 1 {
            return Err(Qlhe2Error::StatePersistence("corrupt state file length".into()));
        }
        Ok(EpochState {
            epoch: u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]),
            send_seq: u64::from_be_bytes([
                raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
            ]),
            recv_max_seq: u64::from_be_bytes([
                raw[12], raw[13], raw[14], raw[15], raw[16], raw[17], raw[18], raw[19],
            ]),
            recv_bitmap: u64::from_be_bytes([
                raw[20], raw[21], raw[22], raw[23], raw[24], raw[25], raw[26], raw[27],
            ]),
            failed_auth_count: u32::from_be_bytes([raw[28], raw[29], raw[30], raw[31]]),
            retired: raw[32] != 0,
        })
    }

    fn with_locked_state<T, F>(&self, session_id: &[u8; 32], epoch: u32, f: F) -> Result<T>
    where
        F: FnOnce(&mut EpochState) -> Result<T>,
    {
        let _proc_guard = self
            .in_proc_lock
            .lock()
            .map_err(|_| Qlhe2Error::StatePersistence("file store mutex poisoned".into()))?;

        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(self.lock_path())
            .map_err(|e| Qlhe2Error::StatePersistence(format!("open lock file failed: {e}")))?;

        // Rust 1.89+ standard library cross-process exclusive file lock.
        lock_file
            .lock()
            .map_err(|e| Qlhe2Error::StatePersistence(format!("File::lock failed: {e}")))?;

        let path = self.state_path(session_id, epoch);
        let mut st = match File::open(&path) {
            Ok(file) => {
                let mut buf = Vec::with_capacity(33);
                file.take(34).read_to_end(&mut buf)
                    .map_err(|e| Qlhe2Error::StatePersistence(format!("read state failed: {e}")))?;
                Self::decode_state(&buf)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => EpochState::new(epoch),
            Err(e) => return Err(Qlhe2Error::StatePersistence(format!("open state failed: {e}"))),
        };

        if st.epoch != epoch { return Err(Qlhe2Error::StatePersistence("state epoch mismatch".into())); }
        let result = f(&mut st);

        // Always persist durable state updates (including retired flag after 64th auth failure).
        let encoded = Self::encode_state(&st);
        let tmp_path = path.with_extension("state.tmp");
        {
            let mut tmp = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|e| Qlhe2Error::StatePersistence(format!("create tmp failed: {e}")))?;
            tmp.write_all(&encoded)
                .map_err(|e| Qlhe2Error::StatePersistence(format!("write tmp failed: {e}")))?;
            tmp.sync_all()
                .map_err(|e| Qlhe2Error::StatePersistence(format!("sync tmp failed: {e}")))?;
        }
        fs::rename(&tmp_path, &path)
            .map_err(|e| Qlhe2Error::StatePersistence(format!("rename tmp failed: {e}")))?;

        #[cfg(unix)]
        {
            File::open(&self.dir).and_then(|d| d.sync_all())
                .map_err(|e| Qlhe2Error::StatePersistence(format!("sync state directory failed: {e}")))?;
        }

        let _ = lock_file.unlock();
        result
    }
}

impl StateStore for FileStateStore {
    fn next_send_seq(&self, session_id: &[u8; 32], epoch: u32, max_records: u64) -> Result<u64> {
        self.with_locked_state(session_id, epoch, |st| apply_next_send(st, max_records))
    }

    fn check_and_mark_recv(&self, session_id: &[u8; 32], epoch: u32, seq: u64) -> Result<()> {
        self.with_locked_state(session_id, epoch, |st| apply_recv_check(st, seq))
    }

    fn record_auth_failure(&self, session_id: &[u8; 32], epoch: u32, max_failures: u32) -> Result<u32> {
        self.with_locked_state(session_id, epoch, |st| apply_auth_failure(st, max_failures))
    }

    fn retire_epoch(&self, session_id: &[u8; 32], epoch: u32) -> Result<()> {
        self.with_locked_state(session_id, epoch, |st| {
            st.retired = true;
            Ok(())
        })
    }

    fn is_epoch_retired(&self, session_id: &[u8; 32], epoch: u32) -> Result<bool> {
        self.with_locked_state(session_id, epoch, |st| Ok(st.retired))
    }
}
