//! Local exclusive writer for shared saves on one trusted coordinator.
//!
//! Single-writer assumptions:
//! - One coordinator process owns this directory for its lifetime. A second live
//!   opener fails. Contenders share a local volume and never replace `owner.lock`.
//! - The coordinator serializes grant, revoke, start, store, close and fence for
//!   every save. This module is not a distributed lock service.
//! - Writer identity is a durable, monotonically increasing generation issued at
//!   start. Generations are not time leases and are never reused.
//! - Kernel locks release on crash. Recovery fences any leftover writer without
//!   a timeout, poll or lease timer. A peer cannot promote itself.
//! - Snapshots are private coordinator records. Callers authorize members before
//!   grant and never publish these bytes to unauthorized seats or standbys.
//!
//! Persist the generation and writer before returning a holder. Persist a
//! conditional snapshot before acknowledging store or close. Fail closed on
//! malformed storage. Dropping a holder does not commit or release the writer.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

const MAGIC: [u8; 4] = *b"SHSV";
const FORMAT: u8 = 1;
const FLAG_WRITER: u8 = 1;
const FLAG_RECEIPT: u8 = 2;
const MAX_BYTES: usize = 1024 * 1024;
const MAX_MEMBERS: usize = 256;
const MAX_SAVES: usize = 4096;
const HEADER: usize = 4 + 1 + 8 + 8 + 1 + 4;

/// Caller-chosen bounds. Values must be nonzero and within the module caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_members: usize,
    pub max_saves: usize,
}

/// Authorization or storage rejection. I/O failures stay in [`Error`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Busy,
    Stale,
    Forbidden,
    Conflict,
    Invalid,
    Exhausted,
    Malformed,
}

#[derive(Debug)]
pub enum Error {
    Reject(Reject),
    Io(io::Error),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Reject> for Error {
    fn from(reject: Reject) -> Self {
        Self::Reject(reject)
    }
}

/// Issued only after the new generation is durable. Copying it does not clone
/// authority; every operation rechecks the live generation and membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holder {
    pub save: u64,
    pub member: u64,
    pub generation: u64,
}

/// Committed private snapshot loaded for the exclusive writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub holder: Holder,
    pub version: u64,
    pub snapshot: Vec<u8>,
}

/// Last durable committed snapshot. Absence of a record is version 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Committed {
    pub version: u64,
    pub generation: u64,
    pub snapshot: Vec<u8>,
}

/// Terminal close result. Replaying the same close returns this value until a
/// later generation starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub save: u64,
    pub member: u64,
    pub generation: u64,
    pub version: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Writer {
    member: u64,
    generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Record {
    generation: u64,
    version: u64,
    writer: Option<Writer>,
    grants: BTreeSet<u64>,
    snapshot: Vec<u8>,
    receipt: Option<Receipt>,
}

impl Record {
    fn empty() -> Self {
        Self {
            generation: 0,
            version: 0,
            writer: None,
            grants: BTreeSet::new(),
            snapshot: Vec::new(),
            receipt: None,
        }
    }

    fn committed(&self) -> Committed {
        Committed {
            version: self.version,
            generation: self.generation,
            snapshot: self.snapshot.clone(),
        }
    }
}

struct Inner {
    dir: PathBuf,
    directory: File,
    limits: Limits,
    saves: BTreeMap<u64, Record>,
    failed: bool,
}

/// Exclusive coordinator handle for locally persisted shared saves.
pub struct SharedSave {
    inner: Mutex<Inner>,
    _owner: OwnerLock,
}

// Closing a descriptor alone can leave the lock live while a child process
// inherits a duplicate before exec. Also release it on a failed recovery.
struct OwnerLock(File);

impl Drop for OwnerLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn limits_ok(limits: Limits) -> Result<(), Reject> {
    if limits.max_bytes == 0
        || limits.max_bytes > MAX_BYTES
        || limits.max_members == 0
        || limits.max_members > MAX_MEMBERS
        || limits.max_saves == 0
        || limits.max_saves > MAX_SAVES
    {
        Err(Reject::Invalid)
    } else {
        Ok(())
    }
}

fn save_path(dir: &Path, save: u64) -> PathBuf {
    dir.join(format!("{save:016x}.bin"))
}

fn pending_path(dir: &Path, save: u64) -> PathBuf {
    dir.join(format!("{save:016x}.pending"))
}

fn parse_hex_id(hex: &str) -> Option<u64> {
    if hex.len() != 16 || !hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let save = u64::from_str_radix(hex, 16).ok()?;
    (save != 0).then_some(save)
}

fn parse_save_name(name: &str) -> Option<u64> {
    parse_hex_id(name.strip_suffix(".bin")?)
}

fn parse_pending_name(name: &str) -> Option<u64> {
    parse_hex_id(name.strip_suffix(".pending")?)
}

fn malformed() -> Error {
    Reject::Malformed.into()
}

fn record_byte_limit(limits: Limits) -> usize {
    HEADER
        .saturating_add(limits.max_members.saturating_mul(8))
        .saturating_add(4)
        .saturating_add(limits.max_bytes)
        .saturating_add(16)
        .saturating_add(24)
}

fn read_capped(path: &Path, max: usize) -> Result<Vec<u8>, Error> {
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > max as u64 {
        return Err(malformed());
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take((max as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max || bytes.len() as u64 != metadata.len() {
        return Err(malformed());
    }
    Ok(bytes)
}

fn put_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn take<'a>(bytes: &'a [u8], offset: &mut usize, n: usize) -> Result<&'a [u8], Error> {
    let end = offset.checked_add(n).ok_or_else(malformed)?;
    let slice = bytes.get(*offset..end).ok_or_else(malformed)?;
    *offset = end;
    Ok(slice)
}

fn take_u64(bytes: &[u8], offset: &mut usize) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        take(bytes, offset, 8)?.try_into().unwrap(),
    ))
}

fn take_u32(bytes: &[u8], offset: &mut usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        take(bytes, offset, 4)?.try_into().unwrap(),
    ))
}

fn encode(record: &Record) -> Vec<u8> {
    let mut buf =
        Vec::with_capacity(HEADER + record.grants.len() * 8 + 4 + record.snapshot.len() + 32);
    buf.extend_from_slice(&MAGIC);
    buf.push(FORMAT);
    put_u64(&mut buf, record.generation);
    put_u64(&mut buf, record.version);
    let mut flags = 0u8;
    if record.writer.is_some() {
        flags |= FLAG_WRITER;
    }
    if record.receipt.is_some() {
        flags |= FLAG_RECEIPT;
    }
    buf.push(flags);
    put_u32(&mut buf, record.grants.len() as u32);
    for member in &record.grants {
        put_u64(&mut buf, *member);
    }
    put_u32(&mut buf, record.snapshot.len() as u32);
    buf.extend_from_slice(&record.snapshot);
    if let Some(writer) = record.writer {
        put_u64(&mut buf, writer.member);
        put_u64(&mut buf, writer.generation);
    }
    if let Some(receipt) = record.receipt {
        put_u64(&mut buf, receipt.member);
        put_u64(&mut buf, receipt.generation);
        put_u64(&mut buf, receipt.version);
    }
    buf
}

fn decode(save: u64, bytes: &[u8], limits: Limits) -> Result<Record, Error> {
    if bytes.len() < HEADER || bytes.len() > record_byte_limit(limits) {
        return Err(malformed());
    }
    let mut offset = 0;
    if take(bytes, &mut offset, 4)? != MAGIC {
        return Err(malformed());
    }
    if take(bytes, &mut offset, 1)?[0] != FORMAT {
        return Err(malformed());
    }
    let generation = take_u64(bytes, &mut offset)?;
    let version = take_u64(bytes, &mut offset)?;
    let flags = take(bytes, &mut offset, 1)?[0];
    if flags & !(FLAG_WRITER | FLAG_RECEIPT) != 0 {
        return Err(malformed());
    }
    let grant_count = take_u32(bytes, &mut offset)? as usize;
    if grant_count > limits.max_members {
        return Err(malformed());
    }
    let mut grants = BTreeSet::new();
    let mut previous = None;
    for _ in 0..grant_count {
        let member = take_u64(bytes, &mut offset)?;
        if member == 0 || !grants.insert(member) {
            return Err(malformed());
        }
        if previous.is_some_and(|p| member <= p) {
            return Err(malformed());
        }
        previous = Some(member);
    }
    let payload_len = take_u32(bytes, &mut offset)? as usize;
    if payload_len > limits.max_bytes {
        return Err(malformed());
    }
    let snapshot = take(bytes, &mut offset, payload_len)?.to_vec();
    let writer = if flags & FLAG_WRITER != 0 {
        Some(Writer {
            member: take_u64(bytes, &mut offset)?,
            generation: take_u64(bytes, &mut offset)?,
        })
    } else {
        None
    };
    let receipt = if flags & FLAG_RECEIPT != 0 {
        Some(Receipt {
            save,
            member: take_u64(bytes, &mut offset)?,
            generation: take_u64(bytes, &mut offset)?,
            version: take_u64(bytes, &mut offset)?,
        })
    } else {
        None
    };
    if offset != bytes.len() {
        return Err(malformed());
    }
    let record = Record {
        generation,
        version,
        writer,
        grants,
        snapshot,
        receipt,
    };
    validate_record(&record, limits)?;
    Ok(record)
}

fn validate_record(record: &Record, limits: Limits) -> Result<(), Error> {
    if record.grants.len() > limits.max_members
        || record.snapshot.len() > limits.max_bytes
        || record.grants.iter().any(|&member| member == 0)
    {
        return Err(malformed());
    }
    if let Some(writer) = record.writer
        && (writer.member == 0
            || writer.generation == 0
            || writer.generation != record.generation
            || !record.grants.contains(&writer.member))
    {
        return Err(malformed());
    }
    if let Some(receipt) = record.receipt {
        if receipt.member == 0
            || receipt.generation == 0
            || receipt.generation > record.generation
            || receipt.version > record.version
        {
            return Err(malformed());
        }
        if record
            .writer
            .is_some_and(|writer| writer.generation <= receipt.generation)
        {
            return Err(malformed());
        }
    }
    if record.generation == 0 && (record.writer.is_some() || record.receipt.is_some()) {
        return Err(malformed());
    }
    Ok(())
}

fn persist(inner: &mut Inner, save: u64, record: &Record) -> Result<(), Error> {
    if inner.failed {
        return Err(malformed());
    }
    validate_record(record, inner.limits)?;
    let tmp = pending_path(&inner.dir, save);
    let dest = save_path(&inner.dir, save);
    let write = (|| -> io::Result<()> {
        let mut file = File::create(&tmp)?;
        file.write_all(&encode(record))?;
        file.sync_all()?;
        fs::rename(&tmp, &dest)?;
        Ok(())
    })();
    if let Err(error) = write {
        inner.failed = true;
        return Err(error.into());
    }
    if inner.directory.sync_all().is_err() {
        // An uncertain directory commit must never permit a second write.
        inner.failed = true;
        return Err(malformed());
    }
    inner.saves.insert(save, record.clone());
    Ok(())
}

fn load_dir(dir: &Path, limits: Limits) -> Result<BTreeMap<u64, Record>, Error> {
    let mut saves = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(malformed());
        };
        if name == "owner.lock" {
            if !entry.file_type()?.is_file() {
                return Err(malformed());
            }
            continue;
        }
        if parse_pending_name(name).is_some() {
            if !entry.file_type()?.is_file() {
                return Err(malformed());
            }
            continue;
        }
        let Some(save) = parse_save_name(name) else {
            return Err(malformed());
        };
        if !entry.file_type()?.is_file() || saves.len() >= limits.max_saves {
            return Err(malformed());
        }
        let bytes = read_capped(&entry.path(), record_byte_limit(limits))?;
        saves.insert(save, decode(save, &bytes, limits)?);
    }
    Ok(saves)
}

fn next_generation(generation: u64) -> Result<u64, Error> {
    generation
        .checked_add(1)
        .ok_or_else(|| Reject::Exhausted.into())
}

impl SharedSave {
    /// Use a dedicated durable directory. Keep this handle for the coordinator
    /// lifetime. A second live owner of the same directory fails immediately.
    pub fn open(path: impl AsRef<Path>, limits: Limits) -> Result<Self, Error> {
        limits_ok(limits)?;
        let dir = path.as_ref().to_owned();
        fs::create_dir_all(&dir)?;
        let directory = File::open(&dir)?;
        let owner = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("owner.lock"))?;
        owner.try_lock().map_err(|error| match error {
            fs::TryLockError::WouldBlock => Error::from(Reject::Busy),
            fs::TryLockError::Error(error) => Error::Io(error),
        })?;
        let owner = OwnerLock(owner);
        directory.sync_all()?;
        let mut saves = load_dir(&dir, limits)?;
        let mut inner = Inner {
            dir,
            directory,
            limits,
            saves: BTreeMap::new(),
            failed: false,
        };
        for (save, mut record) in std::mem::take(&mut saves) {
            if record.writer.take().is_some() {
                record.generation = next_generation(record.generation)?;
                persist(&mut inner, save, &record)?;
            } else {
                inner.saves.insert(save, record);
            }
        }
        Ok(Self {
            inner: Mutex::new(inner),
            _owner: owner,
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, Error> {
        self.inner.lock().map_err(|_| malformed())
    }

    fn record(inner: &Inner, save: u64) -> Record {
        inner
            .saves
            .get(&save)
            .cloned()
            .unwrap_or_else(Record::empty)
    }

    fn ensure_capacity(inner: &Inner, save: u64) -> Result<(), Error> {
        if inner.failed {
            return Err(malformed());
        }
        if save == 0 {
            return Err(Reject::Invalid.into());
        }
        if !inner.saves.contains_key(&save) && inner.saves.len() >= inner.limits.max_saves {
            return Err(Reject::Exhausted.into());
        }
        Ok(())
    }

    /// Durable membership. Each start still checks the current grant.
    pub fn grant(&self, save: u64, member: u64) -> Result<(), Error> {
        if member == 0 {
            return Err(Reject::Invalid.into());
        }
        let mut inner = self.lock()?;
        Self::ensure_capacity(&inner, save)?;
        let mut record = Self::record(&inner, save);
        if record.grants.contains(&member) {
            return Ok(());
        }
        if record.grants.len() >= inner.limits.max_members {
            return Err(Reject::Exhausted.into());
        }
        record.grants.insert(member);
        persist(&mut inner, save, &record)
    }

    /// Revoke access. If that member holds the writer, fence the generation so
    /// later stores cannot commit.
    pub fn revoke(&self, save: u64, member: u64) -> Result<(), Error> {
        if member == 0 {
            return Err(Reject::Invalid.into());
        }
        let mut inner = self.lock()?;
        Self::ensure_capacity(&inner, save)?;
        let mut record = Self::record(&inner, save);
        let granted = record.grants.remove(&member);
        let holding = record.writer.is_some_and(|writer| writer.member == member);
        if !granted && !holding {
            return Ok(());
        }
        if holding {
            record.writer = None;
            record.generation = next_generation(record.generation)?;
        }
        persist(&mut inner, save, &record)
    }

    /// Authorize one start, acquire the exclusive writer and load the committed
    /// version. Concurrent starts for the same save yield one holder.
    pub fn start(&self, save: u64, member: u64) -> Result<Opened, Error> {
        if member == 0 {
            return Err(Reject::Invalid.into());
        }
        let mut inner = self.lock()?;
        Self::ensure_capacity(&inner, save)?;
        let mut record = Self::record(&inner, save);
        if !record.grants.contains(&member) {
            return Err(Reject::Forbidden.into());
        }
        if record.writer.is_some() {
            return Err(Reject::Busy.into());
        }
        let generation = next_generation(record.generation)?;
        record.generation = generation;
        record.writer = Some(Writer { member, generation });
        persist(&mut inner, save, &record)?;
        Ok(Opened {
            holder: Holder {
                save,
                member,
                generation,
            },
            version: record.version,
            snapshot: record.snapshot,
        })
    }

    fn replay_receipt(record: &Record, holder: Holder) -> Option<Result<Receipt, Error>> {
        if record.writer.is_some() {
            return None;
        }
        let receipt = record.receipt?;
        if receipt.save != holder.save
            || receipt.member != holder.member
            || receipt.generation != holder.generation
            || record.generation != holder.generation
        {
            return None;
        }
        if !record.grants.contains(&holder.member) {
            return Some(Err(Reject::Forbidden.into()));
        }
        Some(Ok(receipt))
    }

    fn live_writer(record: &Record, holder: Holder) -> Result<(), Error> {
        match record.writer {
            Some(writer)
                if writer.generation == holder.generation
                    && writer.member == holder.member
                    && record.generation == holder.generation =>
            {
                if record.grants.contains(&holder.member) {
                    Ok(())
                } else {
                    Err(Reject::Forbidden.into())
                }
            }
            _ => Err(Reject::Stale.into()),
        }
    }

    /// Conditional durable store. The expected version must match. A stale or
    /// revoked holder cannot overwrite the committed snapshot.
    pub fn store(&self, holder: Holder, expected: u64, snapshot: &[u8]) -> Result<u64, Error> {
        let mut inner = self.lock()?;
        Self::ensure_capacity(&inner, holder.save)?;
        if snapshot.len() > inner.limits.max_bytes {
            return Err(Reject::Invalid.into());
        }
        let mut record = Self::record(&inner, holder.save);
        Self::live_writer(&record, holder)?;
        if record.version != expected {
            return Err(Reject::Conflict.into());
        }
        let version = expected.checked_add(1).ok_or(Reject::Exhausted)?;
        record.version = version;
        record.snapshot = snapshot.to_vec();
        persist(&mut inner, holder.save, &record)?;
        Ok(version)
    }

    /// Explicit last-exit close. `final_snapshot` conditionally stores when
    /// present. Repeating the same close returns the original receipt.
    pub fn close(
        &self,
        holder: Holder,
        expected: u64,
        final_snapshot: Option<&[u8]>,
    ) -> Result<Receipt, Error> {
        let mut inner = self.lock()?;
        Self::ensure_capacity(&inner, holder.save)?;
        let mut record = Self::record(&inner, holder.save);
        if let Some(result) = Self::replay_receipt(&record, holder) {
            return result;
        }
        Self::live_writer(&record, holder)?;
        if let Some(snapshot) = final_snapshot {
            if snapshot.len() > inner.limits.max_bytes {
                return Err(Reject::Invalid.into());
            }
            if record.version != expected {
                return Err(Reject::Conflict.into());
            }
            record.version = expected.checked_add(1).ok_or(Reject::Exhausted)?;
            record.snapshot = snapshot.to_vec();
        }
        let receipt = Receipt {
            save: holder.save,
            member: holder.member,
            generation: holder.generation,
            version: record.version,
        };
        record.writer = None;
        record.receipt = Some(receipt);
        persist(&mut inner, holder.save, &record)?;
        Ok(receipt)
    }

    /// Coordinator fence after a lost holder. Does not use a timer. The next
    /// start receives a strictly newer generation.
    pub fn fence(&self, save: u64) -> Result<u64, Error> {
        let mut inner = self.lock()?;
        Self::ensure_capacity(&inner, save)?;
        let mut record = Self::record(&inner, save);
        if record.writer.is_none() {
            return Ok(record.generation);
        }
        record.writer = None;
        record.generation = next_generation(record.generation)?;
        persist(&mut inner, save, &record)?;
        Ok(record.generation)
    }

    /// Read the last durable snapshot. This does not grant write authority.
    pub fn committed(&self, save: u64) -> Result<Committed, Error> {
        let inner = self.lock()?;
        if inner.failed {
            return Err(malformed());
        }
        if save == 0 {
            return Err(Reject::Invalid.into());
        }
        Ok(Self::record(&inner, save).committed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;

    fn limits() -> Limits {
        Limits {
            max_bytes: 32,
            max_members: 4,
            max_saves: 4,
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "sdk-shared-save-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn reject(error: Error) -> Reject {
        match error {
            Error::Reject(reject) => reject,
            Error::Io(error) => panic!("io: {error}"),
        }
    }

    #[test]
    fn exclusive_writer_versioned_close_and_restart() {
        let dir = temp_dir("basic");
        let store = SharedSave::open(&dir, limits()).unwrap();
        store.grant(1, 7).unwrap();
        let opened = store.start(1, 7).unwrap();
        assert_eq!(opened.version, 0);
        assert!(opened.snapshot.is_empty());
        assert_eq!(reject(store.start(1, 7).err().unwrap()), Reject::Busy);
        assert_eq!(store.store(opened.holder, 0, b"one").unwrap(), 1);
        assert_eq!(
            reject(store.store(opened.holder, 0, b"stale").err().unwrap()),
            Reject::Conflict
        );
        let receipt = store.close(opened.holder, 1, Some(b"final")).unwrap();
        assert_eq!(
            receipt,
            Receipt {
                save: 1,
                member: 7,
                generation: opened.holder.generation,
                version: 2
            }
        );
        assert_eq!(
            store.close(opened.holder, 2, Some(b"other")).unwrap(),
            receipt
        );
        assert_eq!(store.committed(1).unwrap().snapshot, b"final");
        assert_eq!(
            reject(store.store(opened.holder, 2, b"late").err().unwrap()),
            Reject::Stale
        );
        drop(store);

        let store = SharedSave::open(&dir, limits()).unwrap();
        let committed = store.committed(1).unwrap();
        assert_eq!(committed.version, 2);
        assert_eq!(committed.snapshot, b"final");
        assert!(committed.generation >= receipt.generation);
        store.grant(1, 8).unwrap();
        let next = store.start(1, 8).unwrap();
        assert_eq!(next.snapshot, b"final");
        assert!(next.holder.generation > receipt.generation);
        store.close(next.holder, next.version, None).unwrap();
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_start_and_open_race() {
        let dir = temp_dir("race");
        let store = Arc::new(SharedSave::open(&dir, limits()).unwrap());
        store.grant(1, 1).unwrap();
        store.grant(1, 2).unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Busy
        );
        let barrier = Arc::new(Barrier::new(2));
        let spawn = |member| {
            let store = store.clone();
            let barrier = barrier.clone();
            thread::spawn(move || {
                barrier.wait();
                store.start(1, member)
            })
        };
        let a = spawn(1);
        let b = spawn(2);
        let ra = a.join().unwrap();
        let rb = b.join().unwrap();
        let wins = [ra.is_ok(), rb.is_ok()];
        assert_eq!(wins.iter().filter(|ok| **ok).count(), 1);
        let err = if ra.is_err() {
            ra.err().unwrap()
        } else {
            rb.err().unwrap()
        };
        assert_eq!(reject(err), Reject::Busy);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn revoke_fences_writer_and_restart_accepts_another_member() {
        let dir = temp_dir("revoke");
        let store = SharedSave::open(&dir, limits()).unwrap();
        store.grant(1, 1).unwrap();
        store.grant(1, 2).unwrap();
        let first = store.start(1, 1).unwrap();
        store.store(first.holder, 0, b"held").unwrap();
        store.revoke(1, 1).unwrap();
        assert_eq!(
            reject(store.store(first.holder, 1, b"nope").err().unwrap()),
            Reject::Stale
        );
        assert_eq!(
            reject(store.close(first.holder, 1, Some(b"nope")).err().unwrap()),
            Reject::Stale
        );
        assert_eq!(store.committed(1).unwrap().snapshot, b"held");
        drop(store);

        let store = SharedSave::open(&dir, limits()).unwrap();
        assert_eq!(reject(store.start(1, 1).err().unwrap()), Reject::Forbidden);
        let second = store.start(1, 2).unwrap();
        assert_eq!(second.snapshot, b"held");
        assert!(second.holder.generation > first.holder.generation);
        store
            .close(second.holder, second.version, Some(b"next"))
            .unwrap();
        assert_eq!(store.committed(1).unwrap().snapshot, b"next");
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn crash_during_save_fences_generation_without_losing_commit() {
        let dir = temp_dir("crash");
        let store = SharedSave::open(&dir, limits()).unwrap();
        store.grant(1, 3).unwrap();
        store.grant(1, 4).unwrap();
        let first = store.start(1, 3).unwrap();
        store.store(first.holder, 0, b"ok").unwrap();
        drop(store);

        let store = SharedSave::open(&dir, limits()).unwrap();
        assert_eq!(
            reject(store.store(first.holder, 1, b"zombie").err().unwrap()),
            Reject::Stale
        );
        let committed = store.committed(1).unwrap();
        assert_eq!(committed.snapshot, b"ok");
        assert!(committed.generation > first.holder.generation);
        let next = store.start(1, 4).unwrap();
        assert_eq!(next.snapshot, b"ok");
        store
            .store(next.holder, next.version, b"recovered")
            .unwrap();
        store.close(next.holder, next.version + 1, None).unwrap();
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn malformed_storage_fails_closed_and_bounds_hold() {
        let dir = temp_dir("bad");
        assert_eq!(
            reject(
                SharedSave::open(
                    &dir,
                    Limits {
                        max_bytes: 0,
                        max_members: 1,
                        max_saves: 1
                    }
                )
                .err()
                .unwrap()
            ),
            Reject::Invalid
        );
        let store = SharedSave::open(&dir, limits()).unwrap();
        store.grant(1, 1).unwrap();
        let opened = store.start(1, 1).unwrap();
        assert_eq!(
            reject(store.store(opened.holder, 0, &[0; 33]).err().unwrap()),
            Reject::Invalid
        );
        store.close(opened.holder, 0, None).unwrap();
        drop(store);

        fs::write(dir.join(format!("{:016x}.bin", 1)), b"SHSV\x01torn").unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Malformed
        );
        fs::remove_file(dir.join(format!("{:016x}.bin", 1))).unwrap();
        fs::write(dir.join("notes.txt"), b"nope").unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Malformed
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unauthorized_start_and_explicit_fence() {
        let dir = temp_dir("auth");
        let store = SharedSave::open(&dir, limits()).unwrap();
        assert_eq!(reject(store.start(1, 9).err().unwrap()), Reject::Forbidden);
        store.grant(1, 9).unwrap();
        let opened = store.start(1, 9).unwrap();
        let fenced = store.fence(1).unwrap();
        assert!(fenced > opened.holder.generation);
        assert_eq!(
            reject(store.store(opened.holder, 0, b"x").err().unwrap()),
            Reject::Stale
        );
        store.grant(1, 10).unwrap();
        let next = store.start(1, 10).unwrap();
        assert_eq!(next.holder.generation, fenced + 1);
        store.close(next.holder, 0, None).unwrap();
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn duplicate_receipt_survives_restart_and_rejects_unauthorized() {
        let dir = temp_dir("receipt");
        let store = SharedSave::open(&dir, limits()).unwrap();
        store.grant(1, 1).unwrap();
        store.grant(1, 2).unwrap();
        let opened = store.start(1, 1).unwrap();
        let receipt = store.close(opened.holder, 0, Some(b"done")).unwrap();
        assert_eq!(
            store.close(opened.holder, 0, Some(b"again")).unwrap(),
            receipt
        );
        assert_eq!(store.committed(1).unwrap().snapshot, b"done");
        let stranger = Holder {
            save: 1,
            member: 2,
            generation: opened.holder.generation,
        };
        assert_eq!(
            reject(store.close(stranger, 1, Some(b"steal")).err().unwrap()),
            Reject::Stale
        );
        store.revoke(1, 1).unwrap();
        assert_eq!(
            reject(store.close(opened.holder, 1, None).err().unwrap()),
            Reject::Forbidden
        );
        assert_eq!(store.committed(1).unwrap().snapshot, b"done");
        drop(store);

        let store = SharedSave::open(&dir, limits()).unwrap();
        assert_eq!(store.committed(1).unwrap().snapshot, b"done");
        assert_eq!(
            reject(store.close(opened.holder, 1, None).err().unwrap()),
            Reject::Forbidden
        );
        store.grant(1, 1).unwrap();
        assert_eq!(
            store.close(opened.holder, 1, Some(b"replay")).unwrap(),
            receipt
        );
        assert_eq!(store.committed(1).unwrap().snapshot, b"done");
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn duplicated_descriptor_does_not_delay_handoff() {
        let dir = temp_dir("handoff");
        let first = SharedSave::open(&dir, limits()).unwrap();
        let inherited = first._owner.0.try_clone().unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Busy
        );
        drop(first);
        let second = SharedSave::open(&dir, limits()).unwrap();
        drop(inherited);
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Busy
        );
        drop(second);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn oversized_and_truncated_records_fail_closed_on_restart() {
        let dir = temp_dir("bounds");
        let store = SharedSave::open(&dir, limits()).unwrap();
        store.grant(1, 1).unwrap();
        let opened = store.start(1, 1).unwrap();
        store.close(opened.holder, 0, Some(b"kept")).unwrap();
        drop(store);

        let path = dir.join(format!("{:016x}.bin", 1));
        let original = fs::read(&path).unwrap();
        fs::write(&path, &original[..original.len() / 2]).unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Malformed
        );
        fs::write(&path, vec![0; record_byte_limit(limits()) + 1]).unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Malformed
        );
        fs::write(&path, original).unwrap();
        let store = SharedSave::open(&dir, limits()).unwrap();
        assert_eq!(store.committed(1).unwrap().snapshot, b"kept");
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn leftover_pending_never_replaces_or_repairs_committed_state() {
        let dir = temp_dir("pending");
        let store = SharedSave::open(&dir, limits()).unwrap();
        store.grant(1, 1).unwrap();
        let opened = store.start(1, 1).unwrap();
        store.close(opened.holder, 0, Some(b"kept")).unwrap();
        drop(store);

        let path = dir.join(format!("{:016x}.bin", 1));
        let original = fs::read(&path).unwrap();
        fs::write(dir.join(format!("{:016x}.pending", 1)), b"torn-pending").unwrap();
        let store = SharedSave::open(&dir, limits()).unwrap();
        assert_eq!(store.committed(1).unwrap().snapshot, b"kept");
        drop(store);

        fs::write(&path, b"SHSV\x01torn").unwrap();
        fs::write(dir.join(format!("{:016x}.pending", 1)), &original).unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Malformed
        );
        fs::write(&path, original).unwrap();
        fs::create_dir(dir.join("notes.pending")).unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Malformed
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restart_rejects_trailing_bytes_and_excess_saves() {
        let dir = temp_dir("corrupt");
        let store = SharedSave::open(&dir, limits()).unwrap();
        store.grant(1, 1).unwrap();
        store.grant(2, 1).unwrap();
        store.grant(3, 1).unwrap();
        store.grant(4, 1).unwrap();
        drop(store);

        let path = dir.join(format!("{:016x}.bin", 1));
        let mut bytes = fs::read(&path).unwrap();
        bytes.push(0);
        fs::write(&path, &bytes).unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Malformed
        );
        bytes.pop();
        fs::write(&path, &bytes).unwrap();
        fs::copy(&path, dir.join(format!("{:016x}.bin", 5))).unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Malformed
        );
        fs::remove_file(dir.join(format!("{:016x}.bin", 5))).unwrap();
        let store = SharedSave::open(&dir, limits()).unwrap();
        assert_eq!(store.committed(1).unwrap().version, 0);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bounded_decode_rejects_oversized_counts_and_payloads() {
        let dir = temp_dir("decode-bounds");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{:016x}.bin", 1));
        let mut huge_grants = Vec::new();
        huge_grants.extend_from_slice(b"SHSV");
        huge_grants.push(FORMAT);
        huge_grants.extend_from_slice(&1u64.to_le_bytes());
        huge_grants.extend_from_slice(&0u64.to_le_bytes());
        huge_grants.push(0);
        huge_grants.extend_from_slice(&1000u32.to_le_bytes());
        fs::write(&path, &huge_grants).unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Malformed
        );

        let mut huge_payload = Vec::new();
        huge_payload.extend_from_slice(b"SHSV");
        huge_payload.push(FORMAT);
        huge_payload.extend_from_slice(&1u64.to_le_bytes());
        huge_payload.extend_from_slice(&0u64.to_le_bytes());
        huge_payload.push(0);
        huge_payload.extend_from_slice(&0u32.to_le_bytes());
        huge_payload.extend_from_slice(&1000u32.to_le_bytes());
        fs::write(&path, &huge_payload).unwrap();
        assert_eq!(
            reject(SharedSave::open(&dir, limits()).err().unwrap()),
            Reject::Malformed
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn receipt_replay_stops_after_later_generation_and_hides_from_others() {
        let dir = temp_dir("receipt-fence");
        let store = SharedSave::open(&dir, limits()).unwrap();
        store.grant(1, 1).unwrap();
        store.grant(1, 2).unwrap();
        let first = store.start(1, 1).unwrap();
        assert_eq!(
            reject(
                store
                    .close(
                        Holder {
                            save: 1,
                            member: 2,
                            generation: first.holder.generation,
                        },
                        0,
                        Some(b"steal"),
                    )
                    .err()
                    .unwrap()
            ),
            Reject::Stale
        );
        store.close(first.holder, 0, Some(b"done")).unwrap();
        assert_eq!(store.committed(1).unwrap().snapshot, b"done");
        let second = store.start(1, 2).unwrap();
        assert_eq!(
            reject(store.close(first.holder, 1, Some(b"replay")).err().unwrap()),
            Reject::Stale
        );
        assert_eq!(store.committed(1).unwrap().snapshot, b"done");
        store.close(second.holder, second.version, None).unwrap();
        assert_eq!(
            reject(store.close(first.holder, 1, None).err().unwrap()),
            Reject::Stale
        );
        drop(store);

        let store = SharedSave::open(&dir, limits()).unwrap();
        assert_eq!(store.committed(1).unwrap().snapshot, b"done");
        assert_eq!(
            reject(store.close(first.holder, 1, Some(b"replay")).err().unwrap()),
            Reject::Stale
        );
        assert_eq!(
            store
                .close(second.holder, second.version, Some(b"other"))
                .unwrap(),
            Receipt {
                save: 1,
                member: 2,
                generation: second.holder.generation,
                version: second.version,
            }
        );
        assert_eq!(store.committed(1).unwrap().snapshot, b"done");
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
}
