//! Ordered group commit under a local coordinator lease. A successful reply
//! follows sync_all. A torn final record cannot have been acknowledged.
use crate::admission::Admissions;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Write},
    path::Path,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

const MAGIC: [u8; 4] = *b"POSB";
const VERSION: u8 = 1;
const HEADER_LEN: u64 = 5;
const MAX_PAYLOAD: usize = 1024 * 1024;

type Value = Option<Vec<u8>>;
struct Request {
    key: u128,
    write: Value,
    valid: Box<dyn FnOnce() -> bool + Send>,
    reply: Reply,
}

enum Reply {
    Plain(oneshot::Sender<Value>),
    Timed(Instant, oneshot::Sender<TimedReceipt>),
}

/// Monotonic boundaries for one successful ordered operation. A group shares
/// the same persistence interval. Measure task resumption at the consumer.
pub struct TimedReceipt {
    pub value: Option<Vec<u8>>,
    pub queued: Instant,
    pub picked: Instant,
    pub flush_started: Instant,
    pub durable: Instant,
    pub notified: Instant,
}

fn append_record(buf: &mut Vec<u8>, key: u128, value: &[u8]) -> io::Result<()> {
    if value.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "value length exceeds 1 MiB",
        ));
    }
    buf.extend_from_slice(&key.to_le_bytes());
    buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
    buf.extend_from_slice(value);
    Ok(())
}

fn write_header(file: &mut File) -> io::Result<()> {
    file.write_all(&MAGIC)?;
    file.write_all(&[VERSION])?;
    file.sync_all()
}

fn recover(path: &Path) -> io::Result<(BTreeMap<u128, Vec<u8>>, usize)> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(path)?;
    let file_len = file.metadata()?.len();
    if file_len == 0 {
        write_header(&mut file)?;
        return Ok((BTreeMap::new(), 0));
    }

    let mut values = BTreeMap::new();
    let mut records = 0usize;
    let mut good_end = HEADER_LEN;
    {
        let mut reader = BufReader::new(&file);
        let mut magic = [0u8; 4];
        let mut version = [0u8; 1];
        match reader.read_exact(&mut magic) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                drop(reader);
                file.set_len(0)?;
                write_header(&mut file)?;
                return Ok((BTreeMap::new(), 0));
            }
            Err(e) => return Err(e),
        }
        match reader.read_exact(&mut version) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                drop(reader);
                file.set_len(0)?;
                write_header(&mut file)?;
                return Ok((BTreeMap::new(), 0));
            }
            Err(e) => return Err(e),
        }
        if magic != MAGIC || version[0] != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid positions header",
            ));
        }

        loop {
            let mut key_buf = [0u8; 16];
            match reader.read_exact(&mut key_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
            let mut len_buf = [0u8; 4];
            match reader.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
            let len = u32::from_le_bytes(len_buf) as usize;
            if len > MAX_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "value length exceeds 1 MiB",
                ));
            }
            let mut payload = vec![0u8; len];
            if len > 0 {
                match reader.read_exact(&mut payload) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e),
                }
            }
            values.insert(u128::from_le_bytes(key_buf), payload);
            records += 1;
            good_end += 16 + 4 + len as u64;
        }
    }
    if good_end < file_len {
        file.set_len(good_end)?;
    }
    Ok((values, records))
}

#[derive(Clone)]
pub struct Checkpoints(mpsc::SyncSender<Request>);
impl Checkpoints {
    pub fn open(owner: Arc<Mutex<Admissions>>) -> io::Result<Self> {
        let dir = owner.lock().unwrap().dir.clone();
        let path = dir.join("positions.bin");
        let directory = File::open(&dir)?;
        directory.sync_all()?;
        let (mut values, mut lines) = recover(&path)?;
        let mut log = OpenOptions::new().create(true).append(true).open(&path)?;
        let (tx, rx) = mpsc::sync_channel::<Request>(8192);
        std::thread::Builder::new()
            .name("checkpoint-writer".into())
            .spawn(move || {
                let _lease = owner;
                let mut replies = Vec::with_capacity(1024);
                let mut batch = Vec::new();
                let mut run = || -> io::Result<()> {
                    while let Ok(first) = rx.recv() {
                        replies.clear();
                        batch.clear();
                        let deadline = std::time::Instant::now() + Duration::from_millis(4);
                        let mut next = Some(first);
                        while let Some(r) = next {
                            let picked = matches!(r.reply, Reply::Timed(..)).then(Instant::now);
                            if (r.valid)() {
                                if let Some(value) = r.write {
                                    append_record(&mut batch, r.key, &value)?;
                                    lines += 1;
                                    values.insert(r.key, value);
                                }
                                replies.push((r.reply, values.get(&r.key).cloned(), picked));
                            }
                            if replies.len() >= 1024 {
                                break;
                            }
                            next = rx.try_recv().ok().or_else(|| {
                                if batch.is_empty() {
                                    return None;
                                }
                                rx.recv_timeout(
                                    deadline.checked_duration_since(std::time::Instant::now())?,
                                )
                                .ok()
                            });
                        }
                        let measured = replies.iter().any(|r| r.2.is_some());
                        let flush_started = measured.then(Instant::now);
                        if !batch.is_empty() {
                            if lines > 8192 + 2 * values.len() {
                                let tmp = dir.join("positions.pending");
                                let mut file = File::create(&tmp)?;
                                {
                                    let mut out = BufWriter::new(&mut file);
                                    out.write_all(&MAGIC)?;
                                    out.write_all(&[VERSION])?;
                                    for (key, value) in &values {
                                        out.write_all(&key.to_le_bytes())?;
                                        out.write_all(&(value.len() as u32).to_le_bytes())?;
                                        out.write_all(value)?;
                                    }
                                    out.flush()?;
                                }
                                file.sync_all()?;
                                fs::rename(tmp, &path)?;
                                directory.sync_all()?;
                                log = OpenOptions::new().append(true).open(&path)?;
                                lines = values.len();
                            } else {
                                log.write_all(&batch)?;
                                log.sync_all()?;
                            }
                        }
                        let durable = measured.then(Instant::now);
                        for (reply, value, picked) in replies.drain(..) {
                            match reply {
                                Reply::Plain(tx) => {
                                    let _ = tx.send(value);
                                }
                                Reply::Timed(queued, tx) => {
                                    let _ = tx.send(TimedReceipt {
                                        value,
                                        queued,
                                        picked: picked.unwrap(),
                                        flush_started: flush_started.unwrap(),
                                        durable: durable.unwrap(),
                                        notified: Instant::now(),
                                    });
                                }
                            }
                        }
                    }
                    Ok(())
                };
                if let Err(error) = run() {
                    eprintln!("checkpoint writer stopped: {}", error.kind())
                }
            })?;
        Ok(Self(tx))
    }
    /// Check live ownership on the writer thread, in operation order. Outer None
    /// means unavailable or superseded. Inner None means no saved state.
    pub async fn access(
        &self,
        key: u128,
        write: Value,
        valid: impl FnOnce() -> bool + Send + 'static,
    ) -> Option<Value> {
        self.submit(key, write, valid)?.await.ok()
    }

    /// Same ordering and failure semantics as submit, with queue, batch,
    /// persistence and notification boundaries for instrumented consumers.
    pub fn submit_timed(
        &self,
        key: u128,
        write: Option<Vec<u8>>,
        valid: impl FnOnce() -> bool + Send + 'static,
    ) -> Option<oneshot::Receiver<TimedReceipt>> {
        let (tx, rx) = oneshot::channel();
        self.0
            .try_send(Request {
                key,
                write,
                valid: Box::new(valid),
                reply: Reply::Timed(Instant::now(), tx),
            })
            .ok()?;
        Some(rx)
    }

    /// Enqueue immediately so simulation and encoding can overlap disk I/O.
    /// Await the receipt before acknowledging progress. Dropping a receipt
    /// does not cancel its write. A later receipt covers earlier ordered writes
    /// that passed their ownership checks.
    pub fn submit(
        &self,
        key: u128,
        write: Option<Vec<u8>>,
        valid: impl FnOnce() -> bool + Send + 'static,
    ) -> Option<oneshot::Receiver<Option<Vec<u8>>>> {
        let (reply, receive) = oneshot::channel();
        self.0
            .try_send(Request {
                key,
                write,
                valid: Box::new(valid),
                reply: Reply::Plain(reply),
            })
            .ok()?;
        Some(receive)
    }
}

#[cfg(test)]
fn seed_positions(path: &Path, records: impl IntoIterator<Item = (u128, Vec<u8>)>) {
    let mut data = Vec::new();
    data.extend_from_slice(&MAGIC);
    data.push(VERSION);
    for (key, value) in records {
        data.extend_from_slice(&key.to_le_bytes());
        data.extend_from_slice(&(value.len() as u32).to_le_bytes());
        data.extend_from_slice(&value);
    }
    fs::write(path, data).unwrap();
}

#[tokio::test]
async fn restart_fences_stale_writer_and_discards_torn_tail() {
    let dir = std::env::temp_dir().join(format!("checkpoints-{}", std::process::id()));
    let open = |owner| Checkpoints::open(Arc::new(Mutex::new(owner))).unwrap();
    let owner = Admissions::open(&dir).unwrap();
    seed_positions(
        &dir.join("positions.bin"),
        std::iter::repeat_with(|| (1u128, vec![7u8])).take(8200),
    );
    let store = open(owner);
    assert_eq!(
        store.access(u128::MAX, Some(vec![1]), || true).await,
        Some(Some(vec![1]))
    );
    assert_eq!(store.access(u128::MAX, Some(vec![2]), || false).await, None);
    let r = store
        .submit_timed(u128::MAX, Some(vec![1]), || true)
        .unwrap()
        .await
        .unwrap();
    assert_eq!(r.value, Some(vec![1]));
    assert!(
        r.queued <= r.picked
            && r.picked <= r.flush_started
            && r.flush_started <= r.durable
            && r.durable <= r.notified
    );
    assert!(
        store
            .submit_timed(1, None, || false)
            .unwrap()
            .await
            .is_err()
    );
    drop(store);
    let owner = Admissions::wait_for_owner(&dir).unwrap();
    OpenOptions::new()
        .append(true)
        .open(dir.join("positions.bin"))
        .unwrap()
        .write_all(b"partial")
        .unwrap();
    let store = open(owner);
    assert_eq!(
        store.access(u128::MAX, None, || true).await,
        Some(Some(vec![1]))
    );
    assert_eq!(store.access(2, None, || true).await, Some(None));
    assert_eq!(store.access(1, None, || true).await, Some(Some(vec![7])));
    assert!(fs::metadata(dir.join("positions.bin")).unwrap().len() < 128);
    drop(store);
    drop(Admissions::wait_for_owner(&dir).unwrap());
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn truncates_torn_final_record_only() {
    let dir = std::env::temp_dir().join(format!("checkpoints-torn-{}", std::process::id()));
    let owner = Admissions::open(&dir).unwrap();
    let path = dir.join("positions.bin");
    seed_positions(&path, [(1u128, vec![9u8])]);
    let good_len = fs::metadata(&path).unwrap().len();
    OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(&[0u8; 10])
        .unwrap();
    let store = Checkpoints::open(Arc::new(Mutex::new(owner))).unwrap();
    assert_eq!(store.access(1, None, || true).await, Some(Some(vec![9])));
    assert_eq!(fs::metadata(&path).unwrap().len(), good_len);
    drop(store);
    drop(Admissions::wait_for_owner(&dir).unwrap());
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn rejects_invalid_header_and_excessive_length() {
    let dir = std::env::temp_dir().join(format!("checkpoints-reject-{}", std::process::id()));
    let owner = Admissions::open(&dir).unwrap();
    fs::write(dir.join("positions.bin"), b"BAD!\x01").unwrap();
    assert!(Checkpoints::open(Arc::new(Mutex::new(owner))).is_err());
    drop(Admissions::wait_for_owner(&dir).unwrap());

    let owner = Admissions::open(&dir).unwrap();
    let mut data = Vec::new();
    data.extend_from_slice(&MAGIC);
    data.push(VERSION);
    data.extend_from_slice(&1u128.to_le_bytes());
    data.extend_from_slice(&((MAX_PAYLOAD as u32) + 1).to_le_bytes());
    fs::write(dir.join("positions.bin"), data).unwrap();
    assert!(Checkpoints::open(Arc::new(Mutex::new(owner))).is_err());
    drop(Admissions::wait_for_owner(&dir).unwrap());
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn empty_positions_bin_opens_clean() {
    let dir = std::env::temp_dir().join(format!("checkpoints-empty-{}", std::process::id()));
    let store = Checkpoints::open(Arc::new(Mutex::new(Admissions::open(&dir).unwrap()))).unwrap();
    assert_eq!(store.access(1, None, || true).await, Some(None));
    assert_eq!(
        store.access(1, Some(vec![3]), || true).await,
        Some(Some(vec![3]))
    );
    drop(store);
    drop(Admissions::wait_for_owner(&dir).unwrap());
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn dropping_receipt_keeps_write_order() {
    let dir = std::env::temp_dir().join(format!("ordered-checkpoints-{}", std::process::id()));
    let store = Checkpoints::open(Arc::new(Mutex::new(Admissions::open(&dir).unwrap()))).unwrap();
    drop(store.submit(1, Some(vec![1]), || true).unwrap());
    let second = store.submit(2, Some(vec![2]), || true).unwrap();
    assert_eq!(second.await.unwrap(), Some(vec![2]));
    assert_eq!(store.access(1, None, || true).await, Some(Some(vec![1])));
    drop(store);
    drop(Admissions::wait_for_owner(&dir).unwrap());
    fs::remove_dir_all(dir).unwrap();
}
