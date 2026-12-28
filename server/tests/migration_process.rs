// Cross-process Coordinator restore. Parent is the only CAS store; children use pipes.
use multiplayer_server::authority::Owner;
use multiplayer_server::migration::{Command, Coordinator, Grant, Initial, Reject};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command as Proc, Stdio},
};

const REL: &[u8] = b"rel-a";
const SCH: &[u8] = b"sch-a";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Frame {
    owner: Owner,
    tick: u64,
    clock: u64,
    applied: u64,
    state: Vec<u8>,
    pending: Vec<Command>,
}
#[derive(Serialize, Deserialize)]
struct CasReq {
    expected: Option<Vec<u8>>,
    next: Vec<u8>,
}

struct Store {
    path: PathBuf,
}
impl Store {
    fn open(dir: &Path) -> Self {
        Self {
            path: dir.join("record.bin"),
        }
    }
    fn load(&self) -> Vec<u8> {
        fs::read(&self.path).unwrap()
    }
    fn cas(&self, expected: Option<&[u8]>, next: &[u8]) -> Result<(), Reject> {
        if fs::read(&self.path).ok().as_deref() != expected {
            return Err(Reject::Stale);
        }
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, next).map_err(|_| Reject::Unavailable)?;
        fs::rename(&tmp, &self.path).map_err(|_| Reject::Unavailable)
    }
}
fn cas<'a>(s: &'a Store) -> impl FnMut(Option<&[u8]>, &[u8]) -> Result<(), Reject> + 'a {
    move |e, n| s.cas(e, n)
}

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn isolated(tag: &str) -> Dir {
    let path = std::env::temp_dir().join(format!("migration-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).unwrap();
    Dir(path)
}
fn spawn(test: &str, extra: &[(&str, String)]) -> (Child, BufReader<ChildStdout>) {
    let mut cmd = Proc::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", test, "--nocapture"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    for (k, v) in extra {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let reader = BufReader::new(child.stdout.take().unwrap());
    (child, reader)
}
fn read_prefixed(reader: &mut BufReader<ChildStdout>, prefix: &str) -> String {
    loop {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        if let Some((_, rest)) = line.split_once(prefix) {
            return rest.trim().to_string();
        }
    }
}

struct Worker(Child, BufReader<ChildStdout>);
impl Worker {
    fn spawn() -> Self {
        let (child, reader) = spawn("worker", &[("MIGRATION_TEST_WORKER", "1".into())]);
        Self(child, reader)
    }
    fn send(&mut self, op: &str, frame: &Frame) -> Frame {
        writeln!(
            self.0.stdin.as_mut().unwrap(),
            "{}",
            serde_json::to_string(&(op, frame)).unwrap()
        )
        .unwrap();
        serde_json::from_str(&read_prefixed(&mut self.1, "FRAME ")).unwrap()
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn live_frame(coord: &Coordinator, applied: u64) -> Frame {
    Frame {
        owner: coord.owner(),
        tick: coord.tick(),
        clock: coord.clock(),
        applied,
        state: coord.checkpoint().to_vec(),
        pending: coord
            .suffix()
            .iter()
            .filter(|c| c.global > applied)
            .cloned()
            .collect(),
    }
}
fn accept_pair(coord: &mut Coordinator, store: &Store, g1: Grant, g2: Grant, seq: u64, now: u64) {
    coord
        .accept(
            g1,
            seq,
            format!("a{seq}").into_bytes(),
            now,
            &mut cas(store),
        )
        .unwrap();
    coord
        .accept(
            g2,
            seq,
            format!("b{seq}").into_bytes(),
            now,
            &mut cas(store),
        )
        .unwrap();
}
fn boot(store: &Store, worker: u64) -> Coordinator {
    Coordinator::create(
        7,
        worker,
        &[1, 2],
        Initial {
            release: REL.to_vec(),
            schema: SCH.to_vec(),
            checkpoint: b"tick0".to_vec(),
            clock: 10,
        },
        &mut cas(store),
    )
    .unwrap()
}

#[test]
fn worker() {
    if std::env::var_os("MIGRATION_TEST_WORKER").is_none() {
        return;
    }
    for line in std::io::stdin().lock().lines() {
        let (op, mut frame): (String, Frame) = serde_json::from_str(&line.unwrap()).unwrap();
        if op == "step" {
            for command in &frame.pending {
                assert_eq!(command.global, frame.applied + 1);
                frame.state.extend_from_slice(&command.payload);
                frame.applied = command.global;
            }
            frame.pending.clear();
            frame.tick += 1;
            frame.clock += 1;
        }
        println!("FRAME {}", serde_json::to_string(&frame).unwrap());
    }
}

#[test]
fn restorer() {
    if std::env::var_os("MIGRATION_TEST_RESTORE").is_none() {
        return;
    }
    let bytes = fs::read(std::env::var("MIGRATION_TEST_RECORD").unwrap()).unwrap();
    let mut coord = Coordinator::restore(&bytes, REL, SCH).unwrap();
    println!(
        "RESTORED {}",
        serde_json::to_string(&(
            coord.owner(),
            coord.tick(),
            coord.suffix().len(),
            coord.durable_checkpoint()
        ))
        .unwrap()
    );
    let mut probe = String::new();
    std::io::stdin().lock().read_line(&mut probe).unwrap();
    assert_eq!(probe.trim(), "PROBE");
    let result = coord.grant(1, 3, 10, &mut |expected, next| {
        println!(
            "CAS {}",
            serde_json::to_string(&CasReq {
                expected: expected.map(Vec::from),
                next: next.to_vec()
            })
            .unwrap()
        );
        let mut reply = String::new();
        std::io::stdin().lock().read_line(&mut reply).unwrap();
        match reply.trim() {
            "OK" => Ok(()),
            "STALE" => Err(Reject::Stale),
            _ => Err(Reject::Unavailable),
        }
    });
    println!("HALTED {:?} {}", result.err(), coord.halted());
}

#[test]
fn file_cas_restore_rejects_stale_expected_bytes() {
    let dir = isolated("cas");
    let store = Store::open(&dir.0);
    let mut coord = boot(&store, 1);
    let first = store.load();
    let mut copy = Coordinator::restore(&first, REL, SCH).unwrap();
    coord.grant(1, 0, 20, &mut cas(&store)).unwrap();
    assert_eq!(copy.grant(1, 0, 20, &mut cas(&store)), Err(Reject::Stale));
    assert!(copy.halted());
    assert_eq!(
        Coordinator::restore(&store.load(), REL, SCH)
            .unwrap()
            .owner(),
        coord.owner()
    );
}

#[test]
fn process_restore_takeover_replay_and_exactly_once() {
    let dir = isolated("proc");
    let store = Store::open(&dir.0);
    let mut worker = Worker::spawn();
    let mut coord = boot(&store, 1);
    let mut applied = 0;
    worker.send("install", &live_frame(&coord, applied));
    let g1 = coord.grant(1, 0, 50, &mut cas(&store)).unwrap();
    let g2 = coord.grant(2, 0, 50, &mut cas(&store)).unwrap();
    for seq in 1..=2 {
        accept_pair(&mut coord, &store, g1, g2, seq, 1);
    }
    let stepped = worker.send("step", &live_frame(&coord, applied));
    coord
        .publish(
            stepped.owner,
            stepped.tick,
            stepped.applied,
            stepped.state.clone(),
            stepped.clock,
            &mut cas(&store),
        )
        .unwrap();
    applied = stepped.applied;
    coord
        .commit_recovery(coord.owner(), &mut cas(&store))
        .unwrap();
    for seq in 3..=4 {
        accept_pair(&mut coord, &store, g1, g2, seq, 2);
    }
    let late = worker.send("step", &live_frame(&coord, applied));
    coord
        .publish(
            late.owner,
            late.tick,
            late.applied,
            late.state.clone(),
            late.clock,
            &mut cas(&store),
        )
        .unwrap();
    let stale_owner = coord.owner();
    let stale_frame = live_frame(&coord, late.applied);

    let (mut restorer, mut restore_out) = spawn(
        "restorer",
        &[
            ("MIGRATION_TEST_RESTORE", "1".into()),
            (
                "MIGRATION_TEST_RECORD",
                store.path.to_string_lossy().into_owned(),
            ),
        ],
    );
    let restored: (Owner, u64, usize, Vec<u8>) =
        serde_json::from_str(&read_prefixed(&mut restore_out, "RESTORED ")).unwrap();
    assert_eq!(restored, (stale_owner, 2, 4, b"tick0a1b1a2b2".to_vec()));

    drop(worker);
    coord = Coordinator::restore(&store.load(), REL, SCH).unwrap();
    assert_eq!(coord.owner(), stale_owner);
    let recovery = coord
        .recover(stale_owner, 2, 3, 1, &mut cas(&store))
        .unwrap();
    assert_eq!(
        (recovery.checkpoint.as_slice(), recovery.tick),
        (b"tick0a1b1a2b2".as_slice(), 1)
    );
    assert_eq!(
        recovery
            .suffix
            .iter()
            .map(|c| c.payload.as_slice())
            .collect::<Vec<_>>(),
        [b"a3", b"b3", b"a4", b"b4"]
    );

    writeln!(restorer.stdin.as_mut().unwrap(), "PROBE").unwrap();
    loop {
        let mut line = String::new();
        assert!(restore_out.read_line(&mut line).unwrap() > 0);
        if let Some((_, json)) = line.split_once("CAS ") {
            let req: CasReq = serde_json::from_str(json.trim()).unwrap();
            let reply = match store.cas(req.expected.as_deref(), &req.next) {
                Ok(()) => "OK",
                Err(Reject::Stale) => "STALE",
                Err(_) => "UNAVAILABLE",
            };
            writeln!(restorer.stdin.as_mut().unwrap(), "{reply}").unwrap();
        } else if let Some((_, rest)) = line.split_once("HALTED ") {
            assert_eq!(rest.trim(), "Some(Stale) true");
            break;
        }
    }
    let _ = restorer.wait();

    assert!(!coord.accepts(stale_owner));
    assert_eq!(
        coord.publish(stale_owner, 3, 8, b"stale".to_vec(), 13, &mut cas(&store)),
        Err(Reject::Stale)
    );
    assert_eq!(
        coord.accept(g1, 5, b"late".to_vec(), 4, &mut cas(&store)),
        Err(Reject::Stale)
    );
    let mut replay = Worker::spawn();
    let installed = replay.send(
        "install",
        &Frame {
            owner: coord.owner(),
            tick: recovery.tick,
            clock: recovery.clock,
            applied: recovery.suffix[0].global - 1,
            state: recovery.checkpoint.clone(),
            pending: recovery.suffix.clone(),
        },
    );
    let replayed = replay.send("step", &installed);
    assert_eq!(replayed.state, b"tick0a1b1a2b2a3b3a4b4");
    coord
        .publish(
            replayed.owner,
            replayed.tick,
            replayed.applied,
            replayed.state.clone(),
            replayed.clock,
            &mut cas(&store),
        )
        .unwrap();
    let mut old_writer = Worker::spawn();
    let reconnect = old_writer.send("step", &stale_frame);
    assert_eq!(reconnect.owner.worker, 1);
    assert_eq!(
        coord.publish(
            stale_owner,
            reconnect.tick,
            reconnect.applied,
            reconnect.state,
            reconnect.clock,
            &mut cas(&store)
        ),
        Err(Reject::Stale)
    );
    coord
        .commit_recovery(coord.owner(), &mut cas(&store))
        .unwrap();
    let done = coord
        .finish(coord.owner(), b"win".to_vec(), &mut cas(&store))
        .unwrap();
    assert_eq!(
        coord
            .finish(coord.owner(), b"win".to_vec(), &mut cas(&store))
            .unwrap(),
        done
    );
    assert_eq!(
        coord.finish(coord.owner(), b"lose".to_vec(), &mut cas(&store)),
        Err(Reject::Conflict)
    );
    let finished = Coordinator::restore(&store.load(), REL, SCH).unwrap();
    assert_eq!(finished.terminal(), Some(b"win".as_slice()));
    assert_eq!(finished.durable_checkpoint(), b"tick0a1b1a2b2a3b3a4b4");
}
