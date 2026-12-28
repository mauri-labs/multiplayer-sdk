//! Synthetic, trusted loopback lab. Compare full state with resident shards
//! using the same tick function and count framed application bytes both ways.
use multiplayer_server::{
    authority::Owner,
    resident::{Boundary, Image, Links, Resident},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::json;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};
const TICKS: u64 = 120;

fn send<T: Serialize>(socket: &mut TcpStream, v: &T) -> usize {
    let mut frame = vec![0; 4];
    rmp_serde::encode::write(&mut frame, v).unwrap();
    let len = frame.len() - 4;
    frame[..4].copy_from_slice(&(len as u32).to_be_bytes());
    socket.write_all(&frame).unwrap();
    frame.len()
}
fn read<T: DeserializeOwned>(socket: &mut TcpStream) -> T {
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix).unwrap();
    let n = u32::from_be_bytes(prefix) as usize;
    assert!(n > 0 && n <= 65536);
    let mut payload = vec![0; n];
    socket.read_exact(&mut payload).unwrap();
    rmp_serde::from_slice(&payload).unwrap()
}
fn configure(s: &TcpStream) {
    s.set_nodelay(true).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
}
fn advance(values: &mut [u64], delta: u64) -> u64 {
    for x in values.iter_mut() {
        *x += delta;
    }
    values[0]
}
fn run(resident: bool, n: usize) -> (Vec<Vec<u64>>, usize, u128) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut lanes = vec![];
    let mut joins = vec![];
    for id in 1..=2 {
        let mut worker = TcpStream::connect(addr).unwrap();
        configure(&worker);
        let (peer, _) = listener.accept().unwrap();
        configure(&peer);
        lanes.push(peer);
        joins.push(std::thread::spawn(move || {
            let owner = Owner {
                group: id,
                worker: id,
                generation: 1,
            };
            if resident {
                let mut node = Resident::install(read(&mut worker), owner).unwrap();
                for tick in 1..=TICKS {
                    let (cmd, neighbor): (u64, u64) = read(&mut worker);
                    let other = 3 - id;
                    let grant = Owner {
                        group: other,
                        worker: other,
                        generation: 1,
                    };
                    node.observe(
                        grant,
                        Boundary {
                            owner: grant,
                            tick: tick - 1,
                            view: neighbor,
                        },
                    )
                    .unwrap();
                    let view = node
                        .step(
                            owner,
                            tick,
                            tick - 1,
                            &[cmd],
                            |s: &mut Vec<u64>, c, neighbors| {
                                Ok(advance(s, c[0] + neighbors[&other].view % 7))
                            },
                        )
                        .unwrap();
                    send(&mut worker, &view.view);
                    if tick % 60 == 0 {
                        send(&mut worker, node.checkpoint().unwrap());
                    }
                }
                node.fence();
                assert!(node.checkpoint().is_err());
            } else {
                for _ in 0..TICKS {
                    let (mut state, cmd, neighbor): (Vec<u64>, u64, u64) = read(&mut worker);
                    advance(&mut state, cmd + neighbor % 7);
                    send(&mut worker, &state);
                }
            }
        }));
    }
    let mut states: Vec<Vec<u64>> = (0..2)
        .map(|i| {
            (0..n / 2)
                .map(|k| 100000 + (i * n / 2 + k) as u64)
                .collect()
        })
        .collect();
    let mut edge = [states[0][0], states[1][0]];
    let mut bytes = 0;
    let start = Instant::now();
    if resident {
        for (i, s) in lanes.iter_mut().enumerate() {
            let id = i as u64 + 1;
            bytes += send(
                s,
                &Image {
                    owner: Owner {
                        group: id,
                        worker: id,
                        generation: 1,
                    },
                    tick: 0,
                    applied: 0,
                    state: &states[i],
                },
            );
        }
    }
    for tick in 1..=TICKS {
        for (i, s) in lanes.iter_mut().enumerate() {
            let cmd = tick + i as u64;
            bytes += if resident {
                send(s, &(cmd, edge[1 - i]))
            } else {
                send(s, &(&states[i], cmd, edge[1 - i]))
            };
        }
        for (i, s) in lanes.iter_mut().enumerate() {
            if resident {
                edge[i] = read(s);
                bytes += rmp_serde::to_vec(&edge[i]).unwrap().len() + 4;
                if tick % 60 == 0 {
                    let saved: Image<Vec<u64>> = read(s);
                    assert_eq!(
                        (saved.tick, saved.applied, saved.owner.worker),
                        (tick, tick, i as u64 + 1)
                    );
                    bytes += rmp_serde::to_vec(&saved).unwrap().len() + 4;
                    states[i] = saved.state;
                }
            } else {
                states[i] = read(s);
                bytes += rmp_serde::to_vec(&states[i]).unwrap().len() + 4;
                edge[i] = states[i][0];
            }
        }
    }
    let elapsed = start.elapsed().as_micros();
    for job in joins {
        job.join().unwrap();
    }
    (states, bytes, elapsed)
}
fn main() {
    let mut cases = vec![];
    for n in [100, 300, 1000] {
        let mut links = Links::default();
        let actors: Vec<_> = (1..=n as u64).collect();
        let chain: Vec<_> = (1..n as u64).map(|a| (a, a + 1)).collect();
        let dense = links.update(1, &actors, &chain, 2).unwrap();
        assert_eq!(dense.len(), 1);
        assert_eq!(links.update(2, &actors, &[], 2).unwrap().len(), 1);
        assert_eq!(links.update(4, &actors, &[], 2).unwrap().len(), n);
        let (control, full_bytes, full_us) = run(false, n);
        let (actual, resident_bytes, resident_us) = run(true, n);
        assert_eq!(actual, control);
        assert!(resident_bytes < full_bytes);
        cases.push(json!({"actors":n,"linkedGroups":dense.len(),"fullBytes":full_bytes,"residentBytes":resident_bytes,
            "fullUs":full_us,"residentUs":resident_us,"parity":true}));
    }
    println!(
        "{}",
        json!({"route":"tcp-loopback","workers":2,"ticks":TICKS,"cases":cases})
    );
}
