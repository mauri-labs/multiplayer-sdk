//! Actual game checkpoint + ordered suffix through a coordinator crash.
use host_fixture::Fixture;
use multiplayer_host::Host;
use multiplayer_server::migration::{Coordinator, Initial, Reject};
use serde_json::json;

#[test]
fn recover_behind_processed_and_complete_once() {
    let config =
        json!({"matchId":"lab","release":"fixture-1","players":2,"seed":42,"config":{"limit":5}});
    let mut host = Host::<Fixture>::new(config, 0).unwrap();
    let mut persisted = None::<Vec<u8>>;
    let mut cas = |previous: Option<&[u8]>, next: &[u8]| {
        if previous != persisted.as_deref() {
            return Err(Reject::Stale);
        }
        persisted = Some(next.to_vec());
        Ok(())
    };
    let mut c = Coordinator::create(
        17,
        11,
        &[0, 1],
        Initial {
            release: b"fixture-1".to_vec(),
            schema: vec![1],
            checkpoint: host.save().unwrap(),
            clock: 0,
        },
        &mut cas,
    )
    .unwrap();
    let source = c.owner();
    let mut grant = [
        c.grant(0, 0, 10, &mut cas).unwrap(),
        c.grant(1, 0, 10, &mut cas).unwrap(),
    ];
    for t in 1_u64..=5 {
        let seat = (t - 1) % 2;
        let seq = t.div_ceil(2);
        let payload = json!({"x":t*17});
        let accepted = c
            .accept(
                grant[seat as usize],
                seq,
                serde_json::to_vec(&payload).unwrap(),
                t,
                &mut cas,
            )
            .unwrap();
        host.input(seat as u32, seq, payload).unwrap();
        let output = host.step(t * 1_000_000).unwrap();
        c.publish(
            c.owner(),
            t,
            accepted.global,
            host.save().unwrap(),
            t,
            &mut cas,
        )
        .unwrap();
        if t == 2 || t == 5 {
            c.commit_recovery(c.owner(), &mut cas).unwrap();
        }
        if t == 4 {
            assert_eq!(c.cursor(0).unwrap().durable, 1);
            assert_eq!(c.cursor(0).unwrap().processed, 2);
            c = Coordinator::restore(c.persisted().unwrap(), b"fixture-1", &[1]).unwrap();
            let recovery = c.recover(source, 22, 4, 1, &mut cas).unwrap();
            let mut backup =
                Host::<Fixture>::restore(&recovery.checkpoint, &json!("fixture-1")).unwrap();
            assert_eq!(backup.tick(), 2);
            for input in recovery.suffix {
                backup
                    .input(
                        input.seat as u32,
                        input.sequence,
                        serde_json::from_slice(&input.payload).unwrap(),
                    )
                    .unwrap();
                let tick = backup.tick() + 1;
                backup.step(tick * 1_000_000).unwrap();
                c.publish(
                    c.owner(),
                    tick,
                    input.global,
                    backup.save().unwrap(),
                    tick,
                    &mut cas,
                )
                .unwrap();
            }
            assert_eq!(backup.save().unwrap(), host.save().unwrap());
            assert!(!c.accepts(source));
            host = backup;
            grant = [
                c.grant(0, 4, 10, &mut cas).unwrap(),
                c.grant(1, 4, 10, &mut cas).unwrap(),
            ];
        }
        if t == 5 {
            let result = serde_json::to_vec(&output.outcome.unwrap()).unwrap();
            for _ in 0..2 {
                assert_eq!(
                    c.finish(c.owner(), result.clone(), &mut cas).unwrap(),
                    result
                );
            }
            assert_eq!(c.cursor(0).unwrap().durable, 3);
        }
    }
}
