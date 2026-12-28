//! Emit a deterministic reference. Never include real users or credentials.
use host_fixture::Fixture;
use multiplayer_host::Host;
use serde_json::json;

fn main() {
    for (limit, rate, cut) in [(5u32, 0, 2), (360, 60, 153)] {
        let config = json!({"matchId":"lab","release":"fixture-1","players":2,
                            "seed":42,"config":{"limit":limit}});
        let mut reference = Host::<Fixture>::new(config.clone(), rate).unwrap();
        reference.step(0).unwrap();
        let mut host = Host::<Fixture>::new(config, rate).unwrap();
        host.step(0).unwrap();
        let mut trace = vec![];
        for t in 1..=limit {
            let us = if rate == 0 {
                t * 1000000
            } else {
                t * 1000000 / rate
            };
            host.input((t - 1) % 2, t.div_ceil(2) as u64, json!({"x":t*17}))
                .unwrap();
            let step = host.step(us as u64).unwrap();
            reference
                .input((t - 1) % 2, t.div_ceil(2) as u64, json!({"x":t*17}))
                .unwrap();
            assert_eq!(step, reference.step(us as u64).unwrap());
            assert_eq!(host.save().unwrap(), reference.save().unwrap());
            assert_eq!(step.tick, t as u64);
            if t == cut {
                host = Host::restore(&host.save().unwrap(), &json!("fixture-1")).unwrap();
            }
            if rate == 0 || t % 3 == 0 {
                trace.push(json!({"tick":t,"views":step.views,"cursors":step.cursors,
                                  "outcome":step.outcome}));
            }
        }
        println!("{}", json!({"limit":limit, "trace":trace}));
    }
}
