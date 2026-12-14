//! Line-oriented example. A host forwards one socket frame per line.
//! This seat plays a scripted tic-tac-toe opening and projects marks into a scene.
use multiplayer_client::Session;
use engine_core::{ Entity, HostedScene, Scene};
use serde_json::{json, Value};
use std::io::{self, BufRead};
fn main() {
    let mut lines = io::stdin().lock().lines();
    let context: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    let seat = context["role"].as_u64().unwrap();
    let mut session = Session::new(context["matchId"].as_str().unwrap());
    println!(
        "{}",
        session.open(context["ticket"].as_str().unwrap()).unwrap()
    );
    let mut scene = HostedScene::new(
        Scene {
            entities: (0..9).map(|i| Entity::new(&format!("cell{i}"))).collect(),
            ..Default::default()
        },
        (),
    )
    .unwrap();
    let mut sent = None;
    for line in lines {
        let msg: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let update = session.receive(&msg).unwrap();
        for frame in update.resend {
            println!("{frame}")
        }
        if update.result.is_some() {
            return;
        }
        let Some(view) = update.view else { continue };
        if view["phase"] != "live" {
            continue;
        }
        let cells = view["board"].as_array().unwrap();
        scene.step_fixed(|_, world, _| {
            for (i, value) in cells.iter().enumerate() {
                assert!(world.set_position(
                    &format!("cell{i}"),
                    [
                        (i % 3) as f32,
                        value.as_u64().unwrap() as f32,
                        (i / 3) as f32
                    ]
                ));
            }
        });
        let round = view["round"].as_u64().unwrap();
        if view["turn"] == seat && sent != Some(round) {
            let choice = round / 2 + seat * 3;
            println!(
                "{}",
                session
                    .input(json!({"round":round,"choice":choice}))
                    .unwrap()
            );
            sent = Some(round);
        }
    }
}
