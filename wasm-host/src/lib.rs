//! Sandboxed synchronous rule execution. No ambient host imports are linked.
extern crate alloc;

#[allow(dead_code)]
#[path = "../../sdk/rust/src/binary.rs"]
mod binary;

use anyhow::{Result, anyhow, ensure};
use serde_json::Value;
use std::sync::Arc;
use wasmtime::component::{Component, Linker};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};

wasmtime::component::bindgen!({ path: "../wit", world: "rules" });

const MAX_COMPONENT: usize = 8 * 1024 * 1024;
const MAX_INPUT: usize = 64 * 1024;
const MAX_VIEW: usize = 128 * 1024;
const MAX_CHECKPOINT: usize = 512 * 1024;
const CALL_FUEL: u64 = 2_000_000;

#[derive(Clone)]
pub struct Runtime {
    engine: Engine,
}

#[derive(Clone)]
pub struct Compiled {
    engine: Engine,
    template: RulesPre<Host>,
}

pub struct Instance {
    store: Store<Host>,
    bindings: Rules,
}

struct Host {
    limits: StoreLimits,
    map: Option<Arc<Value>>,
    read_budget: usize,
}

impl mauri::match_rules::level::Host for Host {
    fn read(&mut self, pointer: String) -> Result<Option<Vec<u8>>, String> {
        if pointer.len() > 256 || !pointer.starts_with('/') || self.read_budget < 64 {
            return Err("map query exceeds budget or pointer is invalid".into());
        }
        self.read_budget -= 64;
        let Some(value) = self.map.as_ref().and_then(|map| map.pointer(&pointer)) else {
            return Ok(None);
        };
        let limit = self.read_budget.min(16 * 1024);
        // A rejected lookup still consumes its allowance. In particular a
        // large string can fail on its first write without filling the buffer.
        let Ok(bytes) = binary::encode_value_limited(value, limit) else {
            self.read_budget -= limit;
            return Err("map value exceeds budget".into());
        };
        self.read_budget -= bytes.len();
        Ok(Some(bytes))
    }
}
fn reply<T>(value: Result<T, String>) -> Result<T> {
    value.map_err(|message| {
        anyhow!(
            "game rejected call: {}",
            message.chars().take(240).collect::<String>()
        )
    })
}

fn decode(bytes: &[u8], limit: usize) -> Result<Value> {
    binary::decode_value_limited(bytes, limit).map_err(|e| match e {
        binary::Error::LimitExceeded => anyhow!("component output exceeds budget"),
        other => anyhow!("invalid component MessagePack: {other}"),
    })
}

fn encode(value: &Value) -> Result<Vec<u8>> {
    binary::encode_value_limited(value, MAX_INPUT).map_err(|e| match e {
        binary::Error::LimitExceeded => anyhow!("component input exceeds budget"),
        other => anyhow!("invalid component input: {other}"),
    })
}

impl Runtime {
    pub fn new() -> Result<Self> {
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        config.max_wasm_stack(256 * 1024);
        Ok(Self {
            engine: Engine::new(&config)?,
        })
    }

    pub fn compile(&self, wasm: &[u8]) -> Result<Compiled> {
        ensure!(wasm.len() <= MAX_COMPONENT, "component exceeds size budget");
        let component = Component::from_binary(&self.engine, wasm)?;
        let mut linker = Linker::new(&self.engine);
        Rules::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker, |host| host)?;
        // Resolve the typed world at publish/load time, before issuing a match.
        let template = RulesPre::new(linker.instantiate_pre(&component)?)?;
        Ok(Compiled {
            engine: self.engine.clone(),
            template,
        })
    }
}

impl Compiled {
    pub fn instantiate(&self) -> Result<Instance> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(8 * 1024 * 1024)
            .memories(2)
            .table_elements(4096)
            .tables(4)
            .instances(12)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(
            &self.engine,
            Host {
                limits,
                map: None,
                read_budget: 0,
            },
        );
        store.limiter(|host| &mut host.limits);
        store.set_fuel(CALL_FUEL)?;
        let bindings = self.template.instantiate(&mut store)?;
        Ok(Instance { store, bindings })
    }
}

impl Instance {
    pub fn set_map(&mut self, map: Option<Arc<Value>>) {
        self.store.data_mut().map = map;
    }
    fn reset_budget(&mut self) -> Result<()> {
        self.store.data_mut().read_budget = 64 * 1024;
        self.store.set_fuel(CALL_FUEL)
    }

    pub fn init(&mut self, config: &Value) -> Result<()> {
        let config = encode(config)?;
        self.reset_budget()?;
        reply(self.bindings.call_init(&mut self.store, &config)?)
    }

    pub fn advance(&mut self, now_ms: u64, dt_us: u32, events: &Value) -> Result<Option<Value>> {
        ensure!(
            events.is_array(),
            "expected an ordered array of match events"
        );
        let data = encode(events)?;
        self.reset_budget()?;
        reply(
            self.bindings
                .call_advance(&mut self.store, now_ms, dt_us, &data)?,
        )?
        .map(|bytes| decode(&bytes, MAX_VIEW))
        .transpose()
    }

    pub fn view(&mut self, seat: u32) -> Result<Value> {
        self.reset_budget()?;
        let bytes = reply(self.bindings.call_view(&mut self.store, seat)?)?;
        decode(&bytes, MAX_VIEW)
    }

    pub fn save(&mut self) -> Result<Vec<u8>> {
        self.reset_budget()?;
        let bytes = reply(self.bindings.call_save(&mut self.store)?)?;
        ensure!(bytes.len() <= MAX_CHECKPOINT, "checkpoint exceeds budget");
        Ok(bytes)
    }

    pub fn restore(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(bytes.len() <= MAX_CHECKPOINT, "checkpoint exceeds budget");
        self.reset_budget()?;
        reply(self.bindings.call_restore(&mut self.store, bytes)?)
    }
}

impl multiplayer_server::runtime::Rules for Instance {
    fn advance(&mut self, now_ms: u64, dt_us: u32, events: &Value) -> Result<Option<Value>> {
        Instance::advance(self, now_ms, dt_us, events)
    }
    fn view(&mut self, seat: u32) -> Result<Value> {
        Instance::view(self, seat)
    }
    fn save(&mut self) -> Result<Vec<u8>> {
        Instance::save(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mauri::match_rules::level::Host as LevelHost;
    use serde_json::json;

    #[test]
    fn encode_and_decode_enforce_msgpack_and_budgets() {
        let value = json!({"players": 2, "events": [{"type": "move", "x": 1.5}]});
        let encoded = encode(&value).unwrap();
        assert_eq!(decode(&encoded, MAX_VIEW).unwrap(), value);

        let over_input = Value::String("a".repeat(MAX_INPUT));
        assert!(encode(&over_input).is_err());

        assert!(decode(&encoded, encoded.len() - 1).is_err());
        assert!(decode(b"{}", MAX_VIEW).is_err());
        assert!(decode(&[0x82, 0xa1, b'k', 0x01, 0xa1, b'k', 0x02], MAX_VIEW).is_err());
    }

    #[test]
    fn map_reads_encode_msgpack_and_enforce_read_budget() {
        let mut host = Host {
            limits: StoreLimitsBuilder::new().build(),
            map: Some(Arc::new(json!({
                "spawn": [1, 2],
                "huge": "x".repeat(20 * 1024),
            }))),
            read_budget: 64 * 1024,
        };

        assert!(host.read("spawn".into()).is_err());
        assert_eq!(host.read("/missing".into()).unwrap(), None);
        assert_eq!(host.read_budget, 64 * 1024 - 64);

        let bytes = host.read("/spawn".into()).unwrap().unwrap();
        assert_eq!(binary::decode_value(&bytes).unwrap(), json!([1, 2]));
        assert_eq!(host.read_budget, 64 * 1024 - 128 - bytes.len());

        let before_huge = host.read_budget;
        assert!(host.read("/huge".into()).is_err());
        assert_eq!(host.read_budget, before_huge - 64 - 16 * 1024);
    }
}
