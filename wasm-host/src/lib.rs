//! Sandboxed synchronous rule execution. No ambient host imports are linked.
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::Value;
use std::{
    io::{self, Write},
    sync::Arc,
};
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

struct LimitedBytes {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for LimitedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::Error::other("map value too large"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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
        let mut writer = LimitedBytes {
            bytes: Vec::new(),
            limit: self.read_budget.min(16 * 1024),
        };
        // A rejected lookup still consumes its allowance. In particular a
        // large string can fail on its first write without filling the buffer.
        if value.as_str().is_some_and(|text| text.len() > writer.limit)
            || serde_json::to_writer(&mut writer, value).is_err()
        {
            self.read_budget -= writer.limit;
            return Err("map value exceeds budget".into());
        }
        self.read_budget -= writer.bytes.len();
        Ok(Some(writer.bytes))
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
    ensure!(bytes.len() <= limit, "component output exceeds budget");
    serde_json::from_slice(bytes).context("invalid component JSON")
}

fn encode(value: &Value) -> Result<Vec<u8>> {
    let data = serde_json::to_vec(value)?;
    ensure!(data.len() <= MAX_INPUT, "component input exceeds budget");
    Ok(data)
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
