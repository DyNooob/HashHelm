//! Native regression helper. Requests arrive on stdin, never through a shell.
use serde_json::{Value, json};
use std::{io::Read, path::Path, sync::atomic::AtomicBool};
fn main() {
    let mut input = String::new();
    std::io::stdin()
        .take(3 * 1024 * 1024)
        .read_to_string(&mut input)
        .unwrap();
    let req: Value = serde_json::from_str(&input).unwrap();
    let engine = Path::new(req["engine"].as_str().unwrap());
    let data = Path::new(req["data"].as_str().unwrap());
    let options = serde_json::from_value(req.get("options").cloned().unwrap_or(json!({}))).unwrap();
    let cancel = AtomicBool::new(false);
    let result = match req["op"].as_str().unwrap_or("") {
        "catalog" => hashhelm::hashes::catalog(engine, data, &cancel),
        "identify" => hashhelm::hashes::identify(engine, data, &req["input"], &options, &cancel),
        "prepare" => hashhelm::hashes::prepare(
            engine,
            data,
            &req["input"],
            req["mode"].as_u64().unwrap() as u32,
            &options,
            &cancel,
        ),
        "results_group" => hashhelm::hashes::results(
            engine,
            data,
            Path::new(req["target"].as_str().unwrap()),
            &req["queries"],
            &cancel,
        )
        .map(|v| json!(v)),
        "results" => hashhelm::engine::results_with_options(
            engine,
            Path::new(req["target"].as_str().unwrap()),
            req["mode"].as_u64().unwrap() as u32,
            Path::new(req["potfile"].as_str().unwrap()),
            &options,
            &cancel,
        )
        .map(|v| json!(v)),
        _ => Err("Unknown operation".into()),
    };
    println!(
        "{}",
        match result {
            Ok(value) => json!({"ok":true,"value":value}),
            Err(message) => json!({"ok":false,"message":message}),
        }
    );
}
