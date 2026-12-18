//! Makes the mainnet checkpoint shipped in `src/checkpoints/mainnet.bin`:
//! downloads every header from genesis, checks the whole chain (links,
//! proof of work, difficulty adjustments, timestamps) and writes the hash
//! of every 2016th block up to a height at least a day below the tip.
//!
//! `cargo run --release -p illidium-chain --example spv_checkpoint -- HOST:PORT OUT`
//!
//! The server cannot slip in a fake chain: it would need its proof of work.
//! Compare the printed checkpoint hash with a block explorer anyway.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Instant;

use bitcoin::Network;
use bitcoin::hex::FromHex;
use illidium_chain::spv::{Checkpoint, HeaderChain, INTERVAL, parse_headers};
use serde_json::{Value, json};

/// A checkpoint at least this deep: no reorg reaches it.
const DEPTH: u32 = 144;

struct Rpc {
    w: TcpStream,
    r: BufReader<TcpStream>,
    id: u64,
}

impl Rpc {
    fn call(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let mut line = serde_json::to_vec(
            &json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}),
        )
        .unwrap();
        line.push(b'\n');
        self.w.write_all(&line).unwrap();
        loop {
            let mut s = String::new();
            self.r.read_line(&mut s).unwrap();
            let v: Value = serde_json::from_str(&s).expect("json answer");
            if v.get("id").and_then(Value::as_u64) == Some(self.id) {
                if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
                    panic!("{method}: {e}");
                }
                return v["result"].clone();
            }
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let server = args.next().expect("HOST:PORT OUT");
    let out = args.next().expect("HOST:PORT OUT");
    let w = TcpStream::connect(&server).expect("connect");
    let r = BufReader::with_capacity(1 << 20, w.try_clone().unwrap());
    let mut rpc = Rpc { w, r, id: 0 };
    rpc.call("server.version", json!(["Illidium checkpoint", "1.4"]));
    let tip = rpc.call("blockchain.headers.subscribe", json!([]))["height"]
        .as_u64()
        .unwrap() as u32;
    let target = (tip - DEPTH) / INTERVAL * INTERVAL;
    println!("server tip {tip}; checkpoint at {target}");

    let genesis = bitcoin::constants::genesis_block(Network::Bitcoin).header;
    let mut chain = HeaderChain::new(Network::Bitcoin, 0, genesis);
    let mut anchors = vec![genesis.block_hash()];
    let start = Instant::now();
    while chain.tip_height() < target {
        let from = chain.tip_height() + 1;
        let count = INTERVAL.min(target - chain.tip_height());
        let res = rpc.call("blockchain.block.headers", json!([from, count]));
        let hex = res["hex"].as_str().expect("hex");
        let headers = parse_headers(&Vec::<u8>::from_hex(hex).expect("hex")).expect("headers");
        assert_eq!(headers.len() as u32, count, "short answer at {from}");
        chain.extend(&headers).unwrap_or_else(|e| panic!("{e}"));
        if chain.tip_height().is_multiple_of(INTERVAL) {
            anchors.push(chain.hash(chain.tip_height()).unwrap());
            chain.forget_before(chain.tip_height());
        }
        if chain.tip_height().is_multiple_of(INTERVAL * 50) {
            println!(
                "  {} checked ({:.0}s)",
                chain.tip_height(),
                start.elapsed().as_secs_f32()
            );
        }
    }
    let cp = Checkpoint {
        height: target,
        header: *chain.get(target).unwrap(),
        anchors,
    };
    let bytes = cp.encode();
    Checkpoint::decode(&bytes).expect("decodes");
    std::fs::write(&out, &bytes).expect("write");
    println!(
        "checked {} headers in {:.0}s; wrote {} bytes to {out}",
        target + 1,
        start.elapsed().as_secs_f32(),
        bytes.len()
    );
    println!("checkpoint {target}: {}", cp.header.block_hash());
}
