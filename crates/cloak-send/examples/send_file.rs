//! Sends a file with a code, or receives one: what `cloak send` and
//! `cloak receive` do, without the prompts.
//!
//!     cargo run --example send_file --features tor -- send report.pdf
//!     cargo run --example send_file --features tor -- receive 7-otter-tulip
//!
//! This reaches the hosted relay over Tor, so it never sees your address;
//! see `Route::Vpn` to go through your VPN instead.

use cloak_send::{Code, Link, RelayUrl, Route, net::DEFAULT_RELAY, transfer};

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let link = Link::new(RelayUrl::parse(DEFAULT_RELAY)?, Route::tor().await?);
    let mut progress = |done: u64, total: Option<u64>| {
        eprint!(
            "\r{done} of {} bytes",
            total.map_or("?".into(), |t| t.to_string())
        );
    };
    match args.as_slice() {
        [verb, path] if verb == "send" => {
            let source = transfer::Source::from_arg(path).map_err(|e| e.to_string())?;
            let (code, waiting) = link.open().await?;
            println!("on the other computer: cargo run --example send_file -- receive {code}");
            let mut session = waiting.establish().await?;
            transfer::send(&mut session, &source, &mut progress).await?;
        }
        [verb, code] if verb == "receive" => {
            let (mut session, offer) = link.join(&Code::parse(code)?).await?;
            let target = transfer::Target::for_offer(&offer, None)?;
            transfer::receive(&mut session, &offer, &target, &mut progress).await?;
        }
        _ => return Err("usage: send_file send PATH | send_file receive CODE".into()),
    }
    eprintln!("\ndone");
    Ok(())
}
