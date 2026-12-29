//! Tools to exercise and measure evapod on one machine. Never shipped.

mod blob;
mod certs;
mod client;
mod direct;
mod origin;
mod scenarios;
mod shims;

use std::{path::Path, time::Duration};

use anyhow::{Context, bail};
use client::Target;

const USAGE: &str = "\
  certs <dir> <host>...                       a throwaway CA and one certificate per host
  origin <addr>                               the test origin (plain HTTP)
  direct <addr> <cert> <key> <host> <origin>  the agent's proxy without a tunnel, as a baseline
  udp-delay <addr> <to> <ms> <loss-percent>   forwards UDP late; the time is one way
  tcp-delay <addr> <to> <ms>                  forwards TCP late; the time is one way

  Each of these takes a target: <addr> <host> <ca-file|plain>
  download <target> <h1|h2> <bytes> <check|fast>
  upload <target> <h1|h2> <bytes> <check|fast>
  headers <target> <h1|h2>
  sse <target> <h1|h2> <events> <interval-ms>
  websocket <target> <messages>
  parallel <target> <h1|h2> <requests> <origin-delay-ms>
  latency <target> <keep|new> <requests>
  stall <target> <connections> <seconds>
  stuck <target> <h1|h2> <connections> <seconds>
  streams <target> <GET|POST> <connections> <requests-on-each> <seconds>
  outage <target> <seconds>";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let millis = |text: &str| anyhow::Ok(Duration::from_millis(text.parse()?));
    match arguments.as_slice() {
        ["certs", dir, hosts @ ..] => certs::write(Path::new(dir), hosts),
        ["origin", addr] => origin::run(addr).await,
        ["direct", addr, cert, key, host, origin] => {
            direct::run(addr, cert, key, host, origin).await
        }
        ["udp-delay", addr, to, ms, loss] => {
            shims::udp_delay(addr, to.parse()?, millis(ms)?, loss.parse()?).await
        }
        ["tcp-delay", addr, to, ms] => shims::tcp_delay(addr, to.parse()?, millis(ms)?).await,
        [scenario, addr, host, ca, rest @ ..] => {
            let target = Target::new(addr, host, ca)?;
            let line = scenarios::run(scenario, target, rest)
                .await
                .with_context(|| scenario.to_string())?;
            println!("{line}");
            Ok(())
        }
        _ => bail!("usage:\n{USAGE}"),
    }
}
