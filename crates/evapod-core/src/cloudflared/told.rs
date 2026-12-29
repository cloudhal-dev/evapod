//! What the running `cloudflared` tells on its status page.

use std::{net::SocketAddr, time::Duration};

use serde::{Deserialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

/// `None` when it does not answer, or not in the way that we know.
async fn ask<T: DeserializeOwned>(page: SocketAddr, path: &str) -> Option<T> {
    let ask = async {
        let mut stream = TcpStream::connect(page).await.ok()?;
        let request = format!("GET {path} HTTP/1.0\r\nHost: {page}\r\n\r\n");
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut answer = String::new();
        // A tunnel can have hundreds of names, with about 600 bytes for each.
        let mut stream = stream.take(4 << 20);
        stream.read_to_string(&mut answer).await.ok()?;
        let (_, body) = answer.split_once("\r\n\r\n")?;
        serde_json::from_str(body).ok()
    };
    timeout(Duration::from_secs(2), ask).await.ok()?
}

/// How many connections to Cloudflare it has.
pub async fn connections(page: SocketAddr) -> Option<u32> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Ready {
        ready_connections: u32,
    }
    let ready: Ready = ask(page, "/ready").await?;
    Some(ready.ready_connections)
}

/// The tunnel's list of names, as somebody set it up at Cloudflare.
#[derive(Debug, Deserialize)]
pub struct Entries(Vec<Entry>);

#[derive(Debug, Deserialize)]
struct Entry {
    /// Empty for every name.
    #[serde(default)]
    hostname: String,
    service: String,
}

pub async fn entries(page: SocketAddr) -> Option<Entries> {
    #[derive(Deserialize)]
    struct Answer {
        config: Config,
    }
    #[derive(Deserialize)]
    struct Config {
        ingress: Entries,
    }
    let answer: Answer = ask(page, "/config").await?;
    Some(answer.config.ingress)
}

/// Where the tunnel leads a name.
#[derive(Debug, PartialEq, Eq)]
pub enum Leads<'a> {
    Here,
    /// To this service. It may still be us, under another name.
    Elsewhere(&'a str),
    Nowhere,
}

impl Entries {
    pub fn leads(&self, hostname: &str, here: SocketAddr) -> Leads<'_> {
        let ours = [here.to_string(), format!("localhost:{}", here.port())];
        let is_ours = |service: &str| {
            let address = service.strip_prefix("http://").unwrap_or_default();
            ours.iter().any(|our| our == address.trim_end_matches('/'))
        };
        let covers = |entry: &str| match entry.strip_prefix('*') {
            Some(domain) => hostname.ends_with(domain),
            None => entry.is_empty() || entry.eq_ignore_ascii_case(hostname),
        };
        // An entry can be for some paths only, so a later one may count too.
        let services = self.0.iter().filter(|entry| covers(&entry.hostname));
        // `http_status:404` is how a list ends. It is no place where visitors arrive.
        let mut services = services
            .map(|entry| entry.service.as_str())
            .filter(|service| !service.starts_with("http_status:"))
            .peekable();
        let first = services.peek().copied();
        match first {
            _ if services.any(is_ours) => Leads::Here,
            Some(service) => Leads::Elsewhere(service),
            None => Leads::Nowhere,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_of_names_is_understood() {
        // The form of cloudflared 2026.12.2, shortened.
        let entries: Entries = serde_json::from_str(
            r#"[
                {"hostname": "app.example.com", "path": null, "service": "http://127.0.0.1:2001"},
                {"hostname": "local.example.com", "path": null, "service": "http://localhost:2001/"},
                {"hostname": "part.example.com", "path": "/x", "service": "http://127.0.0.1:9"},
                {"hostname": "part.example.com", "path": null, "service": "http://127.0.0.1:2001"},
                {"hostname": "*.other.example", "path": null, "service": "https://127.0.0.1:2001"},
                {"hostname": "", "path": null, "service": "http_status:404"}
            ]"#,
        )
        .unwrap();
        let leads = |name| entries.leads(name, "127.0.0.1:2001".parse().unwrap());
        assert_eq!(leads("app.example.com"), Leads::Here);
        assert_eq!(leads("local.example.com"), Leads::Here);
        assert_eq!(leads("part.example.com"), Leads::Here);
        let elsewhere = Leads::Elsewhere("https://127.0.0.1:2001");
        assert_eq!(leads("a.other.example"), elsewhere);
        assert_eq!(leads("other.example"), Leads::Nowhere);
        assert_eq!(leads("nobody.example.com"), Leads::Nowhere);
    }
}
