//! Which origin answers a request. The rules come from the configuration only, and what no rule names is
//! a 404.

use std::sync::Arc;

use anyhow::ensure;
use http::Uri;

use crate::{
    config::IngressConfig,
    origin::{Origin, OriginDown},
};

#[derive(Debug)]
struct Rule {
    /// Always starts with `/`.
    prefix: String,
    /// Several rules can lead to the same one.
    origin: Arc<Origin>,
}

/// The rules of one host name, tried in the order they are written.
#[derive(Debug)]
pub struct Ingress {
    rules: Vec<Rule>,
}

impl Ingress {
    pub fn new(rules: &[IngressConfig]) -> anyhow::Result<Self> {
        Self { rules: Vec::new() }.changed(rules)
    }

    /// Other rules for the same site. What is known about an origin that stays is kept.
    pub fn changed(&self, rules: &[IngressConfig]) -> anyhow::Result<Self> {
        let mut known: Vec<Rule> = Vec::new();
        for rule in rules {
            ensure!(
                rule.path.starts_with('/'),
                "the path {:?} must start with /",
                rule.path
            );
            let origin = Origin::parse(&rule.origin)?;
            let same = known
                .iter()
                .chain(&self.rules)
                .find(|other| other.origin.authority() == origin.authority());
            let origin = same.map_or_else(|| origin.into(), |other| other.origin.clone());
            known.push(Rule {
                prefix: rule.path.clone(),
                origin,
            });
        }
        Ok(Self { rules: known })
    }

    /// Those that do not answer.
    pub fn down(&self) -> Vec<OriginDown> {
        let mut down: Vec<_> = self.rules.iter().filter_map(|r| r.origin.down()).collect();
        down.sort_by(|a, b| a.origin.cmp(&b.origin));
        down.dedup();
        down
    }

    /// The origin for a request path, or `None` for a 404.
    pub fn origin(&self, path: &str) -> Option<&Arc<Origin>> {
        if climbs(path) {
            return None;
        }
        self.rules
            .iter()
            .find(|rule| matches_prefix(&rule.prefix, path))
            .map(|rule| &rule.origin)
    }
}

/// `/api` matches `/api` and `/api/x`, not `/apix`.
fn matches_prefix(prefix: &str, path: &str) -> bool {
    match path.strip_prefix(prefix) {
        Some(rest) => prefix.ends_with('/') || rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// True for a path with a `.` or `..` segment, however it is written. The rules look at the path as
/// it was sent, but an origin may resolve it: `/public/../private` would pass a rule for `/public`.
/// Browsers resolve such paths before they send them, so nobody else needs one.
fn climbs(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    let path = path
        .replace("%2e", ".")
        .replace("%2f", "/")
        .replace("%5c", "/")
        .replace('\\', "/");
    path.split('/').any(|segment| {
        // Some origins cut off what follows a semicolon.
        let name = segment.split(';').next().unwrap_or_default();
        name == "." || name == ".."
    })
}

/// The host a request is for, in lower case and without its port.
pub fn request_host(uri: &Uri, headers: &http::HeaderMap) -> Option<String> {
    let authority = match uri.authority() {
        Some(authority) => authority.clone(),
        None => {
            let mut hosts = headers.get_all(http::header::HOST).iter();
            let host = hosts.next()?;
            if hosts.next().is_some() {
                return None;
            }
            host.to_str().ok()?.parse().ok()?
        }
    };
    Some(authority.host().to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ingress(rules: &[(&str, &str)]) -> anyhow::Result<Ingress> {
        let rules: Vec<_> = rules
            .iter()
            .map(|(path, origin)| IngressConfig {
                path: path.to_string(),
                origin: origin.to_string(),
            })
            .collect();
        Ingress::new(&rules)
    }

    #[test]
    fn the_first_matching_rule_wins() {
        let ingress = ingress(&[
            ("/api", "http://127.0.0.1:1"),
            ("/api/v2", "http://127.0.0.1:2"),
            ("/", "http://127.0.0.1:3"),
        ])
        .unwrap();
        let port = |path| {
            ingress
                .origin(path)
                .unwrap()
                .authority()
                .port_u16()
                .unwrap()
        };
        assert_eq!(port("/api"), 1);
        assert_eq!(port("/api/v2"), 1);
        assert_eq!(port("/apix"), 3);
        assert_eq!(port("/"), 3);
    }

    /// Otherwise a web server that is down would look healthy after a change, and would be watched twice.
    #[test]
    fn an_origin_that_stays_is_the_same_after_a_change() {
        let before = ingress(&[("/", "http://127.0.0.1:1")]).unwrap();
        let rules = ["http://127.0.0.1:2", "http://127.0.0.1:1"].map(|origin| IngressConfig {
            path: "/new".into(),
            origin: origin.into(),
        });
        let after = before.changed(&rules).unwrap();
        assert!(Arc::ptr_eq(&before.rules[0].origin, &after.rules[1].origin));
        assert_eq!(after.rules.len(), 2);
    }

    #[test]
    fn what_no_rule_names_has_no_origin() {
        let ingress = ingress(&[("/public/", "http://127.0.0.1:1")]).unwrap();
        assert!(ingress.origin("/public/a").is_some());
        for path in ["/", "/public", "/private", "*", ""] {
            assert!(ingress.origin(path).is_none(), "{path:?}");
        }
    }

    /// The origin may resolve these itself, and then it answers with a page no rule names.
    #[test]
    fn a_path_that_climbs_out_of_its_rule_has_no_origin() {
        let ingress = ingress(&[("/public", "http://127.0.0.1:1")]).unwrap();
        for path in [
            "/public/../private",
            "/public/..",
            "/public/./../private",
            "/public/%2e%2e/private",
            "/public/.%2E/private",
            "/public/..%2fprivate",
            "/public/x%2F..%2F..%2Fprivate",
            "/public/..%5Cprivate",
            "/public/..\\private",
            "/public/..;/private",
        ] {
            assert!(ingress.origin(path).is_none(), "{path:?}");
        }
        for path in [
            "/public/a..b",
            "/public/...",
            "/public/.well-known/x",
            "/public/a%2Fb",
            "/public/50%",
            "/public/%zz",
        ] {
            assert!(ingress.origin(path).is_some(), "{path:?}");
        }
    }

    #[test]
    fn a_bad_rule_stops_the_start() {
        for (path, origin) in [
            ("api", "http://127.0.0.1:1"),
            ("/", "127.0.0.1:1"),
            ("/", "ftp://127.0.0.1"),
            ("/", "http://127.0.0.1:1/base"),
            ("/", "http://user:pass@127.0.0.1:1"),
        ] {
            assert!(ingress(&[(path, origin)]).is_err(), "{path} {origin}");
        }
    }

    #[test]
    fn the_host_comes_from_the_authority_or_one_host_header() {
        let mut headers = http::HeaderMap::new();
        let path = Uri::from_static("/x");
        assert_eq!(request_host(&path, &headers), None);
        headers.append("host", "App.Example.com:443".parse().unwrap());
        assert_eq!(request_host(&path, &headers).unwrap(), "app.example.com");
        let full = Uri::from_static("https://other.example/x");
        assert_eq!(request_host(&full, &headers).unwrap(), "other.example");
        headers.append("host", "evil.example".parse().unwrap());
        assert_eq!(request_host(&path, &headers), None);
    }
}
