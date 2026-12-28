//! Which origin answers a request. The rules are fixed when the agent starts, and what no rule
//! names is a 404.

use anyhow::{Context, bail, ensure};
use http::{Uri, uri::Authority};

use crate::config::IngressConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    /// Always starts with `/`.
    prefix: String,
    origin: Authority,
}

/// The rules of one host name, tried in the order they are written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ingress {
    rules: Vec<Rule>,
}

impl Ingress {
    pub fn new(rules: &[IngressConfig]) -> anyhow::Result<Self> {
        let rules = rules
            .iter()
            .map(|rule| {
                ensure!(
                    rule.path.starts_with('/'),
                    "the path {:?} must start with /",
                    rule.path
                );
                Ok(Rule {
                    prefix: rule.path.clone(),
                    origin: parse_origin(&rule.origin)?,
                })
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self { rules })
    }

    /// The origin for a request path, or `None` for a 404.
    pub fn origin(&self, path: &str) -> Option<&Authority> {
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

fn parse_origin(origin: &str) -> anyhow::Result<Authority> {
    let uri: Uri = origin
        .parse()
        .with_context(|| format!("the origin {origin:?} is not a URL"))?;
    if uri.scheme_str() != Some("http") {
        bail!("the origin {origin:?} must start with http://");
    }
    ensure!(
        uri.path() == "/" && uri.query().is_none(),
        "the origin {origin:?} must not have a path"
    );
    let authority = uri
        .into_parts()
        .authority
        .context("the origin has no host")?;
    ensure!(
        !authority.as_str().contains('@'),
        "the origin must not carry credentials"
    );
    Ok(authority)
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
        let port = |path| ingress.origin(path).unwrap().port_u16().unwrap();
        assert_eq!(port("/api"), 1);
        assert_eq!(port("/api/v2"), 1);
        assert_eq!(port("/apix"), 3);
        assert_eq!(port("/"), 3);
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
