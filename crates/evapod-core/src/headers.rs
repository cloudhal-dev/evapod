//! Header rules between a visitor and an origin.

use std::net::IpAddr;

use http::{
    HeaderMap, HeaderName, HeaderValue,
    header::{CONNECTION, CONTENT_LENGTH, COOKIE, UPGRADE},
};

/// Headers that say who the visitor is or what they asked for. Origins believe them, so a value
/// the visitor sent must never arrive. `x-forwarded-*` is matched by its prefix.
const VISITOR_CLAIMS: &[&str] = &[
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "client-ip",
    "fastly-client-ip",
    "forwarded",
    "forwarded-for",
    "front-end-https",
    "proxy",
    "true-client-ip",
    "x-appengine-user-ip",
    "x-azure-clientip",
    "x-azure-socketip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-envoy-external-address",
    "x-forwarded",
    "x-host",
    "x-original-forwarded-for",
    "x-original-host",
    "x-original-url",
    "x-originating-ip",
    "x-real-ip",
    "x-remote-addr",
    "x-remote-ip",
    "x-rewrite-url",
    "x-scheme",
    "x-url-scheme",
];

/// Headers about one connection, not the message (RFC 9110 section 7.6.1). `expect` is answered
/// by the agent itself.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "expect",
    "http2-settings",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Some origins read `X_Real_IP` and `X-Real-IP` as the same variable.
fn normalized(name: &HeaderName) -> String {
    name.as_str().replace('_', "-")
}

fn is_visitor_claim(name: &HeaderName) -> bool {
    let name = normalized(name);
    name.starts_with("x-forwarded-") || VISITOR_CLAIMS.contains(&name.as_str())
}

fn remove_where(headers: &mut HeaderMap, matches: impl Fn(&HeaderName) -> bool) {
    let names: Vec<_> = headers
        .keys()
        .filter(|name| matches(name))
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}

fn remove_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    remove_where(headers, |name| {
        HOP_BY_HOP.contains(&name.as_str()) || named.iter().any(|n| n == name.as_str())
    });
}

/// True when the request asks to become a WebSocket. No other upgrade is passed on.
pub fn wants_websocket(headers: &HeaderMap) -> bool {
    let has = |name: HeaderName, token: &str| {
        headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|value| value.trim().eq_ignore_ascii_case(token))
    };
    has(CONNECTION, "upgrade") && has(UPGRADE, "websocket")
}

fn set_websocket(headers: &mut HeaderMap) {
    headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
}

/// What Cloudflare says about a visitor: the address, and whether they came with `http` or `https`.
/// `None` when there is not exactly one address. Only `cloudflared` may be asked for these.
pub fn from_cloudflare(headers: &HeaderMap) -> Option<(IpAddr, &'static str)> {
    let mut addresses = headers.get_all("cf-connecting-ip").iter();
    let address = addresses.next()?.to_str().ok()?.trim().parse().ok()?;
    if addresses.next().is_some() {
        return None;
    }
    let scheme = headers.get("x-forwarded-proto");
    let is_http = scheme.is_some_and(|scheme| scheme.as_bytes().eq_ignore_ascii_case(b"http"));
    Some((address, if is_http { "http" } else { "https" }))
}

/// Rewrites a visitor's request headers for the origin. `visitor` comes from the gateway's stream
/// header or from [`from_cloudflare`], the only sources of the visitor's address.
pub fn rewrite_request(
    headers: &mut HeaderMap,
    visitor: IpAddr,
    scheme: &'static str,
    host: &str,
    websocket: bool,
) {
    remove_hop_by_hop(headers);
    remove_where(headers, is_visitor_claim);
    if websocket {
        set_websocket(headers);
    }

    // HTTP/2 may split the cookie over several headers; HTTP/1.1 allows one (RFC 9113 8.2.3).
    if headers.get_all(COOKIE).iter().nth(1).is_some() {
        let parts: Vec<_> = headers
            .get_all(COOKIE)
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        if let Ok(joined) = HeaderValue::from_bytes(&parts.join(b"; ".as_slice())) {
            headers.insert(COOKIE, joined);
        }
    }

    let value = |text: &str| HeaderValue::from_str(text).expect("a checked name or address");
    headers.insert(http::header::HOST, value(host));
    headers.insert("x-forwarded-for", value(&visitor.to_string()));
    headers.insert("x-forwarded-proto", HeaderValue::from_static(scheme));
    headers.insert("x-forwarded-host", value(host));
}

/// Removes what only Cloudflare may say, such as who has signed in there. It is called where the visitor did
/// not come through Cloudflare. An origin that has moved from there may still believe it.
pub fn remove_cloudflares(headers: &mut HeaderMap) {
    remove_where(headers, |name| normalized(name).starts_with("cf-"));
}

/// Leaves one `content-length` at most, and only one that is true. Visitors share the connections to an
/// origin, so nobody may make it wait for a body that does not come: it would take the next request for it.
pub fn set_length(headers: &mut HeaderMap, length: Option<u64>) {
    if headers.remove(CONTENT_LENGTH).is_some()
        && let Some(length) = length
    {
        headers.insert(CONTENT_LENGTH, length.into());
    }
}

/// Rewrites an origin's response headers for the visitor.
pub fn rewrite_response(headers: &mut HeaderMap, websocket: bool) {
    remove_hop_by_hop(headers);
    if websocket {
        set_websocket(headers);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                HeaderName::try_from(*name).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    fn rewritten(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = map(pairs);
        rewrite_request(
            &mut headers,
            "192.0.2.7".parse().unwrap(),
            "https",
            "app.example.com",
            false,
        );
        headers
    }

    #[test]
    fn a_visitor_cannot_claim_an_address() {
        let headers = rewritten(&[
            ("X-Forwarded-For", "10.0.0.1"),
            ("X-Forwarded-For", "10.0.0.2"),
            ("X_Forwarded_For", "10.0.0.3"),
            ("X-Forwarded-Proto", "http"),
            ("X-Forwarded-Host", "evil.example"),
            ("X-Forwarded-Anything", "1"),
            ("X-Real-IP", "10.0.0.4"),
            ("X_Real_IP", "10.0.0.4"),
            ("Forwarded", "for=10.0.0.5"),
            ("CF-Connecting-IP", "10.0.0.6"),
            ("True-Client-IP", "10.0.0.7"),
            ("X-Forwarded", "for=10.0.0.8"),
            ("Front-End-Https", "off"),
            ("Proxy", "http://evil.example"),
        ]);
        let mut left: Vec<_> = headers
            .iter()
            .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap()))
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "host: app.example.com",
                "x-forwarded-for: 192.0.2.7",
                "x-forwarded-host: app.example.com",
                "x-forwarded-proto: https",
            ]
        );
    }

    #[test]
    fn hop_by_hop_headers_stay_on_their_hop() {
        let headers = rewritten(&[
            ("Connection", "keep-alive, X-Secret-Hop"),
            ("X-Secret-Hop", "1"),
            ("Transfer-Encoding", "chunked"),
            ("TE", "trailers"),
            ("Upgrade", "h2c"),
            ("Accept", "text/html"),
        ]);
        assert!(headers.contains_key("accept"));
        for gone in [
            "connection",
            "x-secret-hop",
            "transfer-encoding",
            "te",
            "upgrade",
        ] {
            assert!(!headers.contains_key(gone), "{gone}");
        }
    }

    #[test]
    fn a_connection_header_cannot_remove_what_we_set() {
        let headers = rewritten(&[("Connection", "x-forwarded-for, host")]);
        assert_eq!(headers["x-forwarded-for"], "192.0.2.7");
        assert_eq!(headers["host"], "app.example.com");
    }

    #[test]
    fn nobody_can_claim_to_be_signed_in_at_cloudflare() {
        let mut headers = map(&[
            ("Cf-Access-Authenticated-User-Email", "admin@example.com"),
            ("Cf_Access_Jwt_Assertion", "x"),
            ("CF-Visitor", "{\"scheme\":\"https\"}"),
            ("CF-IPCountry", "XX"),
            ("Accept", "*/*"),
        ]);
        remove_cloudflares(&mut headers);
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key("accept"));
    }

    #[test]
    fn a_length_is_told_once_and_only_when_it_is_true() {
        for (sent, length, left) in [
            (&["5"][..], Some(5), &["5"][..]),
            (&["0", "5"], Some(0), &["0"]),
            (&["5"], None, &[]),
            (&[], Some(0), &[]),
        ] {
            let sent: Vec<_> = sent.iter().map(|sent| ("content-length", *sent)).collect();
            let mut headers = map(&sent);
            set_length(&mut headers, length);
            let told: Vec<_> = headers.get_all(CONTENT_LENGTH).iter().collect();
            assert_eq!(told, left, "{sent:?}");
        }
    }

    #[test]
    fn split_cookies_are_joined() {
        let headers = rewritten(&[("cookie", "a=1"), ("cookie", "b=2")]);
        let cookies: Vec<_> = headers.get_all(COOKIE).iter().collect();
        assert_eq!(cookies, ["a=1; b=2"]);
    }

    #[test]
    fn only_a_websocket_upgrade_counts() {
        let websocket = map(&[
            ("Connection", "keep-alive, Upgrade"),
            ("Upgrade", "WebSocket"),
        ]);
        assert!(wants_websocket(&websocket));
        assert!(!wants_websocket(&map(&[
            ("Connection", "Upgrade"),
            ("Upgrade", "h2c")
        ])));
        assert!(!wants_websocket(&map(&[("Upgrade", "websocket")])));
    }
}
