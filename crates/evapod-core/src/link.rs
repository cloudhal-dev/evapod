//! Who may come to a page that is shared for a while: with `evapod share`, only those who have the link to
//! it. The host name cannot keep anybody out: it is in the certificate, and certificates are public.
//!
//! The link holds a key in its path. Whoever opens it gets the key as a cookie and is sent on to `/`. So the
//! key is not in the address of any page, and the origin never sees it.

use std::fmt;

use data_encoding::BASE32_NOPAD;
use http::{
    HeaderMap, HeaderValue, Method, Response, StatusCode, Uri,
    header::{CACHE_CONTROL, COOKIE, LOCATION, ORIGIN, REFERER, REFERRER_POLICY, SET_COOKIE},
};

use crate::transport::crypto_provider;

const FOLDER: &str = "/.evapod/";
/// With `__Host-` a browser takes it only from this host name itself. Without, somebody who shares under
/// the same domain could replace it.
const COOKIE_NAME: &str = "__Host-evapod";

/// How a page is shared.
#[derive(Debug, Clone)]
pub enum Shared {
    WithLink(LinkKey),
    Public,
}

/// What a visitor has to know. It is new each time something is shared.
#[derive(Clone)]
pub struct LinkKey(String);

/// So that no log or error message can show it.
impl fmt::Debug for LinkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkKey(..)")
    }
}

/// What to do with a request.
#[derive(Debug, PartialEq, Eq)]
pub enum Visit {
    /// For the origin. The key is no longer in the request.
    Allowed,
    /// This is the link: answer with [`LinkKey::welcome`].
    Link,
    /// With what to tell the visitor.
    Refused(&'static str),
}

const NO_KEY: &str = "This page opens only with the whole link. Open it from the message in which you got it; \
                      the address alone is not enough.\n";
const OTHER_SITE: &str = "This request comes from a page of another site.\n";
const NO_WORKERS: &str = "Service workers do not work on a page that is shared with evapod.\n";

impl Shared {
    /// `hostname` is the site's own.
    pub fn check(
        &self,
        hostname: &str,
        method: &Method,
        path: &str,
        headers: &mut HeaderMap,
    ) -> Visit {
        // It would stay in the browser and answer for whatever is shared under this name later, also in
        // place of the link.
        if headers.contains_key("service-worker") {
            return Visit::Refused(NO_WORKERS);
        }
        match self {
            Self::Public => Visit::Allowed,
            Self::WithLink(key) => match key.check(path, headers) {
                Visit::Allowed if is_from_elsewhere(hostname, method, headers) => {
                    Visit::Refused(OTHER_SITE)
                }
                visit => visit,
            },
        }
    }
}

/// The answer to a [`Visit::Refused`] is itself a page at the address that was asked for. That can be the link
/// with a full stop too many, and a browser would tell it when it asks for the icon.
pub fn tell_nobody<B>(mut response: Response<B>) -> Response<B> {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

/// Whether the page of another host asks for this in the visitor's browser. For browsers, everything below
/// the domain for sharing is one site, so the cookie goes along when somebody else's shared page does that.
/// Following a link is fine.
fn is_from_elsewhere(hostname: &str, method: &Method, headers: &HeaderMap) -> bool {
    let is = |name: &str, value: &str| headers.get(name).is_some_and(|sent| sent == value);
    // Not in a frame: there the other page could lead a visitor to click on something.
    let in_a_window = is("sec-fetch-dest", "document");
    let follows_a_link = method.is_safe() && is("sec-fetch-mode", "navigate") && in_a_window;
    let says_elsewhere = is("sec-fetch-site", "same-site") || is("sec-fetch-site", "cross-site");
    if says_elsewhere && !follows_a_link {
        return true;
    }
    // Not every browser sends the above with a WebSocket, and old ones never do. `null` says nothing:
    // pages that hide where a visitor comes from send it to themselves as well.
    headers
        .get_all(ORIGIN)
        .iter()
        .filter(|origin| *origin != "null")
        .any(|origin| {
            let origin = Uri::try_from(origin.as_bytes()).ok();
            let host = origin.as_ref().and_then(Uri::host);
            !host.is_some_and(|host| host.eq_ignore_ascii_case(hostname))
        })
}

impl LinkKey {
    pub fn generate() -> anyhow::Result<Self> {
        let mut random = [0; 16];
        let filled = crypto_provider().secure_random.fill(&mut random);
        filled.map_err(|_| anyhow::anyhow!("the system has no random numbers"))?;
        // Letters and digits only: programs that find links in a text cut them at other signs.
        Ok(Self(BASE32_NOPAD.encode(&random).to_ascii_lowercase()))
    }

    /// The path of the link.
    pub fn path(&self) -> String {
        format!("{FOLDER}{}", self.0)
    }

    /// Looks at the path and the cookies, and takes the key out of the cookies.
    fn check(&self, path: &str, headers: &mut HeaderMap) -> Visit {
        if let Some(key) = path.strip_prefix(FOLDER) {
            let key = key.strip_suffix('/').unwrap_or(key);
            return match self.is(key.as_bytes()) {
                true => Visit::Link,
                false => Visit::Refused(NO_KEY),
            };
        }
        // A page can have the link as its address after all, for example when a service worker showed it.
        let tells = |referer: &HeaderValue| {
            let folder = FOLDER.as_bytes();
            let mut parts = referer.as_bytes().windows(folder.len());
            parts.any(|part| part == folder)
        };
        if headers.get_all(REFERER).iter().any(tells) {
            headers.remove(REFERER);
        }
        let mut allowed = false;
        let mut others: Vec<Vec<u8>> = Vec::new();
        for cookies in headers.get_all(COOKIE) {
            for cookie in cookies.as_bytes().split(|byte| *byte == b';') {
                let cookie = cookie.trim_ascii();
                match value_of(cookie) {
                    Some(key) => allowed |= self.is(key),
                    None if cookie.is_empty() => {}
                    None => others.push(cookie.to_vec()),
                }
            }
        }
        if !allowed {
            return Visit::Refused(NO_KEY);
        }
        headers.remove(COOKIE);
        if !others.is_empty()
            && let Ok(others) = HeaderValue::from_bytes(&others.join(&b"; "[..]))
        {
            headers.insert(COOKIE, others);
        }
        Visit::Allowed
    }

    /// The answer to the link. The cookie ends with the browser's session. `Lax` lets it go along when
    /// somebody follows a link to the site, but not when a page of another domain asks for something here.
    pub fn welcome<B: Default>(&self) -> Response<B> {
        let cookie = format!(
            "{COOKIE_NAME}={}; Path=/; Secure; HttpOnly; SameSite=Lax",
            self.0
        );
        let cookie = HeaderValue::from_str(&cookie).expect("letters and digits");
        let mut response = Response::new(B::default());
        *response.status_mut() = StatusCode::SEE_OTHER;
        let headers = response.headers_mut();
        headers.insert(LOCATION, HeaderValue::from_static("/"));
        headers.insert(SET_COOKIE, cookie);
        tell_nobody(response)
    }

    /// Takes the same time wherever the first difference is.
    fn is(&self, key: &[u8]) -> bool {
        let own = self.0.as_bytes();
        let differences = own.iter().zip(key).fold(0, |all, (a, b)| all | (a ^ b));
        own.len() == key.len() && std::hint::black_box(differences) == 0
    }
}

fn value_of(cookie: &[u8]) -> Option<&[u8]> {
    let value = cookie
        .strip_prefix(COOKIE_NAME.as_bytes())?
        .trim_ascii_start();
    Some(value.strip_prefix(b"=")?.trim_ascii_start())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(cookies: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for cookie in cookies {
            headers.append(COOKIE, HeaderValue::from_str(cookie).unwrap());
        }
        headers
    }

    #[test]
    fn keys_are_new_long_and_not_shown() {
        let keys = [(); 2].map(|()| LinkKey::generate().unwrap());
        assert_ne!(keys[0].0, keys[1].0);
        assert_eq!(keys[0].0.len(), 26);
        assert!(keys[0].0.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert!(!format!("{:?}", keys[0]).contains(&keys[0].0));
    }

    #[test]
    fn only_the_whole_key_opens_the_link() {
        let key = LinkKey::generate().unwrap();
        let path = key.path();
        for right in [path.clone(), format!("{path}/")] {
            assert_eq!(key.check(&right, &mut headers(&[])), Visit::Link);
        }
        let mut cookie = headers(&[&format!("{COOKIE_NAME}={}", key.0)]);
        for wrong in [
            FOLDER.to_owned(),
            path[..path.len() - 1].to_owned(),
            format!("{path}a"),
            format!("{path}//"),
            format!("{path}/x"),
            path.to_ascii_uppercase(),
            LinkKey::generate().unwrap().path(),
        ] {
            assert_eq!(key.check(&wrong, &mut headers(&[])), Visit::Refused(NO_KEY));
            if wrong.starts_with(FOLDER) {
                assert_eq!(
                    key.check(&wrong, &mut cookie),
                    Visit::Refused(NO_KEY),
                    "{wrong}"
                );
            }
        }
    }

    #[test]
    fn the_cookie_lets_in_and_does_not_go_on() {
        let key = LinkKey::generate().unwrap();
        let own = format!("{COOKIE_NAME}={}", key.0);
        for (sent, left) in [
            (vec![own.clone()], None),
            (vec![format!("a=1; {own}; b=2")], Some("a=1; b=2")),
            (
                vec!["a=1".into(), own.clone(), "b=2".into()],
                Some("a=1; b=2"),
            ),
            // A wrong one next to the right one does not lock anybody out, and stays here as well.
            (
                vec![format!("{COOKIE_NAME}=old;{own} ;a=\"x y\"")],
                Some("a=\"x y\""),
            ),
            (vec![format!("{COOKIE_NAME} = {}", key.0)], None),
        ] {
            let sent: Vec<_> = sent.iter().map(String::as_str).collect();
            let mut headers = headers(&sent);
            assert_eq!(key.check("/", &mut headers), Visit::Allowed, "{sent:?}");
            let cookies: Vec<_> = headers.get_all(COOKIE).iter().collect();
            assert_eq!(cookies, left.into_iter().collect::<Vec<_>>(), "{sent:?}");
        }
        for wrong in [
            String::new(),
            format!("{COOKIE_NAME}="),
            format!("{COOKIE_NAME}={}a", key.0),
            format!("{COOKIE_NAME}={}", &key.0[1..]),
            format!("evapod={}", key.0),
            format!("x{own}"),
            format!("a={own}"),
            key.0.clone(),
        ] {
            let mut headers = headers(&[&wrong]);
            assert_eq!(
                key.check("/", &mut headers),
                Visit::Refused(NO_KEY),
                "{wrong}"
            );
        }
        assert_eq!(key.check("/", &mut headers(&[])), Visit::Refused(NO_KEY));
    }

    #[test]
    fn other_pages_cannot_use_the_cookie_of_a_visitor() {
        let key = LinkKey::generate().unwrap();
        let shared = Shared::WithLink(key.clone());
        let visit = |method: Method, origin: &str, site: &str, mode: &str, dest: &str| {
            let mut headers = headers(&[&format!("{COOKIE_NAME}={}", key.0)]);
            for (name, value) in [
                ("origin", origin),
                ("sec-fetch-site", site),
                ("sec-fetch-mode", mode),
                ("sec-fetch-dest", dest),
            ] {
                if !value.is_empty() {
                    headers.insert(name, HeaderValue::from_str(value).unwrap());
                }
            }
            shared.check("a.example", &method, "/", &mut headers)
        };
        for (method, origin, site, mode, dest) in [
            (Method::GET, "", "", "", ""),
            (Method::POST, "https://a.example", "", "", ""),
            (Method::GET, "https://A.example:7443", "", "", ""),
            (Method::POST, "null", "same-origin", "navigate", "document"),
            (Method::POST, "null", "", "", ""),
            (Method::GET, "", "cross-site", "navigate", "document"),
            (Method::GET, "", "same-site", "navigate", "document"),
            (Method::GET, "", "none", "navigate", "document"),
            (Method::GET, "", "same-origin", "navigate", "iframe"),
        ] {
            let what = format!("{method} {origin} {site} {mode} {dest}");
            assert_eq!(
                visit(method, origin, site, mode, dest),
                Visit::Allowed,
                "{what}"
            );
        }
        for (method, origin, site, mode, dest) in [
            (Method::GET, "https://b.example", "", "", ""),
            (Method::GET, "https://a.example.b.example", "", "", ""),
            (Method::GET, "nonsense/", "", "", ""),
            (Method::POST, "null", "same-site", "navigate", "document"),
            (Method::GET, "", "same-site", "no-cors", "image"),
            (Method::GET, "", "same-site", "navigate", "iframe"),
        ] {
            let what = format!("{method} {origin} {site} {mode} {dest}");
            let refused = Visit::Refused(OTHER_SITE);
            assert_eq!(visit(method, origin, site, mode, dest), refused, "{what}");
        }
    }

    #[test]
    fn a_page_at_the_address_of_the_link_does_not_tell_it() {
        let key = LinkKey::generate().unwrap();
        for (referer, stays) in [
            (format!("https://a.example{}.", key.path()), false),
            (format!("https://a.example{}", key.path()), false),
            ("https://a.example/page".into(), true),
        ] {
            let mut headers = headers(&[&format!("{COOKIE_NAME}={}", key.0)]);
            headers.insert(REFERER, HeaderValue::from_str(&referer).unwrap());
            assert_eq!(key.check("/favicon.ico", &mut headers), Visit::Allowed);
            assert_eq!(headers.contains_key(REFERER), stays, "{referer}");
        }
        for answer in [key.welcome::<()>(), tell_nobody(Response::new(()))] {
            assert_eq!(answer.headers()[REFERRER_POLICY], "no-referrer");
        }
    }

    #[test]
    fn nothing_that_is_shared_leaves_a_service_worker() {
        let key = LinkKey::generate().unwrap();
        for shared in [Shared::WithLink(key.clone()), Shared::Public] {
            let mut headers = headers(&[&format!("{COOKIE_NAME}={}", key.0)]);
            let visit = shared.check("a.example", &Method::GET, "/sw.js", &mut headers.clone());
            assert_eq!(visit, Visit::Allowed);
            headers.insert("service-worker", HeaderValue::from_static("script"));
            let visit = shared.check("a.example", &Method::GET, "/sw.js", &mut headers);
            assert_eq!(visit, Visit::Refused(NO_WORKERS));
        }
    }

    #[test]
    fn the_link_leads_to_the_start_page_with_a_cookie() {
        let key = LinkKey::generate().unwrap();
        let response: Response<()> = key.welcome();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[LOCATION], "/");
        let cookie = response.headers()[SET_COOKIE].to_str().unwrap();
        let (value, attributes) = cookie.split_once("; ").unwrap();
        assert_eq!(attributes, "Path=/; Secure; HttpOnly; SameSite=Lax");
        assert_eq!(key.check("/", &mut headers(&[value])), Visit::Allowed);
    }
}
