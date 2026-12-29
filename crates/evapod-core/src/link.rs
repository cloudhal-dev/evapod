//! A site that only those can see who have the link to it. The host name cannot keep anybody out: it is in
//! the certificate, and certificates are public.
//!
//! The link holds a key in its path. Whoever opens it gets the key as a cookie and is sent on to `/`. So the
//! key is not in the address of any page, and the origin never sees it.

use std::fmt;

use data_encoding::BASE32_NOPAD;
use http::{
    HeaderMap, HeaderValue, Response, StatusCode,
    header::{CACHE_CONTROL, COOKIE, LOCATION, SET_COOKIE},
};

use crate::transport::crypto_provider;

const FOLDER: &str = "/.evapod/";
/// With `__Host-` a browser takes it only from this host name itself. Without, somebody who shares under
/// the same domain could replace it.
const COOKIE_NAME: &str = "__Host-evapod";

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
    /// The visitor has the key, and the request no longer does.
    Allowed,
    /// This is the link: answer with [`LinkKey::welcome`].
    Link,
    Refused,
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
    pub fn check(&self, path: &str, headers: &mut HeaderMap) -> Visit {
        if let Some(key) = path.strip_prefix(FOLDER) {
            let key = key.strip_suffix('/').unwrap_or(key);
            return match self.is(key.as_bytes()) {
                true => Visit::Link,
                false => Visit::Refused,
            };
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
            return Visit::Refused;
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
    /// somebody follows a link to the site, but not when another site's page asks for something here.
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
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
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
            assert_eq!(key.check(&wrong, &mut headers(&[])), Visit::Refused);
            if wrong.starts_with(FOLDER) {
                assert_eq!(key.check(&wrong, &mut cookie), Visit::Refused, "{wrong}");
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
            assert_eq!(key.check("/", &mut headers), Visit::Refused, "{wrong}");
        }
        assert_eq!(key.check("/", &mut headers(&[])), Visit::Refused);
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
