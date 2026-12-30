//! Changing the rules and the sites of an agent that runs (RFC 0001, section 15).

use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::Path,
    sync::Arc,
    thread,
    time::Duration,
};

use anyhow::{Context, bail, ensure};
use tokio::{
    sync::{Notify, oneshot},
    time::timeout,
};
use tracing::{error, warn};

use crate::{
    certs::{self, HTTP_ALPN, HostCertificate},
    cloudflared,
    config::{CloudflareSiteConfig, ConnectorConfig, IngressConfig, SiteConfig},
    ingress::Ingress,
    keys,
    proxy::{Site, TlsSite},
    status::plain,
    transport,
};

type Read = dyn Fn() -> anyhow::Result<ConnectorConfig> + Send + Sync;

/// Asks a connector to read its configuration again. Clones are the same.
#[derive(Clone)]
pub struct Reload {
    asked: Arc<Notify>,
    read: Arc<Read>,
}

impl Reload {
    /// `read` gets the whole configuration, as at the start.
    pub fn new(read: impl Fn() -> anyhow::Result<ConnectorConfig> + Send + Sync + 'static) -> Self {
        Self {
            asked: Arc::default(),
            read: Arc::new(read),
        }
    }

    /// For somebody who never asks.
    pub fn never() -> Self {
        Self::new(|| anyhow::bail!("nothing can be read again here"))
    }

    /// Asking again before the connector has looked changes nothing: it reads what is there by then.
    pub fn ask(&self) {
        self.asked.notify_one();
    }

    pub(crate) async fn asked(&self) {
        self.asked.notified().await;
    }

    pub(crate) fn read(&self) -> anyhow::Result<ConnectorConfig> {
        (self.read)()
    }
}

impl fmt::Debug for Reload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Reload")
    }
}

pub type TlsSites = HashMap<String, Arc<TlsSite>>;
pub type Sites = HashMap<String, Arc<Site>>;

/// Other sites and rules. All of it is checked, and nothing is in force before [`Change::apply`].
#[derive(Debug)]
pub struct Change<T> {
    sites: HashMap<String, Arc<T>>,
    /// For the sites that stay.
    rules: Vec<(Arc<Site>, Ingress)>,
    /// Names that are new and names that are gone, in order.
    pub new: Vec<String>,
    pub gone: Vec<String>,
    /// Sites that stay and get another certificate.
    pub certificates: Vec<String>,
}

impl<T> Change<T> {
    fn to(sites: HashMap<String, Arc<T>>, now: &HashMap<String, Arc<T>>) -> Self {
        let missing = |from: &HashMap<_, _>, other: &HashMap<String, _>| {
            let names = other.keys().filter(|name| !from.contains_key(*name));
            let mut names: Vec<_> = names.cloned().collect();
            names.sort();
            names
        };
        Self {
            new: missing(now, &sites),
            gone: missing(&sites, now),
            sites,
            rules: Vec::new(),
            certificates: Vec::new(),
        }
    }

    pub fn has_other_names(&self) -> bool {
        !self.new.is_empty() || !self.gone.is_empty()
    }

    /// Puts the rules in force and returns the sites there are from now on.
    fn swap(self) -> HashMap<String, Arc<T>> {
        for (site, rules) in self.rules {
            site.change(rules);
        }
        self.sites
    }
}

/// Says in the log that nothing has changed, and returns the reason for the status.
pub(crate) fn refused(error: &anyhow::Error) -> String {
    let problem = plain(&format!("{error:#}"));
    error!(
        problem,
        "the configuration was not taken, so nothing has changed"
    );
    problem
}

pub(crate) fn say_what_needs_a_restart(settings: &[&str]) {
    if !settings.is_empty() {
        let settings = settings.join(", ");
        warn!(
            settings,
            "these have changed too, and that needs a restart of evapod"
        );
    }
}

/// How long reading may take. A disk that sleeps needs some seconds.
const READ: Duration = Duration::from_secs(10);

/// Does something that reads files on a thread of its own. When a disk does not answer, that must stop neither the
/// visitors nor the end of evapod. `work` can ask whether anybody still waits for it, before it leaves a trace.
pub async fn aside<T: Send + 'static>(
    work: impl FnOnce(&dyn Fn() -> bool) -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    let (send, done) = oneshot::channel();
    // Tokio would wait at the end for a thread of its own.
    thread::Builder::new()
        .name("files".into())
        .spawn(move || {
            let result = work(&|| !send.is_closed());
            send.send(result).ok()
        })
        .context("cannot start a thread")?;
    match timeout(READ, done).await {
        Ok(done) => done.context("reading the configuration has failed")?,
        Err(_) => bail!(
            "reading it takes too long: look whether each file that it names is a real file, on a disk that answers"
        ),
    }
}

/// To see later whether a file has changed. A file that cannot be read is like none.
pub(crate) fn contents(file: Option<&Path>) -> Option<Vec<u8>> {
    std::fs::read(file?).ok()
}

/// Whether an agent could start with this, as far as the files say. It changes nothing and asks nobody.
pub fn check(config: &ConnectorConfig) -> anyhow::Result<()> {
    match config {
        ConnectorConfig::Evapod(config) => {
            keys::load(&config.secret_key_file)?;
            transport::check(&config.transport)?;
            if config.gateway.relay_url.is_some() {
                certs::for_asking(config.gateway.relay_ca_file.as_deref())?;
            }
            let names = names(config.sites.iter().map(|site| &site.hostname))?;
            for (hostname, site) in names.iter().zip(&config.sites) {
                Site::new(hostname, &site.rules)?;
                HostCertificate::check(hostname, &site.certificate)
                    .with_context(|| format!("the site {hostname}"))?;
            }
        }
        ConnectorConfig::Cloudflare(config) => {
            cloudflared::check(config)?;
            Change::of_sites(&config.sites, &Sites::new())?;
        }
    }
    Ok(())
}

/// The host names of all sites in lower case.
fn names<'a>(hostnames: impl Iterator<Item = &'a String>) -> anyhow::Result<Vec<String>> {
    let names: Vec<_> = hostnames.map(|name| name.to_ascii_lowercase()).collect();
    ensure!(!names.is_empty(), "the configuration names no site");
    let mut seen = HashSet::new();
    let twice = names.iter().find(|name| !seen.insert(*name));
    match twice {
        Some(name) => bail!("the site {name} is configured twice"),
        None => Ok(names),
    }
}

/// The site of this name as it is, with the rules it shall get, or a new one.
fn site(
    hostname: &str,
    rules: &[IngressConfig],
    now: Option<&Arc<Site>>,
) -> anyhow::Result<(Arc<Site>, Option<Ingress>)> {
    let Some(site) = now else {
        return Ok((Site::new(hostname, rules)?.into(), None));
    };
    let rules = site.ingress().changed(rules);
    let rules = rules.with_context(|| format!("the site {}", site.hostname))?;
    Ok((site.clone(), Some(rules)))
}

impl Change<TlsSite> {
    /// At the start nothing is there `now`.
    pub fn of_tls_sites(configs: &[SiteConfig], now: &TlsSites) -> anyhow::Result<Self> {
        let names = names(configs.iter().map(|site| &site.hostname))?;
        let (mut sites, mut all_rules, mut certificates) = (HashMap::new(), Vec::new(), Vec::new());
        for (hostname, config) in names.into_iter().zip(configs) {
            let new = match now.get(&hostname) {
                None => Arc::new(TlsSite::new(config)?),
                Some(known) => {
                    let (site, rules) = site(&hostname, &config.rules, Some(&known.site))?;
                    all_rules.extend(rules.map(|rules| (site.clone(), rules)));
                    let certificate =
                        known
                            .certificate
                            .changed(&hostname, &config.certificate, HTTP_ALPN);
                    match certificate.with_context(|| format!("the site {hostname}"))? {
                        None => known.clone(),
                        Some(certificate) => {
                            certificates.push(hostname.clone());
                            let certificate = certificate.into();
                            Arc::new(TlsSite { site, certificate })
                        }
                    }
                }
            };
            sites.insert(hostname, new);
        }
        let mut change = Self::to(sites, now);
        change.rules = all_rules;
        change.certificates = certificates;
        Ok(change)
    }

    /// Must run inside a Tokio runtime.
    pub fn apply(self, now: &TlsSites) -> TlsSites {
        let sites = self.swap();
        // First the old ones stop: both may use the same folder.
        for (hostname, site) in now {
            let stays = sites.get(hostname);
            if stays.is_none_or(|new| !Arc::ptr_eq(&new.certificate, &site.certificate)) {
                site.certificate.stop_orders();
            }
        }
        for site in sites.values() {
            site.certificate.begin_orders();
        }
        sites
    }
}

impl Change<Site> {
    /// At the start nothing is there `now`.
    pub fn of_sites(configs: &[CloudflareSiteConfig], now: &Sites) -> anyhow::Result<Self> {
        let names = names(configs.iter().map(|site| &site.hostname))?;
        let (mut sites, mut all_rules) = (HashMap::new(), Vec::new());
        for (hostname, config) in names.into_iter().zip(configs) {
            let (site, rules) = site(&hostname, &config.rules, now.get(&hostname))?;
            all_rules.extend(rules.map(|rules| (site.clone(), rules)));
            sites.insert(hostname, site);
        }
        let mut change = Self::to(sites, now);
        change.rules = all_rules;
        Ok(change)
    }

    pub fn apply(self) -> Sites {
        self.swap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AcmeConfig, CertificateConfig};

    /// The clock of this test goes on by itself as soon as there is nothing else to wait for.
    #[tokio::test(start_paused = true)]
    async fn what_takes_too_long_hears_that_nobody_waits_any_more() {
        let (answers, disk) = std::sync::mpsc::channel::<()>();
        let (says, heard) = std::sync::mpsc::channel();
        let read = aside(move |is_wanted| {
            let _ = disk.recv();
            says.send(is_wanted()).unwrap();
            Ok(())
        });
        let error = read.await.unwrap_err().to_string();
        assert!(error.contains("takes too long"), "{error}");
        drop(answers);
        assert!(!heard.recv().unwrap());
    }

    #[tokio::test]
    async fn what_is_read_in_time_is_wanted() {
        assert!(aside(|is_wanted| Ok(is_wanted())).await.unwrap());
    }

    #[tokio::test]
    async fn only_sites_that_are_there_order_certificates() {
        let folder = tempfile::tempdir().unwrap();
        let site = |name: &str, cache: &str| SiteConfig {
            hostname: name.into(),
            certificate: CertificateConfig::Acme(AcmeConfig {
                directory_url: "https://127.0.0.1:1/dir".into(),
                cache_dir: folder.path().join(cache),
                ca_file: None,
                check_address: None,
            }),
            rules: Vec::new(),
            shared: None,
        };
        let first = [
            site("stays.example", "a"),
            site("moves.example", "a"),
            site("goes.example", "a"),
        ];
        let change = Change::of_tls_sites(&first, &TlsSites::new()).unwrap();
        let order = |sites: &TlsSites, name| sites[name].certificate.is_ordering();
        assert!(!order(&change.sites, "goes.example"));
        // Visitors that are still here can hold on to it, so nothing depends on when it is dropped.
        let before = change.apply(&TlsSites::new());
        assert!(before.keys().all(|name| order(&before, name)));

        let next = [site("stays.example", "a"), site("moves.example", "b")];
        let change = Change::of_tls_sites(&next, &before).unwrap();
        assert_eq!(change.gone, ["goes.example"]);
        assert_eq!(change.certificates, ["moves.example"]);
        assert!(before.keys().all(|name| order(&before, name)));
        let after = change.apply(&before);
        assert!(after.keys().all(|name| order(&after, name)));
        assert!(order(&before, "stays.example"));
        assert!(!order(&before, "moves.example") && !order(&before, "goes.example"));
    }
}
