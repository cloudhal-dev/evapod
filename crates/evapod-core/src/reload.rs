//! Changing the rules and the sites of an agent that runs (RFC 0001, section 15).

use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::Arc,
};

use anyhow::{Context, bail, ensure};
use tokio::sync::Notify;
use tracing::{error, warn};

use crate::{
    certs::{self, HTTP_ALPN, HostCertificate},
    cloudflared,
    config::{CloudflareSiteConfig, ConnectorConfig, IngressConfig, SiteConfig},
    ingress::Ingress,
    keys,
    proxy::{Site, TlsSite},
    status::plain,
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
        "the configuration is not valid, so nothing has changed"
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

/// Whether an agent could start with this, as far as the files say. It changes nothing and asks nobody.
pub fn check(config: &ConnectorConfig) -> anyhow::Result<()> {
    match config {
        ConnectorConfig::Evapod(config) => {
            keys::load(&config.secret_key_file)?;
            certs::for_asking(config.gateway.relay_ca_file.as_deref())?;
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
