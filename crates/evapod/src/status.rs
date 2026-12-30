//! `evapod status`: asks the running process and puts its answer into words.

use std::{
    collections::BTreeSet, fmt::Write, io::Write as _, net::IpAddr, path::Path, time::Duration,
};

use anyhow::bail;
use evapod_core::{
    certs::CertificateState,
    cloudflared::reach::Reach,
    config::{self, Config, ConnectorConfig, EvapodConfig},
    connector::{AWAY, MOVING, Status},
    origin::OriginDown,
    state::now,
    status::{self, AgentReport, CloudflareReport, GatewayReport, Health, Link, Report, plain},
};
use serde::Serialize;
use tokio::{net::lookup_host, task::JoinSet, time::timeout};

const LOOKUP: Duration = Duration::from_secs(3);

/// Something that does not get well by itself, or has not for too long.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Problem {
    /// The host names it is about. `None` if it is about all of them.
    about: Option<String>,
    what: String,
}

impl Problem {
    fn of(about: &str, what: impl Into<String>) -> Self {
        Self {
            about: Some(about.into()),
            what: what.into(),
        }
    }
}

/// For programs.
#[derive(Serialize)]
struct Told<'a> {
    #[serde(flatten)]
    report: &'a Report,
    problems: &'a [Problem],
}

/// What the owner knows and evapod does not.
#[derive(Debug, Clone, Copy, Default)]
pub struct Expected {
    /// This machine sees other addresses than visitors do.
    pub no_dns: bool,
    /// Another agent serves. Until this one does, it gets no certificate from an authority.
    pub standby: bool,
}

/// An error when nothing answers or when something needs a person, so that a script can tell.
pub async fn show(file: &Path, as_json: bool, expected: Expected) -> anyhow::Result<()> {
    let config = match config::load_either(file) {
        Ok(config) => config,
        Err(error) => return show_all_the_same(file, as_json, expected, error).await,
    };
    let (socket, secret) = match &config {
        Config::Gateway(config) => (&config.status_socket, &config.secret_key_file),
        Config::Agent(config) => match &config.connector {
            ConnectorConfig::Evapod(config) => (&config.status_socket, &config.secret_key_file),
            ConnectorConfig::Cloudflare(config) => (&config.status_socket, &config.token_file),
        },
    };
    let report = status::ask(&status::socket(socket.as_deref(), secret)).await?;
    let share_domain = match &config {
        Config::Gateway(config) => config.join.as_ref().and_then(|j| j.share_domain.as_deref()),
        Config::Agent(_) => None,
    };
    let mut problems = problems(&report, share_domain, expected.standby, now());
    let mut names = None;
    if !expected.no_dns
        && !expected.standby
        && let Config::Agent(config) = &config
        && let ConnectorConfig::Evapod(config) = &config.connector
    {
        let (text, wrong) = where_names_point(config).await;
        problems.extend(wrong);
        names = Some(text);
    }
    tell(&report, &problems, names, as_json)
}

/// Most mistakes are made in a file that a running evapod has read before. It still works, and whoever asks has to know
/// that as well as the mistake.
async fn show_all_the_same(
    file: &Path,
    as_json: bool,
    expected: Expected,
    mistake: anyhow::Error,
) -> anyhow::Result<()> {
    let left = config::remains(file);
    let socket = match (&left.status_socket, &left.secret_file) {
        (Some(socket), _) => socket.clone(),
        (None, Some(secret)) => status::socket(None, secret),
        (None, None) => return Err(mistake),
    };
    let Ok(report) = status::ask(&socket).await else {
        return Err(mistake);
    };
    let domain = left.share_domain.as_deref();
    let mut problems = problems(&report, domain, expected.standby, now());
    let what = format!(
        "evapod is running, but could not start again with its file: {mistake:#}. What the DNS says was not looked at"
    );
    problems.insert(0, Problem { about: None, what });
    tell(&report, &problems, None, as_json)
}

/// `names` says where the names lead.
fn tell(
    report: &Report,
    problems: &[Problem],
    names: Option<String>,
    as_json: bool,
) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    let written = if as_json {
        let told = Told { report, problems };
        writeln!(out, "{}", escaped(&serde_json::to_string_pretty(&told)?))
    } else {
        write!(
            out,
            "{}{}",
            in_words(report, now()),
            names.unwrap_or_default()
        )
    };
    written.or_else(crate::stdout_error)?;
    if !problems.is_empty() {
        bail!(list(problems));
    }
    Ok(())
}

/// JSON allows some characters in a text that a terminal takes as commands. In JSON they can only be in a
/// text, so there is another way to write each.
fn escaped(json: &str) -> String {
    let mut text = String::with_capacity(json.len());
    for c in json.chars() {
        if c != '\n' && plain(c.encode_utf8(&mut [0; 4])).is_empty() {
            text += &format!("\\u{:04x}", u32::from(c));
        } else {
            text.push(c);
        }
    }
    text
}

fn list(problems: &[Problem]) -> String {
    let mut text = "this needs a person:".to_owned();
    for Problem { about, what } in problems {
        let about = about.as_ref().map(|about| format!("{about}: "));
        text += &format!("\n  {}", plain(&(about.unwrap_or_default() + what)));
    }
    text
}

/// `share_domain` is the gateway's. An agent that shares a page comes and goes.
fn problems(report: &Report, share_domain: Option<&str>, standby: bool, now: u64) -> Vec<Problem> {
    let mut found = Vec::new();
    match report {
        Report::Gateway(report) => {
            if let Some(relay) = &report.relay {
                found.extend(of_certificate(
                    &relay.hostname,
                    &relay.certificate,
                    "start evapod again",
                    now,
                ));
            }
            let is_shared = |name: &String| {
                let below = share_domain.and_then(|domain| name.strip_suffix(domain));
                below.is_some_and(|rest| rest.ends_with('.'))
            };
            for agent in &report.agents {
                if agent.links.is_empty() && !agent.hostnames.iter().all(is_shared) {
                    let names = agent.hostnames.join(", ");
                    found.push(Problem::of(
                        &names,
                        "no agent is connected, so visitors get nothing. Look at the agent's machine, or \
                         take the right back with `evapod gateway revoke`",
                    ));
                }
            }
        }
        Report::Agent(report) => {
            found.extend(of_change(&report.health));
            found.extend(of_health("the agent is not connected", &report.health, now));
            for site in &report.sites {
                let name = &site.hostname;
                if report.health.state == Status::Connected && !site.served {
                    found.push(Problem::of(
                        name,
                        "the gateway does not send its visitors here. Its owner has to allow the name",
                    ));
                }
                let is_its_own = matches!(site.certificate, CertificateState::Files { .. });
                if is_its_own || !standby {
                    found.extend(of_certificate(
                        name,
                        &site.certificate,
                        "reload its service or start evapod again",
                        now,
                    ));
                }
                found.extend(of_origins(name, &site.origins_down, now));
            }
        }
        Report::Cloudflare(report) => {
            found.extend(of_change(&report.health));
            found.extend(of_health(
                "cloudflared is not connected",
                &report.health,
                now,
            ));
            for site in &report.sites {
                if let Reach::No(why) = &site.reach {
                    let what = format!("visitors do not arrive here: {why}");
                    found.push(Problem::of(&site.hostname, what));
                }
                found.extend(of_origins(&site.hostname, &site.origins_down, now));
            }
        }
    }
    found
}

fn of_change(health: &Health) -> Option<Problem> {
    let problem = health.refused_change.as_ref()?;
    let what = format!(
        "the changed configuration was not taken, so evapod goes on with the one from before: {problem}"
    );
    Some(Problem { about: None, what })
}

fn of_health(what: &str, health: &Health, now: u64) -> Option<Problem> {
    if health.state == Status::Connected {
        return None;
    }
    let mut what = format!("{what}, for {}", duration(now, health.since));
    if let Some(problem) = &health.problem {
        what += &format!(": {problem}");
    }
    Some(Problem { about: None, what })
}

/// `how` says how evapod gets to know renewed files.
fn of_certificate(name: &str, state: &CertificateState, how: &str, now: u64) -> Option<Problem> {
    let what = match state {
        CertificateState::Files { late_at, .. } if *late_at > now => return None,
        CertificateState::Files { until, .. } => format!(
            "the certificate {}. Renew the files and {how}",
            runs_out(*until, now)
        ),
        CertificateState::Issued { late_at, .. } if *late_at > now => return None,
        CertificateState::Issued { until, problem, .. } => format!(
            "the certificate {} and could not be renewed: {}",
            runs_out(*until, now),
            problem.as_deref().unwrap_or("nobody knows why")
        ),
        CertificateState::Ordered => "there is no certificate from the authority yet".into(),
        CertificateState::Problem(problem) => {
            format!("there is no certificate from the authority: {problem}")
        }
    };
    Some(Problem::of(name, what))
}

fn runs_out(until: u64, now: u64) -> String {
    match until > now {
        true => format!("runs out in {}", duration(until, now)),
        false => format!("ran out {} ago", duration(now, until)),
    }
}

fn of_origins(name: &str, down: &[OriginDown], now: u64) -> Vec<Problem> {
    let what = |down: &OriginDown| Problem::of(name, origin_down(down, now));
    down.iter().map(what).collect()
}

fn origin_down(down: &OriginDown, now: u64) -> String {
    format!(
        "your web server at {} does not answer, for {}: {}",
        down.origin,
        duration(now, down.since),
        down.problem
    )
}

fn in_words(report: &Report, now: u64) -> String {
    let mut text = String::new();
    // Writing to a string cannot fail.
    let _ = match report {
        Report::Gateway(report) => gateway(&mut text, report, now),
        Report::Agent(report) => agent(&mut text, report, now),
        Report::Cloudflare(report) => cloudflare(&mut text, report, now),
    };
    // Reasons for a problem can be in the words of somebody else.
    text.lines().map(|line| plain(line) + "\n").collect()
}

fn gateway(text: &mut String, report: &GatewayReport, now: u64) -> std::fmt::Result {
    let time = duration(now, report.since);
    writeln!(text, "The gateway has been running for {time}.")?;
    writeln!(text, "Its key: {}", report.key)?;
    writeln!(text, "Visitor connections now: {}", report.visitors)?;
    if let Some(relay) = &report.relay {
        writeln!(text, "\n{}", relay.hostname)?;
        writeln!(text, "  the relay for agents whose network blocks UDP")?;
        certificate(text, &relay.certificate, relay.caa.as_deref(), now)?;
    }
    if report.agents.is_empty() {
        writeln!(text, "\nNobody may serve anything yet.")?;
    }
    for agent in &report.agents {
        writeln!(text, "\n{}", agent.hostnames.join(", "))?;
        writeln!(text, "  agent {}", agent.key)?;
        links(text, &agent.links)?;
        if agent.runs > 1 {
            writeln!(
                text,
                "  This key is connected from {} runs of an agent. A restart looks like this for a \
                 moment, a stolen key too.",
                agent.runs
            )?;
        }
        if agent.leaving_runs > 0 {
            writeln!(
                text,
                "  An agent is stopping here. It finishes what is under way, and gets new visitors only when \
                 there is no other agent."
            )?;
        }
    }
    Ok(())
}

fn agent(text: &mut String, report: &AgentReport, now: u64) -> std::fmt::Result {
    health(text, "The agent is", &report.health, now)?;
    if let Some(requests) = report.leaves_after {
        writeln!(
            text,
            "It is stopping, and finishes what is under way first. Requests: {requests}"
        )?;
    }
    writeln!(text, "The gateway's key: {}", report.gateway)?;
    links(text, &report.links)?;
    let count = report.visitors;
    writeln!(
        text,
        "Visitor connections: {} now, {} since the start, {} of them post-quantum",
        count.now, count.since_start, count.post_quantum
    )?;
    let limits = [
        ("to", report.bandwidth.to_visitors_mbit),
        ("from", report.bandwidth.from_visitors_mbit),
    ];
    for (direction, limit) in limits {
        if let Some(limit) = limit {
            writeln!(text, "Bandwidth limit {direction} visitors: {limit} Mbit/s")?;
        }
    }
    for site in &report.sites {
        writeln!(text, "\n{}", site.hostname)?;
        let served = match site.served {
            true => "the gateway sends its visitors here",
            false => "the gateway does not send its visitors here",
        };
        writeln!(text, "  {served}")?;
        certificate(text, &site.certificate, site.caa.as_deref(), now)?;
        for down in &site.origins_down {
            writeln!(text, "  {}", origin_down(down, now))?;
        }
    }
    Ok(())
}

fn certificate(
    text: &mut String,
    state: &CertificateState,
    caa: Option<&str>,
    now: u64,
) -> std::fmt::Result {
    writeln!(text, "  certificate: {}", certificate_state(state, now))?;
    if let Some(caa) = caa {
        writeln!(
            text,
            "  This DNS record lets only this evapod get a certificate for the name, at every authority \
             that honours it:\n    {caa}"
        )?;
    }
    Ok(())
}

fn certificate_state(state: &CertificateState, now: u64) -> String {
    match state {
        CertificateState::Files { until, .. } => {
            format!("from files, {}", runs_out(*until, now))
        }
        CertificateState::Ordered => "not there yet".into(),
        CertificateState::Issued { until, problem, .. } => {
            let left = format!("valid for another {}", duration(*until, now));
            match problem {
                None => format!("{left}, and renewed by itself"),
                Some(problem) => format!("{left}, but the last try to renew it failed: {problem}"),
            }
        }
        CertificateState::Problem(problem) => {
            format!("none from the authority yet; evapod tries again by itself: {problem}")
        }
    }
}

fn cloudflare(text: &mut String, report: &CloudflareReport, now: u64) -> std::fmt::Result {
    health(text, "cloudflared is", &report.health, now)?;
    writeln!(
        text,
        "Version {}, connections to Cloudflare: {}, started so far: {}",
        report.version, report.connections, report.starts
    )?;
    writeln!(text, "Requests since the start: {}", report.requests)?;
    writeln!(
        text,
        "Visitors' encryption ends at Cloudflare, which can read and change what passes."
    )?;
    writeln!(
        text,
        "\nThe tunnel's settings at Cloudflare need an entry for each site, all with this service:\n  {}",
        report.service
    )?;
    for site in &report.sites {
        let reach = match &site.reach {
            Reach::Unknown => "nobody has looked yet whether visitors arrive here".into(),
            Reach::Here => "visitors arrive here".into(),
            Reach::Guarded(guard) => {
                format!("evapod cannot see whether visitors arrive here: {guard}")
            }
            Reach::No(why) => format!("visitors do NOT arrive here: {why}"),
        };
        writeln!(text, "\n{}\n  {reach}", site.hostname)?;
        for down in &site.origins_down {
            writeln!(text, "  {}", origin_down(down, now))?;
        }
    }
    Ok(())
}

fn health(text: &mut String, who: &str, health: &Health, now: u64) -> std::fmt::Result {
    let is = match health.state {
        Status::Connected => "connected",
        Status::Connecting | Status::Waiting => "NOT connected",
    };
    writeln!(text, "{who} {is}, for {}.", duration(now, health.since))?;
    if let Some(problem) = &health.problem {
        writeln!(text, "The last problem: {problem}")?;
    }
    if let Some(problem) = &health.refused_change {
        writeln!(
            text,
            "It goes on with its configuration from before, because the new one was not taken: {problem}"
        )?;
    }
    if health.state != Status::Connected && now.saturating_sub(health.since) >= AWAY.as_secs() {
        writeln!(
            text,
            "If it stays like this, you can move to the other connector: {MOVING}"
        )?;
    }
    Ok(())
}

/// Those that are the same take one line.
fn links(text: &mut String, links: &[Link]) -> std::fmt::Result {
    if links.is_empty() {
        return writeln!(text, "  no connection");
    }
    let mut shown: Vec<(&Link, usize)> = Vec::new();
    for link in links {
        match shown.iter_mut().find(|(other, _)| *other == link) {
            Some((_, count)) => *count += 1,
            None => shown.push((link, 1)),
        }
    }
    for (link, count) in shown {
        let connections = if count == 1 {
            "connection"
        } else {
            "connections"
        };
        let way = link.way.as_deref().unwrap_or("way not known");
        let kind = if link.post_quantum {
            "post-quantum"
        } else {
            "NOT post-quantum"
        };
        let group = link.key_exchange.as_deref().unwrap_or("unknown");
        writeln!(
            text,
            "  {count} {connections}, {way}; {kind} key exchange ({group})"
        )?;
    }
    Ok(())
}

fn duration(now: u64, since: u64) -> String {
    let seconds = now.saturating_sub(since);
    let (minutes, hours, days) = (seconds / 60, seconds / 3600, seconds / 86400);
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{seconds} s"),
        (0, 0, _) => format!("{minutes} min"),
        (0, ..) => format!("{hours} h {} min", minutes % 60),
        _ => format!("{days} d {} h", hours % 24),
    }
}

/// Compares the DNS records of the sites with those of the gateway. Visitors come only when they
/// agree, and nothing else in the report would show it.
pub async fn where_names_point(config: &EvapodConfig) -> (String, Vec<Problem>) {
    let relay = config.gateway.relay_url.as_ref();
    let relay = relay.and_then(|url| Some(format!("{}:443", url.host()?)));
    let mut gateway = BTreeSet::new();
    for name in config.gateway.addresses.iter().chain(&relay) {
        gateway.extend(addresses(name).await);
    }
    // All at once: without an answer each one takes seconds.
    let mut lookups = JoinSet::new();
    for (number, site) in config.sites.iter().enumerate() {
        let name = format!("{}:443", site.hostname);
        lookups.spawn(async move { (number, addresses(&name).await) });
    }
    let mut found = lookups.join_all().await;
    found.sort_by_key(|(number, _)| *number);

    let mut text = "\nDNS, as this machine sees it:\n".to_owned();
    let mut problems = Vec::new();
    for (site, (_, site_addresses)) in config.sites.iter().zip(found) {
        let words = compare(&site_addresses, &gateway);
        text += &format!("  {} {words}\n", site.hostname);
        if leads_elsewhere(&site_addresses, &gateway) {
            let what = format!("in the DNS, as this machine sees it, the name {words}");
            problems.push(Problem::of(&site.hostname, what));
        }
    }
    (text, problems)
}

/// Only what is certain: the gateway may have an IPv6 address that the agent was not told.
fn leads_elsewhere(site: &BTreeSet<IpAddr>, gateway: &BTreeSet<IpAddr>) -> bool {
    let knows_kind = |address: &IpAddr| gateway.iter().any(|g| g.is_ipv4() == address.is_ipv4());
    let is_wrong = |address: &IpAddr| knows_kind(address) && !gateway.contains(address);
    site.is_empty()
        || site.iter().any(is_wrong)
        || (!gateway.is_empty() && site.is_disjoint(gateway))
}

fn compare(site: &BTreeSet<IpAddr>, gateway: &BTreeSet<IpAddr>) -> String {
    let list = |addresses: &BTreeSet<IpAddr>| {
        let all: Vec<_> = addresses.iter().map(ToString::to_string).collect();
        all.join(", ")
    };
    if site.is_empty() {
        "points nowhere, or the DNS does not answer; it needs a record with the gateway's address"
            .into()
    } else if gateway.is_empty() {
        format!("points to {}; the gateway's address is unknown", list(site))
    } else if site.is_subset(gateway) {
        "points to the gateway".into()
    } else {
        format!(
            "points to {}, but the gateway is at {}",
            list(site),
            list(gateway)
        )
    }
}

async fn addresses(name: &str) -> BTreeSet<IpAddr> {
    // One lost packet is no reason to wake somebody up.
    for _ in 0..2 {
        if let Ok(Ok(found)) = timeout(LOOKUP, lookup_host(name)).await {
            return found.map(|address| address.ip().to_canonical()).collect();
        }
    }
    BTreeSet::new()
}

#[cfg(test)]
mod tests {
    use evapod_core::{
        config::BandwidthConfig,
        status::{CloudflareSite, RelayReport, ServingAgent, SiteReport, VisitorCounts},
    };

    use super::*;

    const KEY: &str = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";

    fn link() -> Link {
        Link {
            way: Some("direct, 192.0.2.1:443".into()),
            key_exchange: Some("X25519MLKEM768".into()),
            post_quantum: true,
        }
    }

    #[test]
    fn an_agent_in_words() {
        let report = Report::Agent(AgentReport {
            health: Health {
                state: Status::Waiting,
                since: 100,
                problem: Some("cannot reach the gateway in time".into()),
                refused_change: Some("the site app.example.com: \"x\" is not a URL".into()),
            },
            gateway: KEY.parse().unwrap(),
            links: vec![],
            sites: vec![SiteReport {
                hostname: "app.example.com".into(),
                served: false,
                certificate: CertificateState::Issued {
                    until: 100 + 2 * 3600 + 60 + 86400 * 30,
                    late_at: 100 + 86400 * 20,
                    problem: None,
                },
                caa: Some("app.example.com. CAA 0 issue \"ca.example\"".into()),
                origins_down: vec![],
            }],
            visitors: VisitorCounts::default(),
            bandwidth: BandwidthConfig {
                to_visitors_mbit: std::num::NonZeroU32::new(20),
                from_visitors_mbit: None,
            },
            leaves_after: Some(3),
        });
        let text = in_words(&report, 100 + 2 * 3600 + 60);
        for part in [
            "\nIt is stopping, and finishes what is under way first. Requests: 3\n",
            "The agent is NOT connected, for 2 h 1 min.\n",
            "The last problem: cannot reach the gateway in time\n",
            "It goes on with its configuration from before, because the new one was not taken: the site \
             app.example.com: \"x\" is not a URL\n",
            "  no connection\n",
            "Bandwidth limit to visitors: 20 Mbit/s\n",
            "  the gateway does not send its visitors here\n",
            "  certificate: valid for another 30 d 0 h, and renewed by itself\n",
            "\n    app.example.com. CAA 0 issue \"ca.example\"\n",
        ] {
            assert!(text.contains(part), "{part:?} is not in:\n{text}");
        }
    }

    #[test]
    fn cloudflare_in_words() {
        let mut report = CloudflareReport {
            health: Health {
                state: Status::Waiting,
                since: 100,
                problem: Some("Unauthorized".into()),
                refused_change: None,
            },
            version: "2026.5.0".into(),
            starts: 2,
            connections: 0,
            service: "http://127.0.0.1:2001".into(),
            sites: vec![CloudflareSite {
                hostname: "app.example.com".into(),
                reach: Reach::No("the name has no address in the DNS".into()),
                origins_down: vec![],
            }],
            requests: 7,
        };
        let text = in_words(&Report::Cloudflare(report.clone()), 100 + 61);
        for part in [
            "cloudflared is NOT connected, for 1 min",
            "The last problem: Unauthorized\n",
            MOVING,
            "with this service:\n  http://127.0.0.1:2001\n",
            "\napp.example.com\n  visitors do NOT arrive here: the name has no address in the DNS\n",
        ] {
            assert!(text.contains(part), "{part:?} is not in:\n{text}");
        }
        // A short break is no reason to move.
        report.health.since = 150;
        assert!(!in_words(&Report::Cloudflare(report), 100 + 61).contains(MOVING));
    }

    #[test]
    fn a_failed_renewal_does_not_hide_that_the_certificate_is_valid() {
        let problem = Some("the authority took too long".into());
        let state = CertificateState::Issued {
            until: 7200,
            late_at: 1,
            problem,
        };
        let text = certificate_state(&state, 0);
        assert_eq!(
            text,
            "valid for another 2 h 0 min, but the last try to renew it failed: the authority took \
             too long"
        );
    }

    #[test]
    fn equal_connections_take_one_line() {
        let over_relay = Link {
            way: Some("over the relay https://relay.example.com/".into()),
            ..link()
        };
        let unknown = Link {
            way: None,
            ..link()
        };
        let report = Report::Gateway(GatewayReport {
            key: KEY.parse().unwrap(),
            since: 0,
            visitors: 7,
            relay: Some(RelayReport {
                hostname: "gateway.example.com".into(),
                certificate: CertificateState::Problem("it points nowhere".into()),
                caa: Some("gateway.example.com. CAA 0 issue \"ca.example\"".into()),
            }),
            agents: vec![ServingAgent {
                key: KEY.parse().unwrap(),
                hostnames: vec!["a.example".into(), "b.example".into()],
                links: vec![link(), over_relay, unknown, link()],
                runs: 2,
                leaving_runs: 1,
            }],
        });
        let text = in_words(&report, 59);
        for part in [
            "\n  An agent is stopping here. It finishes what is under way, and gets new visitors only when there is no other agent.\n",
            "for 59 s.\n",
            "\ngateway.example.com\n  the relay for agents whose network blocks UDP\n",
            "  certificate: none from the authority yet; evapod tries again by itself: it points nowhere\n",
            "\n    gateway.example.com. CAA 0 issue \"ca.example\"\n",
            "\na.example, b.example\n",
            "  2 connections, direct, 192.0.2.1:443; post-quantum key exchange (X25519MLKEM768)\n",
            "  1 connection, over the relay",
            "  1 connection, way not known; post-quantum",
            "a stolen key too",
        ] {
            assert!(text.contains(part), "{part:?} is not in:\n{text}");
        }
    }

    fn site(certificate: CertificateState) -> SiteReport {
        SiteReport {
            hostname: "app.example.com".into(),
            served: true,
            certificate,
            caa: None,
            origins_down: vec![],
        }
    }

    fn agent_with(site: SiteReport) -> AgentReport {
        AgentReport {
            health: Health {
                state: Status::Connected,
                since: 0,
                problem: None,
                refused_change: None,
            },
            gateway: KEY.parse().unwrap(),
            links: vec![link()],
            sites: vec![site],
            visitors: VisitorCounts::default(),
            bandwidth: BandwidthConfig::default(),
            leaves_after: None,
        }
    }

    /// What needs a person at the time `now`, in one text.
    fn needs(report: Report, now: u64) -> String {
        let problems = problems(&report, Some("share.example.com"), false, now);
        let lines = problems.iter().map(|problem| {
            let about = problem.about.as_deref().unwrap_or("everything");
            format!("{about}: {}\n", problem.what)
        });
        lines.collect()
    }

    const DAY: u64 = 86400;

    #[test]
    fn a_certificate_from_files_needs_a_person_when_it_is_late() {
        let needs = |now| {
            let site = site(CertificateState::Files {
                until: 100 * DAY,
                late_at: 86 * DAY,
            });
            needs(Report::Agent(agent_with(site)), now)
        };
        assert_eq!(needs(85 * DAY), "");
        let text = needs(87 * DAY);
        assert!(text.starts_with("app.example.com: the certificate runs out in 13 d 0 h. Renew"));
        let text = needs(101 * DAY);
        assert!(
            text.contains("the certificate ran out 1 d 0 h ago"),
            "{text}"
        );
    }

    #[test]
    fn a_certificate_that_evapod_renews_needs_a_person_only_when_that_fails_for_long() {
        let needs_now = |report| needs(report, 0);
        let needs = |now, problem: Option<&str>| {
            let certificate = CertificateState::Issued {
                until: 90 * DAY,
                late_at: 80 * DAY,
                problem: problem.map(Into::into),
            };
            needs(Report::Agent(agent_with(site(certificate))), now)
        };
        assert_eq!(needs(70 * DAY, Some("the authority is away")), "");
        let text = needs(81 * DAY, Some("the authority is away"));
        assert!(
            text.contains("runs out in 9 d 0 h and could not be renewed: the authority is away")
        );
        assert!(needs(81 * DAY, None).contains("could not be renewed"));
        for certificate in [
            CertificateState::Ordered,
            CertificateState::Problem("it points nowhere".into()),
        ] {
            let text = needs_now(Report::Agent(agent_with(site(certificate))));
            assert!(text.contains("there is no certificate"), "{text}");
        }
    }

    #[test]
    fn a_site_that_nobody_serves_needs_a_person() {
        let mut report = agent_with(site(CertificateState::Files {
            until: 100 * DAY,
            late_at: 86 * DAY,
        }));
        report.sites[0].served = false;
        report.sites[0].origins_down = vec![OriginDown {
            origin: "127.0.0.1:3000".into(),
            since: 0,
            problem: "Connection refused".into(),
        }];
        let text = needs(Report::Agent(report.clone()), 60);
        assert!(
            text.contains("app.example.com: the gateway does not send"),
            "{text}"
        );
        let down =
            "your web server at 127.0.0.1:3000 does not answer, for 1 min: Connection refused";
        assert!(text.contains(down), "{text}");
        assert!(in_words(&Report::Agent(report.clone()), 60).contains(down));

        // Without a connection the gateway cannot send anybody, and one reason is enough.
        report.health.state = Status::Waiting;
        report.health.problem = Some("cannot reach the gateway in time".into());
        let text = needs(Report::Agent(report), 60);
        let away =
            "everything: the agent is not connected, for 1 min: cannot reach the gateway in time";
        assert!(text.starts_with(away), "{text}");
        assert!(!text.contains("does not send"), "{text}");
    }

    #[test]
    fn a_gateway_misses_its_agents_but_not_those_that_share_a_page() {
        let agent = |names: &[&str], links| ServingAgent {
            key: KEY.parse().unwrap(),
            hostnames: names.iter().map(ToString::to_string).collect(),
            links,
            runs: 1,
            leaving_runs: 0,
        };
        let text = needs(
            Report::Gateway(GatewayReport {
                key: KEY.parse().unwrap(),
                since: 0,
                visitors: 0,
                relay: Some(RelayReport {
                    hostname: "gateway.example.com".into(),
                    certificate: CertificateState::Problem("it points nowhere".into()),
                    caa: None,
                }),
                agents: vec![
                    agent(&["here.example.com"], vec![link()]),
                    agent(&["away.example.com"], vec![]),
                    agent(&["abc.share.example.com"], vec![]),
                    agent(&["notshare.example.com"], vec![]),
                ],
            }),
            0,
        );
        let about: Vec<_> = text
            .lines()
            .map(|line| line.split(':').next().unwrap())
            .collect();
        assert_eq!(
            about,
            [
                "gateway.example.com",
                "away.example.com",
                "notshare.example.com"
            ]
        );
    }

    #[test]
    fn a_site_that_visitors_do_not_reach_through_cloudflare_needs_a_person() {
        let reaches = [
            Reach::Unknown,
            Reach::Here,
            Reach::No("no address".into()),
            Reach::Guarded("a login".into()),
        ];
        let names = ["a.example", "b.example", "c.example", "d.example"];
        let sites = reaches.into_iter().zip(names);
        let sites = sites.map(|(reach, name)| CloudflareSite {
            hostname: name.into(),
            reach,
            origins_down: vec![],
        });
        let report = CloudflareReport {
            health: Health {
                state: Status::Connected,
                since: 0,
                problem: None,
                refused_change: None,
            },
            version: "2026.5.0".into(),
            starts: 1,
            connections: 4,
            service: "http://127.0.0.1:2001".into(),
            sites: sites.collect(),
            requests: 0,
        };
        assert_eq!(
            needs(Report::Cloudflare(report), 0),
            "c.example: visitors do not arrive here: no address\n"
        );
    }

    #[test]
    fn a_program_finds_what_needs_a_person_next_to_the_report() {
        let report = Report::Agent(agent_with(site(CertificateState::Ordered)));
        let problems = problems(&report, None, false, 0);
        let told = Told {
            report: &report,
            problems: &problems,
        };
        let json = serde_json::to_value(&told).unwrap();
        assert_eq!(json["role"], "agent");
        assert_eq!(json["sites"][0]["hostname"], "app.example.com");
        assert_eq!(json["problems"][0]["about"], "app.example.com");
        assert_eq!(
            json["problems"][0]["what"],
            "there is no certificate from the authority yet"
        );
    }

    #[test]
    fn an_agent_that_stands_by_needs_no_certificate_from_an_authority() {
        let needs = |certificate| {
            let report = Report::Agent(agent_with(site(certificate)));
            problems(&report, None, true, 10).len()
        };
        assert_eq!(needs(CertificateState::Problem("another one".into())), 0);
        assert_eq!(needs(CertificateState::Ordered), 0);
        // This one would be missing on the day on which it has to serve.
        let (until, late_at) = (20, 5);
        assert_eq!(needs(CertificateState::Files { until, late_at }), 1);
    }

    #[test]
    fn json_cannot_write_to_the_terminal() {
        let text = "a\u{9b}31m\u{7f}\u{202e}\u{1b}\nü";
        let json = escaped(&serde_json::to_string_pretty(&[text]).unwrap());
        let shown = json.replace('\n', "");
        assert_eq!(plain(&shown), shown, "{json:?}");
        assert_eq!(serde_json::from_str::<Vec<String>>(&json).unwrap(), [text]);
    }

    /// Reasons can be in the words of somebody else.
    #[test]
    fn a_reason_cannot_write_to_the_terminal() {
        let text = list(&[Problem::of("app.example.com", "red \u{1b}[31m\nand a line")]);
        assert_eq!(text.lines().count(), 2, "{text:?}");
        assert!(!text.contains('\u{1b}'), "{text:?}");
    }

    #[test]
    fn a_name_leads_elsewhere_only_when_that_is_certain() {
        let set = |list: &[&str]| -> BTreeSet<IpAddr> {
            list.iter().map(|ip| ip.parse().unwrap()).collect()
        };
        let gateway = set(&["192.0.2.1"]);
        for (site, elsewhere) in [
            (set(&["192.0.2.1"]), false),
            // The agent was told only one of the gateway's addresses.
            (set(&["192.0.2.1", "2001:db8::1"]), false),
            (set(&["192.0.2.1", "192.0.2.9"]), true),
            (set(&["192.0.2.9"]), true),
            (set(&["2001:db8::9"]), true),
            (set(&[]), true),
        ] {
            assert_eq!(leads_elsewhere(&site, &gateway), elsewhere, "{site:?}");
        }
        assert!(!leads_elsewhere(&set(&["192.0.2.9"]), &set(&[])));
    }

    #[test]
    fn dns_is_right_only_when_every_address_is_the_gateway() {
        let set = |list: &[&str]| list.iter().map(|ip| ip.parse().unwrap()).collect();
        let gateway = set(&["192.0.2.1", "2001:db8::1"]);
        assert_eq!(
            compare(&set(&["192.0.2.1"]), &gateway),
            "points to the gateway"
        );
        let half = compare(&set(&["192.0.2.1", "192.0.2.9"]), &gateway);
        assert!(half.contains("but the gateway is at"), "{half}");
        assert!(compare(&set(&[]), &gateway).starts_with("points nowhere"));
        assert!(compare(&set(&["192.0.2.1"]), &set(&[])).contains("unknown"));
    }
}
