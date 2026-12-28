//! The private side. It dials out to the gateway, keeps that connection and serves the visitors
//! that arrive on it.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, ensure};
use futures_util::{StreamExt, future::try_join_all};
use iroh::{
    Endpoint, EndpointAddr, TransportAddr,
    endpoint::{Connection, ConnectionError, RecvStream, SendStream},
};
use tokio::{sync::watch, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::{
    config::{EvapodConfig, GatewayAddress},
    connector::Status,
    keys,
    proxy::{Proxy, Site},
    transport,
    wire::{self, Register, Registered, VisitorHeader, close},
};

const CONNECT: Duration = Duration::from_secs(10);
const HEADER: Duration = Duration::from_secs(5);
const FIRST_RETRY: Duration = Duration::from_millis(100);
const LONGEST_RETRY: Duration = Duration::from_secs(5);

/// Serves the sites until `stop`. It returns early only for an error that retrying cannot fix.
pub async fn run(
    config: EvapodConfig,
    status: watch::Sender<Status>,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    let secret_key = keys::load(&config.secret_key_file)?;
    ensure!(!config.sites.is_empty(), "the configuration names no site");
    let mut sites = HashMap::new();
    for site in &config.sites {
        let site = Site::new(site)?;
        let previous = sites.insert(site.hostname.clone(), Arc::new(site));
        ensure!(previous.is_none(), "a site is configured twice");
    }
    let relay = config
        .gateway
        .relay_url
        .clone()
        .map(|url| transport::Relay {
            url,
            ca_file: config.gateway.relay_ca_file.as_deref(),
        });
    let endpoint = transport::builder(secret_key, relay, &config.transport)?
        .bind()
        .await?;
    let agent = Agent {
        endpoint: endpoint.clone(),
        gateway: config.gateway,
        sites: Arc::new(sites),
        proxy: Proxy::default(),
        // It only has to differ from the run before.
        run: SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64,
        status,
    };
    let connections = (0..config.connections.get()).map(|number| agent.keep_connected(number));
    let result = tokio::select! {
        result = try_join_all(connections) => result.map(|_| ()),
        () = stop.cancelled() => Ok(()),
    };
    // Sends the close, so the gateway stops choosing this agent at once.
    endpoint.close().await;
    result
}

struct Agent {
    endpoint: Endpoint,
    gateway: GatewayAddress,
    sites: Arc<HashMap<String, Arc<Site>>>,
    proxy: Proxy,
    run: u64,
    status: watch::Sender<Status>,
}

impl Agent {
    /// Keeps one of the connections. The first one speaks for all in the status.
    async fn keep_connected(&self, number: u8) -> anyhow::Result<()> {
        let report = |status| {
            if number == 0 {
                self.status.send_replace(status);
            }
        };
        let mut retry = FIRST_RETRY;
        loop {
            report(Status::Connecting);
            match timeout(CONNECT, self.connect()).await {
                Ok(Ok(connection)) => {
                    retry = FIRST_RETRY;
                    report(Status::Connected);
                    let reason = self.serve(&connection).await;
                    warn!(%reason, "lost the gateway");
                    stop_if_refused(&reason)?;
                }
                Ok(Err(error)) => {
                    if let Some(reason) = error.downcast_ref::<ConnectionError>() {
                        stop_if_refused(reason)?;
                    }
                    warn!(error = format!("{error:#}"), "cannot reach the gateway");
                }
                Err(_) => warn!("cannot reach the gateway in time"),
            }
            report(Status::Waiting);
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(LONGEST_RETRY);
        }
    }

    async fn connect(&self) -> anyhow::Result<Connection> {
        let mut address = EndpointAddr::new(self.gateway.id);
        for name in &self.gateway.addresses {
            // Resolved on every try, so a gateway that moved is found again.
            match tokio::net::lookup_host(name).await {
                Ok(found) => address.addrs.extend(found.map(TransportAddr::Ip)),
                Err(error) => warn!(name, %error, "cannot resolve a gateway address"),
            }
        }
        if let Some(url) = &self.gateway.relay_url {
            address = address.with_relay_url(url.clone());
        }
        ensure!(!address.is_empty(), "no address of the gateway is known");

        let connection = self.endpoint.connect(address, wire::ALPN).await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        let hostnames = self.sites.keys().cloned().collect();
        let request = Register {
            hostnames,
            run: self.run,
        };
        wire::write_message(&mut send, &request).await?;
        let answer: Registered = match wire::read_message(&mut recv).await {
            Ok(answer) => answer,
            // The reason for a refusal is on the connection, not on the stream.
            Err(error) => match connection.close_reason() {
                Some(reason) => return Err(reason.into()),
                None => return Err(error.context("the gateway did not answer")),
            },
        };
        if !answer.refused.is_empty() {
            warn!(refused = ?answer.refused, "the gateway does not let this agent serve these");
        }
        ensure!(
            !answer.accepted.is_empty(),
            "the gateway accepted no host name"
        );
        info!(accepted = ?answer.accepted, "connected to the gateway");
        Ok(connection)
    }

    async fn serve(&self, connection: &Connection) -> ConnectionError {
        let mut visitors = JoinSet::new();
        let mut paths = connection.paths_stream();
        let mut current = None;
        loop {
            tokio::select! {
                Some(paths) = paths.next() => {
                    let selected = paths.iter().find(|path| path.is_selected());
                    let selected = selected.map(|path| path.remote_addr().clone());
                    if selected.is_some() && selected != current {
                        info!("the way to the gateway: {:?}", selected.as_ref().expect("checked"));
                        current = selected;
                    }
                }
                accepted = connection.accept_bi() => match accepted {
                    Ok((send, recv)) => {
                        let (proxy, sites) = (self.proxy.clone(), self.sites.clone());
                        visitors.spawn(async move {
                            if let Err(error) = serve_visitor(proxy, &sites, send, recv).await {
                                debug!(error = format!("{error:#}"), "a visitor connection ended early");
                            }
                        });
                    }
                    Err(reason) => return reason,
                },
                Some(_) = visitors.join_next() => {}
            }
        }
    }
}

/// Trying again cannot help a key that is not on the gateway's list.
fn stop_if_refused(reason: &ConnectionError) -> anyhow::Result<()> {
    if let ConnectionError::ApplicationClosed(closed) = reason
        && closed.error_code == close::UNKNOWN_KEY.into()
    {
        anyhow::bail!("the gateway does not allow this agent's key");
    }
    Ok(())
}

async fn serve_visitor(
    proxy: Proxy,
    sites: &HashMap<String, Arc<Site>>,
    send: SendStream,
    mut recv: RecvStream,
) -> anyhow::Result<()> {
    let header = timeout(HEADER, VisitorHeader::read(&mut recv))
        .await
        .context("no visitor header in time")??;
    let site = sites
        .get(&header.server_name)
        .with_context(|| format!("no site {:?} here", header.server_name))?;
    let io = tokio::io::join(recv, send);
    proxy.serve(io, header.address.ip(), site.clone()).await
}
