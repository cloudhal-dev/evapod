//! A part of [evapod](https://github.com/cloudhal-dev/evapod) that promises nothing to others: anything in it can change
//! with every version. It is here because the command `evapod` needs it.
//!
//! [`gateway`] runs on a server with a public address and forwards visitors' TLS connections, still
//! encrypted, to the agent that serves the host name. [`agent`] runs next to the origin, dials out
//! to the gateway, terminates TLS and proxies HTTP. [`connector`] is what the command line starts.

mod acme;
pub mod agent;
pub mod bandwidth;
pub mod certs;
pub mod cloudflared;
pub mod config;
pub mod connector;
pub mod files;
pub mod gateway;
pub mod headers;
pub mod hello;
pub mod inflow;
pub mod ingress;
pub mod join;
pub mod keys;
pub mod leaving;
pub mod limits;
pub mod link;
pub mod origin;
pub mod proxy;
mod redirect;
pub mod reload;
mod splice;
pub mod state;
pub mod status;
pub mod transport;
pub mod wire;
