//! DomainDrift: watch your own domains and see what changed. DNS records, mail policy (SPF,
//! DMARC, MTA-STS, DKIM), the TLS certificate and where http:// and https:// lead, compared with
//! a baseline you accept. Read-only: it only asks public DNS and makes a few HTTPS requests.

pub mod checks;
pub mod collect;
pub mod demo;
pub mod diff;
pub mod headers;
pub mod live;
pub mod mail;
pub mod model;
pub mod net;
pub mod report;
pub mod run;
pub mod store;
