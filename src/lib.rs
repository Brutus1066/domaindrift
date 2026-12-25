//! DomainDrift: watch your own domains and see what changed. DNS records, mail policy (SPF,
//! DMARC, MTA-STS, DKIM), the TLS certificate, the registration and where http:// and https:// lead,
//! compared with a baseline you accept. Read-only: it asks public DNS and the domain
//! registries, and makes a few web requests.
//!
//! The library exists for the program and its tests, and may change in any release.

pub mod checks;
pub mod collect;
pub mod demo;
pub mod diff;
pub mod headers;
pub mod live;
pub mod mail;
pub mod model;
pub mod net;
pub mod registry;
pub mod report;
pub mod run;
pub mod store;
