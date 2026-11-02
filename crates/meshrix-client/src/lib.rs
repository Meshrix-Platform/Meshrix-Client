//! `meshrix-client` — embeddable Meshrix client SDK.
//!
//! The crate composes the same custody → device-identity → inner-TLS →
//! relay-session sequence the Entry product drives, behind one neutral
//! surface:
//!
//! - [`enroll_device`] mints a device identity into the selected custody
//!   backend and returns the public material a registration ceremony binds.
//! - [`MeshrixClient::open`] connects an enrolled device to its endpoint.
//! - [`MeshrixClient::invoke`] forwards one governed operation
//!   (`method` + `params`) over the session and resolves with the
//!   endpoint's `outcome` value.
//! - [`MeshrixClient::query`] reads the endpoint's own operation ledger —
//!   never a local guess — after a reconnect or an ambiguous result.
//!
//! The SDK carries no product semantics: operation names and payloads are
//! caller-owned (`"release.intent"`, `"storage.sync"`, …). Identity,
//! pairing, transport bounds and operation recovery live in
//! `meshrix-entry-core`; this crate does not reimplement them.

mod client;
mod config;
mod enroll;

pub use client::MeshrixClient;
pub use config::{ClientConfig, CustodyChoice, FileCustody};
pub use enroll::{enroll_device, EnrolledDevice};

pub use meshrix_entry_core::error::{entry_error, EntryError, Result};
pub use meshrix_entry_core::relay::entry::{EntrySessionEvent, SessionStateView};
