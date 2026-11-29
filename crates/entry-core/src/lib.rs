//! Meshrix Entry native core — shared domain for the managed-device CLI
//! and GPUI desktop shell.
//!
//! Module map:
//! - `error`        typed entry errors used by the managed and agent layers
//! - `b64`          strict base64url helpers
//! - `keys`         Ed25519 generation/signing, HKDF, fingerprints, opaque ids
//! - `custody`      OS custody adapters: macOS Keychain, Windows DPAPI, encrypted file
//! - `private_fs`   private filesystem boundary: owned dirs, no-follow reads,
//!   atomic durable writes
//! - `sandbox`      cross-platform OS execution sandbox and self-escalation lock
//! - `terminal`     ANSI/VT terminal stream sanitizer neutralizing escape injection
//! - `managed`      managed-device product: configuration, durable journal,
//!   signature verification, server transport, local service and canonical runtime
//! - `agent`        A4AA agent adaptation, AwP profile registry and execution

pub mod agent;
pub mod b64;
pub mod custody;
pub mod error;
pub mod keys;
pub mod managed;
pub mod private_fs;
pub mod sandbox;
pub mod terminal;

pub use error::{effect_outcome, EntryError, Result};
