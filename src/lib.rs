//! ZKAC v0 crate root.
//!
//! Scaffold only. This crate compiles a typed module surface for the five
//! components described in the parent specification at
//! `../PROTOCOL_V0.md`. No primitive is implemented yet.
//!
//! Standing security constraints live in `../SECURITY.md`. Library choices
//! are justified in `../ZKAC_PRIMITIVE_SURVEY.md`. Versions are pinned in
//! `Cargo.toml`. Any change that adds a cryptographic primitive must first
//! amend `SECURITY.md`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(unused_must_use)]

pub mod anchor;
pub mod bulletin;
pub mod commitment;
pub mod dkg;
pub mod log;
pub mod net_dkg;
pub mod proof;
