//! Property-based robustness tests for the parsers of guest-controlled and
//! snapshot input in this crate: malformed input must produce an error or be
//! dropped, never a panic, an unbounded loop or an unbounded allocation.
//!
//! Default case counts keep `cargo test` fast. Raise them with
//! `PROPTEST_CASES=<n>`; see "Robustness tests" in vmm/README.md.

#[global_allocator]
static ALLOCATOR: support::Tracking = support::Tracking;

mod blk;
mod devices;
mod findings;
mod mmio;
mod net_vsock;
mod restore;
mod support;
mod vqueue;
