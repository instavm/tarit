# Contributing to Tarit

Thanks for your interest. This document covers the repository layout, how to
build and test, and the conventions we follow.

## Layout

```
vmm/     the Tarit VMM (microVM monitor) - its own cargo workspace
orch/    taritd, the orchestrator and control plane - its own cargo workspace
proto/   tarit-proto, the shared UDS wire protocol crate (KVM-free)
```

`vmm/` and `orch/` are independent cargo workspaces, so the VMM builds and ships
on its own. Both depend on `proto/` (a path dependency) for the wire types.

## The wire protocol lives in one place

All types that cross the VMM Unix socket (requests, responses, VM config, VM
status, PTY frames) are defined once in `proto/` (`tarit-proto`). `vmm-core` and
`vmm-api` re-export them; `taritd` consumes them. Do not add a second copy of a
wire type. If you change the protocol, change it in `proto/` and both sides move
together.

## Toolchain

- Rust stable and Python 3 for the Makefile build.
- To install, run `make build` as your regular user, then `sudo make install`.
  For the VMM alone, use `make vmm` and `sudo make install-vmm`. The Makefile
  records the feature set and binary digest checked by the install target.
- Host for running microVMs: x86_64 Linux with KVM. macOS can build and
  cross-check but cannot run guests.

## Build and test

Run from the repository root. Each command selects its workspace explicitly.

```sh
# shared protocol crate
cargo test --manifest-path proto/Cargo.toml

# the VMM (unit + non-KVM tests work on macOS; KVM tests need Linux+KVM)
cargo test --manifest-path vmm/Cargo.toml --workspace
cargo build --manifest-path vmm/Cargo.toml --release -p vmm --features boot  # Linux

# the orchestrator
cargo test --manifest-path orch/Cargo.toml --workspace
cargo build --manifest-path orch/Cargo.toml --release -p taritd
```

Before sending a change, run in the workspace you touched:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

KVM-dependent end-to-end tests live in `orch/tests/` and `vmm/ci/`; they run on a
Linux+KVM host. See `orch/docs/RESILIENCE.md` for the tested scenarios.

## Merging into main

Add ready pull requests to the [merge queue](https://github.com/instavm/tarit/queue/main)
in dependency order. GitHub tests each proposed merge against the latest main
and the changes ahead of it. A failed group needs investigation before requeueing.

When the queue is active, PR checks can defer unaffected Rust workspaces.
For example, a VMM-only change defers the orchestrator tests and PostgreSQL
integration. Documentation and SDK-only changes can defer both Rust workspaces
and the musl build. The protocol, SDK and guest agent checks always run.

Changes to shared protocol code, build settings, CI or unrecognized paths get
the full suite. So do merge groups, pushes to main and PRs where CI cannot
confirm the queue is active. Privileged KVM tests stay on trusted refs.

## Conventions

- One VMM process per microVM. MMIO-only transport, no
  PCI. Every device implements a `Persist` trait for snapshot/restore.
- KVM is behind a trait so non-KVM logic is unit-testable on macOS.
- Keep commits scoped and describe the why. Commit per logical change.
- Plain, precise docs and comments. No marketing filler.

## License and contributions

Tarit is licensed under **AGPL-3.0-or-later** (see `LICENSE`). The AGPL network
clause means anyone who runs a modified Tarit as a network service must offer
their modified source to that service's users.

By submitting a contribution, you agree that it is licensed under
AGPL-3.0-or-later. So that the project can also offer a commercial license
alongside the AGPL (dual licensing) without having to track down every
contributor later, you additionally grant The Tarit Authors the right to
relicense your contribution under other terms. For substantial contributions we
may ask you to sign a Contributor License Agreement (CLA) that records this.
