# smoltcp fork

A fork of [smoltcp](https://github.com/smoltcp-rs/smoltcp) that ends TCP connections in packet tunnels, mainly on phones.

- Read [FORK.md](FORK.md) first. It lists every difference from upstream with its reason, the checks, and how to take changes from upstream.
- Keep the difference from upstream small. Every changed line has a reason that belongs to this fork. The best patch is one that upstream has.
- Use the names of the RFCs, Linux and upstream smoltcp.
- Use the latest stable Rust and the latest tools. The fork does not support older versions. Nightly is only for Miri, fuzzing and the 16-bit build.
- Show a defect with a failing test before you fix it. Tests look at segments, timers and buffers, not at private state.
- Compare performance by instruction counts (`examples/tcp_profile.rs` with callgrind). Times on a shared machine are too noisy.
- `ci.sh` and `.github/` belong to upstream and stay unchanged.
- This repository is public: no private details in code, documents or commits.
- Commit or push only when asked. Users pin a commit, so a change reaches them only when they update their `rev`.
