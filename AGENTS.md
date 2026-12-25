# smoltcp fork

Our fork of `smoltcp`, used by the packet tunnels in `tunnel-lib-rust`.

- Read [FORK.md](FORK.md) before you change code. It owns the differences from upstream, the invariants that must hold, the checks before a release, and how to take changes from upstream.
- `./ci.sh help` lists the checks. Start with `TRACE=0 ./ci.sh quick` and `TRACE=0 ./ci.sh clippy`, then run the tests of the area you changed. For unsafe code, parsing or dynamic buffers, also run the Miri commands in FORK.md.
- Use the latest stable Rust and the latest tools. The fork does not support older versions. Nightly is only for benchmarks, fuzzing, Miri and the 16-bit build.
- Keep the diff to upstream small: every changed line has a reason that belongs to the fork.
- Compare performance only with matched runs of both builds on the same machine. Cloud machines are too noisy for the 2% limit in FORK.md; there, compare instruction counts with `valgrind --tool=callgrind`.
- Commit or push only when asked. `tunnel-lib-rust` pins a commit of this repository, so a change reaches it only when its `rev` in `Cargo.toml` is updated.
