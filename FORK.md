# Differences from upstream

Based on upstream `main` at `9061cfc` (after v0.13.1). `git log upstream/main..` shows the patches, one logical change each, and `git diff upstream/main -- src` the total.

The fork serves many TCP connections in a process with little memory. The remote end is the kernel of the same device, so round trips are short, and loss comes in bursts when the tunnel drops packets. The caller finds the socket of a segment itself and calls it directly; it does not use `Interface::poll` or `SocketSet`.

## What differs and why

| Change | Reason | Where |
|---|---|---|
| SND.NXT (`local_seq_next`) is separate from the transmit cursor (`remote_last_seq`), which goes back to SND.UNA after a timeout | ACKs and RSTs carried an old sequence number after a timeout, and an ACK of data that was never sent was accepted | `socket/tcp.rs` |
| NewReno recovery (RFC 6582): `enum Recovery`, `Controller::on_partial_ack` | Two or more lost segments needed a timeout of 1 s, and the window was reduced late or several times | `socket/tcp.rs`, `congestion/` |
| With SACK, an ACK is a duplicate ACK if and only if it reports new data above it (RFC 6675) | Data or a new window in the ACK stopped fast retransmit, and segments sent again after a timeout started it | `socket/tcp.rs` |
| A fast retransmit stays inside the window | It could also send data beyond it | `dispatch()` |
| Initial window of 10 segments (RFC 6928) | Upstream starts with 2048 octets | `congestion/` |
| The receive buffer limits what is accepted, not the last window field; a FIN after cut data is ignored; an ACK one octet below RCV.NXT can open a closed window | The scaled window field can move the right edge left, and the field of a SYN is not scaled | `process()` |
| A RST that returns the socket to LISTEN resets the connection state | The next connection started with the ACK number and the recovery state of the refused one | `process()` |
| Payload after the remote's FIN is ignored | It was delivered to the application | `process()` |
| LAST-ACK processes window updates while data is queued | The end of a response could wait for 60 s | `process()` |
| The ACK in TIME-WAIT is not delayed | The application can remove the socket before the timer expires | `delayed_ack_expired()` |
| At the end of TIME-WAIT, unread data stays | The socket was reset, and an application that reads slowly lost the end of the data | `dispatch()` |
| The timer for zero window probes stops when all data is acknowledged | If the window stayed closed, `poll_at` returned `Now` for ever and each poll sent an ACK | `process()` |
| Feature `socket-tcp-dynamic-buffer`: `Socket::new_dynamic`, `DynamicBufferConfig`, `MemoryPool`, `Socket::shrink_send_buffer`, `Socket::release_recv_buffer` | An idle connection holds no buffer instead of its largest ones | `storage/memory_pool.rs`, `storage/ring_buffer.rs`, hooks in `socket/tcp.rs` |
| `accepts`, `process`, `dispatch`, `poll_at`, `rst_reply` and `window_to_update` of `tcp::Socket` are public, with `socket::PollAt` | `Interface::poll` compares every segment with every socket and asks every socket on every poll. A caller with a hash table and a queue of the changed sockets does neither | `socket/tcp.rs`, `socket/mod.rs` |

## Rules that must hold

- `remote_last_seq <= local_seq_next`. ACKs are checked against `local_seq_next`.
- The capacity of a growing buffer changes only in `RingBuffer::set_capacity`, which also changes its charge. Dropping the buffer returns the charge.
- An empty buffer can have no storage, but its capacity, its charge and the window stay. Before a write, `RingBuffer::allocate` gets the storage again.
- The receive buffer of an open connection never shrinks, because the right edge of the window must not move left. The window scale follows from its largest size.
- Every buffer may hold 4096 octets, even if the pool is exhausted. So the pool can exceed its budget by at most 8 KiB per connection.

## Checks

With the latest stable Rust, for the features that the change touches and for the default features:

```sh
cargo test
cargo test --no-default-features --features std,log,medium-ip,proto-ipv4,proto-ipv6,socket-tcp,socket-tcp-cubic,socket-tcp-dynamic-buffer
cargo test --release --features _netsim netsim
cargo clippy --tests --examples --features socket-tcp-cubic,socket-tcp-reno,socket-tcp-dynamic-buffer -- -D warnings
cargo check --no-default-features --features medium-ip,proto-ipv4,proto-ipv6,socket-tcp,socket-udp
```

`ci.sh` has the complete list of upstream's feature sets. The fork adds no unsafe code; if that changes, run its tests with Miri.

## Taking changes from upstream

1. `git fetch upstream && git merge upstream/main`. For a conflict, take upstream's version first, then ask whether the patch is still needed.
2. Remove a patch when upstream has the same behaviour. Its tests tell: they fail without the patch.
3. Run the checks and update the commit at the top of this file.
