# Differences from upstream

Based on upstream `main` at `9061cfc` (after v0.13.1). `git log upstream/main..` shows the patches, one logical change each, and `git diff upstream/main -- src` the total.

The fork serves many TCP connections in a process with little memory. The remote end is the kernel of the same device, so round trips are short, and loss comes in bursts when the tunnel drops packets. The caller finds the socket of a segment itself and calls it directly; it does not use `Interface::poll` or `SocketSet`.

## What differs and why

| Change | Reason | Where |
|---|---|---|
| SND.NXT (`local_seq_next`) is separate from the transmit cursor (`remote_last_seq`), which goes back to SND.UNA after a timeout | ACKs and RSTs carried an old sequence number after a timeout, and an ACK of data that was never sent was accepted | `socket/tcp.rs` |
| An in-window segment can fill a gap or deliver a FIN with an older ACK within MAX.SND.WND (RFC 5961) | Reordering in a two-way stream could stall it for a full retransmission timeout. The older ACK and window cannot change the sender | `process()` |
| A close in SYN-RECEIVED waits for the SYN-ACK to be acknowledged. A reset ends the connection | The socket could skip its FIN or return to LISTEN after close | `close()`, `process()` |
| NewReno recovery (RFC 6582) with one reduction per loss episode and one MSS of credit per additional duplicate ACK (RFC 5681) | Multiple losses needed a timeout of 1 s. Counting the third ACK twice or using a large peer MSS could release the whole send queue | `socket/tcp.rs`, `congestion/` |
| A new SACK counts even with data or a window update. A block covering more than two MSS can trigger fast retransmit (RFC 6675) | Reordered reports could delay recovery until the retransmission timeout. Repeated blocks could inflate the congestion window | `record_sack()`, `process()` |
| The local MSS bounds the delayed ACK threshold | A large peer MSS could delay the ACK of two full segments | `immediate_ack_to_transmit()` |
| Check for unsent data before calculating the size of a full segment | A direct caller checks after each burst and again to schedule the next poll. Only Nagle needs the size here | `seq_to_transmit()` |
| A fast retransmit stays inside the window | It could also send data beyond it | `dispatch()` |
| Initial window of 10 segments (RFC 6928) | Upstream starts with 2048 octets | `congestion/` |
| The receive buffer bounds incoming data. The socket accepts a FIN at RCV.NXT even after duplicate data and ignores a FIN after truncated data | Window scaling can round the right edge down. An ACK one octet below RCV.NXT can reopen a closed window | `process()` |
| Reuse and a reset to LISTEN clear congestion, ACK, SACK and timestamp history while preserving configuration | A previous timeout reduced the next initial window to one segment and the previous peer could disable timestamps | `reset()`, `process()` |
| A paused SYN-ACK only schedules the connection timeout. Idle established sockets time out only with keepalive | A paused socket could poll continuously. An idle socket could send a reset with no outstanding data | `timeout_at()`, `dispatch()`, `poll_at()` |
| The window scale is at most 14 and one unit fits the initial receive capacity | With a large configured maximum and little free memory the window could stay closed after a full read | `window_shift()` |
| The UDP checksum may be omitted on IPv4 only (RFC 8200 section 8.1) | With receive checks enabled a zero checksum passed on IPv6 | `wire/udp.rs` |
| Payload after the remote's FIN is ignored | It was delivered to the application | `process()` |
| LAST-ACK processes window updates while data is queued | The end of a response could wait for 60 s | `process()` |
| The ACK in TIME-WAIT is not delayed | The application can remove the socket before the timer expires | `delayed_ack_expired()` |
| At the end of TIME-WAIT, unread data stays | The socket was reset, and an application that reads slowly lost the end of the data | `dispatch()` |
| The timer for zero window probes stops when all data is acknowledged | If the window stayed closed, `poll_at` returned `Now` for ever and each poll sent an ACK | `process()` |
| Feature `socket-tcp-dynamic-buffer`: `Socket::new_dynamic`, `DynamicBufferConfig`, `MemoryPool`, `Socket::shrink_send_buffer`, `Socket::release_recv_buffer` | An idle connection holds no buffer instead of its largest ones | `storage/memory_pool.rs`, `storage/ring_buffer.rs`, hooks in `socket/tcp.rs` |
| `accepts`, `process`, `dispatch`, `poll_at`, `rst_reply` and `window_to_update` of `tcp::Socket` are public, with `socket::PollAt` | `Interface::poll` compares every segment with every socket and asks every socket on every poll. A caller with a hash table and a queue of the changed sockets does neither | `socket/tcp.rs`, `socket/mod.rs` |

## Rules that must hold

- `remote_last_seq <= local_seq_next`. ACKs are checked against `local_seq_next`.
- The sender remembers the latest SACK block and the bounds of earlier reports across partial ACKs. With more than two blocks it can miss new data inside those bounds. Without congestion control, the byte threshold applies only when one retransmission can fill the entire gap and the rest of the flight is SACKed.
- The capacity of a growing buffer changes only in `RingBuffer::set_capacity`, which also changes its charge. Dropping the buffer returns the charge.
- An empty buffer can have no storage, but its capacity, its charge and the window stay. Before a write, `RingBuffer::allocate` gets the storage again.
- If growth fails, the buffer keeps its storage and charge. If the first allocation fails, the socket aborts. It must never acknowledge missing bytes or report a clean end of stream.
- The receive buffer of an open connection never shrinks, because the right edge of the window must not move left. A small initial buffer may limit the largest window it can advertise.
- Every buffer may hold 4096 octets, even if the pool is exhausted. So the pool can exceed its budget by at most 8 KiB per connection.

## Checks

With the latest stable Rust, for the features that the change touches and for the default features:

```sh
cargo test
cargo test --no-default-features --features std,log,medium-ip,proto-ipv4,proto-ipv6,socket-tcp,socket-tcp-cubic,socket-tcp-dynamic-buffer
cargo test --features socket-tcp-cubic,socket-tcp-reno,socket-tcp-dynamic-buffer,socket-tcp-pause-synack
cargo test --release --features _netsim netsim
cargo clippy --tests --examples --features socket-tcp-cubic,socket-tcp-reno,socket-tcp-dynamic-buffer -- -D warnings
cargo check --no-default-features --features medium-ip,proto-ipv4,proto-ipv6,socket-tcp,socket-udp
```

`ci.sh` has the complete list of upstream's feature sets. The fork adds no unsafe code; if that changes, run its tests with Miri.

## Taking changes from upstream

1. `git fetch upstream && git merge upstream/main`. For a conflict, take upstream's version first, then ask whether the patch is still needed.
2. Remove a patch when upstream has the same behaviour. Its tests tell: they fail without the patch.
3. Run the checks and update the commit at the top of this file.
