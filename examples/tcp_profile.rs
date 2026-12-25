//! Measures TCP sockets against a small scripted client, in virtual time.
//!
//! The client acknowledges every second segment, or one after 40 ms, and answers a gap with
//! duplicate ACKs that carry SACK ranges. Only the functions named `stack_*` run code of the
//! stack, so callgrind can count their instructions alone:
//!
//! ```text
//! cargo build --release --example tcp_profile \
//!     --features socket-tcp-cubic,socket-tcp-dynamic-buffer
//! valgrind --tool=callgrind --collect-atstart=no --toggle-collect='stack_*' \
//!     target/release/examples/tcp_profile send 16 1000
//! target/release/examples/tcp_profile loss
//! ```

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::*;
use std::collections::VecDeque;

const MTU: usize = 1400;
const BATCH: usize = 32;
const SERVER: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);
const CLIENT: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);
const SERVER_ADDR: IpAddress = IpAddress::Ipv4(SERVER);

/// One direction of the link: packets with their arrival time.
type Queue = VecDeque<(Instant, Vec<u8>)>;

struct Link {
    to_server: Queue,
    to_client: Queue,
    delay: Duration,
    /// Packets that one `poll` may still receive.
    budget: usize,
    spare: Vec<Vec<u8>>,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Queue, &'a mut Vec<Vec<u8>>, Instant);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = self.1.pop().unwrap_or_default();
        packet.resize(len, 0);
        let result = f(&mut packet);
        self.0.push_back((self.2, packet));
        result
    }
}

impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, now: Instant) -> Option<(Rx, Tx<'_>)> {
        if self.budget == 0 || self.to_server.front()?.0 > now {
            return None;
        }
        self.budget -= 1;
        let (_, packet) = self.to_server.pop_front()?;
        Some((
            Rx(packet),
            Tx(&mut self.to_client, &mut self.spare, now + self.delay),
        ))
    }

    fn transmit(&mut self, now: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.to_client, &mut self.spare, now + self.delay))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = MTU;
        caps.medium = Medium::Ip;
        caps
    }
}

/// The client end of one connection.
struct Client {
    port: u16,
    handle: SocketHandle,
    seq: TcpSeqNumber,
    /// Right edge of the server's receive window.
    window_end: TcpSeqNumber,
    window_scale: u8,
    rcv_nxt: TcpSeqNumber,
    received: usize,
    unacked_segments: u8,
    /// Delayed ACK timer.
    ack_at: Option<Instant>,
    /// Out-of-order data, ascending.
    gaps: Vec<(TcpSeqNumber, TcpSeqNumber)>,
}

impl Client {
    fn segment(&self, link: &mut Link, now: Instant, control: TcpControl, payload: &[u8]) {
        let syn = control == TcpControl::Syn;
        let mut sack_ranges = [None; 3];
        for (range, gap) in sack_ranges.iter_mut().zip(&self.gaps) {
            *range = Some((gap.0.0 as u32, gap.1.0 as u32));
        }
        let tcp = TcpRepr {
            src_port: self.port,
            dst_port: 80,
            control,
            seq_number: self.seq,
            ack_number: (!syn).then_some(self.rcv_nxt),
            window_len: if syn { 65535 } else { 8192 },
            window_scale: syn.then_some(6),
            max_seg_size: syn.then_some(MTU as u16 - 40),
            sack_permitted: syn,
            sack_ranges,
            timestamp: None,
            payload,
        };
        let ip = Ipv4Repr {
            src_addr: CLIENT,
            dst_addr: SERVER,
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let mut packet = link.spare.pop().unwrap_or_default();
        packet.resize(ip.buffer_len() + tcp.buffer_len(), 0);
        let checksums = ChecksumCapabilities::default();
        ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet[..]), &checksums);
        tcp.emit(
            &mut TcpPacket::new_unchecked(&mut packet[ip.buffer_len()..]),
            &CLIENT.into(),
            &SERVER_ADDR,
            &checksums,
        );
        link.to_server.push_back((now + link.delay, packet));
    }

    fn receive(&mut self, link: &mut Link, now: Instant, packet: &[u8]) {
        let ip = Ipv4Packet::new_unchecked(packet);
        let tcp = TcpPacket::new_unchecked(ip.payload());
        let (seq, len) = (tcp.seq_number(), tcp.payload().len());
        assert!(!tcp.rst(), "connection was reset");
        if tcp.syn() {
            self.rcv_nxt = seq + 1;
            self.seq += 1;
            let options = TcpRepr::parse(
                &tcp,
                &SERVER_ADDR,
                &CLIENT.into(),
                &ChecksumCapabilities::ignored(),
            )
            .unwrap();
            self.window_scale = options.window_scale.unwrap_or(0);
            return self.segment(link, now, TcpControl::None, &[]);
        }
        let window = (tcp.window_len() as usize) << self.window_scale;
        self.window_end = self.window_end.max(tcp.ack_number() + window);
        if len == 0 {
            return;
        }
        let end = seq + len;
        let in_order = seq <= self.rcv_nxt && self.gaps.is_empty();
        if end > self.rcv_nxt {
            self.gaps.push((seq, end));
            self.gaps.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
            let mut merged: Vec<(TcpSeqNumber, TcpSeqNumber)> = Vec::new();
            for gap in self.gaps.drain(..) {
                match merged.last_mut() {
                    Some(last) if gap.0 <= last.1 => last.1 = last.1.max(gap.1),
                    _ => merged.push(gap),
                }
            }
            if merged[0].0 <= self.rcv_nxt {
                let end = merged.remove(0).1;
                self.received += end - self.rcv_nxt;
                self.rcv_nxt = end;
            }
            self.gaps = merged;
        }
        self.unacked_segments += 1;
        if !in_order || self.unacked_segments == 2 || tcp.psh() {
            self.acknowledge(link, now);
        } else {
            self.ack_at = Some(now + Duration::from_millis(40));
        }
    }

    fn acknowledge(&mut self, link: &mut Link, now: Instant) {
        self.unacked_segments = 0;
        self.ack_at = None;
        self.segment(link, now, TcpControl::None, &[]);
    }
}

struct Bench {
    now: Instant,
    iface: Interface,
    sockets: SocketSet<'static>,
    link: Link,
    clients: Vec<Client>,
    sent_packets: usize,
    pool: tcp::MemoryPool,
}

#[unsafe(no_mangle)]
#[inline(never)]
fn stack_poll(bench: &mut Bench) -> Option<Duration> {
    bench
        .iface
        .poll(bench.now, &mut bench.link, &mut bench.sockets);
    bench.iface.poll_delay(bench.now, &bench.sockets)
}

#[unsafe(no_mangle)]
#[inline(never)]
fn stack_send(socket: &mut tcp::Socket, data: &[u8]) -> usize {
    socket.send_slice(data).unwrap()
}

#[unsafe(no_mangle)]
#[inline(never)]
fn stack_recv(socket: &mut tcp::Socket, data: &mut [u8]) -> usize {
    socket.recv_slice(data).unwrap()
}

impl Bench {
    fn new(connections: usize, delay: Duration) -> Self {
        let mut link = Link {
            to_server: Queue::new(),
            to_client: Queue::new(),
            delay,
            budget: 0,
            spare: Vec::new(),
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 1;
        let mut iface = Interface::new(config, &mut link, Instant::ZERO);
        iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(SERVER_ADDR, 24)).unwrap());
        let mut bench = Self {
            now: Instant::ZERO,
            iface,
            sockets: SocketSet::new(vec![]),
            link,
            clients: Vec::new(),
            sent_packets: 0,
            pool: tcp::MemoryPool::new(24 << 20),
        };
        for n in 0..connections {
            let mut socket = tcp::Socket::new_dynamic(
                tcp::DynamicBufferConfig {
                    rx_initial: 4096,
                    rx_max: 32768,
                    tx_initial: 0,
                    tx_max: 32768,
                    grow_chunk: 16384,
                },
                Some(bench.pool.clone()),
            );
            socket.set_keep_alive(Some(Duration::from_secs(15)));
            socket.set_timeout(Some(Duration::from_secs(60)));
            socket.set_nagle_enabled(false);
            socket.set_congestion_control(tcp::CongestionControl::Cubic);
            socket.listen(80).unwrap();
            let client = Client {
                port: 1024 + n as u16,
                handle: bench.sockets.add(socket),
                seq: TcpSeqNumber(1000),
                window_end: TcpSeqNumber(1000),
                window_scale: 0,
                rcv_nxt: TcpSeqNumber(0),
                received: 0,
                unacked_segments: 0,
                ack_at: None,
                gaps: Vec::new(),
            };
            client.segment(&mut bench.link, bench.now, TcpControl::Syn, &[]);
            bench.clients.push(client);
            // Handshakes are not measured.
            for _ in 0..4 {
                bench.link.budget = BATCH;
                bench
                    .iface
                    .poll(bench.now, &mut bench.link, &mut bench.sockets);
                bench.deliver(&mut |_, _| false);
                bench.now += delay;
            }
        }
        bench
    }

    /// Hands every packet that has arrived to its client. `lose` sees the client and the payload
    /// length and returns whether the network drops the packet.
    fn deliver(&mut self, lose: &mut dyn FnMut(usize, &[u8]) -> bool) {
        while self
            .link
            .to_client
            .front()
            .is_some_and(|(at, _)| *at <= self.now)
        {
            let (_, packet) = self.link.to_client.pop_front().unwrap();
            let ip = Ipv4Packet::new_unchecked(&packet[..]);
            let port = TcpPacket::new_unchecked(ip.payload()).dst_port();
            let index = (port - 1024) as usize;
            self.sent_packets += 1;
            if !lose(index, &packet) {
                self.clients[index].receive(&mut self.link, self.now, &packet);
            }
            self.link.spare.push(packet);
        }
    }

    /// One driver cycle: receive a batch, send, let the clients answer, advance the clock.
    fn cycle(&mut self, lose: &mut dyn FnMut(usize, &[u8]) -> bool) {
        self.link.budget = BATCH;
        let delay = stack_poll(self);
        let next_packet = [&self.link.to_client, &self.link.to_server]
            .iter()
            .filter_map(|queue| queue.front().map(|(at, _)| *at))
            .min();
        let next_timer = delay.map(|delay| self.now + delay);
        let next_ack = self.clients.iter().filter_map(|client| client.ack_at).min();
        self.now = [next_packet, next_timer, next_ack]
            .into_iter()
            .flatten()
            .min()
            .unwrap()
            .max(self.now);
        self.deliver(lose);
        for client in &mut self.clients {
            if client.ack_at.is_some_and(|at| at <= self.now) {
                client.acknowledge(&mut self.link, self.now);
            }
        }
    }
}

fn transfer(send: bool, active: usize, idle: usize, bytes: usize) {
    let mut bench = Bench::new(active + idle, Duration::ZERO);
    let mut data = vec![0x5a; 16384];
    let mut uploaded = 0;
    let done = |bench: &Bench, uploaded| {
        let received: usize = bench.clients.iter().map(|client| client.received).sum();
        received + uploaded >= bytes
    };
    while !done(&bench, uploaded) {
        for client in &mut bench.clients[idle..] {
            let socket = bench.sockets.get_mut::<tcp::Socket>(client.handle);
            if send {
                if socket.can_send() {
                    stack_send(socket, &data);
                }
            } else {
                while socket.can_recv() {
                    uploaded += stack_recv(socket, &mut data);
                }
                let segment = MTU - 40;
                while client.seq + segment <= client.window_end && bench.link.to_server.len() < 256
                {
                    client.segment(
                        &mut bench.link,
                        bench.now,
                        TcpControl::None,
                        &data[..segment],
                    );
                    client.seq += segment;
                }
            }
        }
        bench.cycle(&mut |_, _| false);
    }
    println!("bytes {bytes} packets {}", bench.sent_packets);
}

/// One connection exchanges small messages while the others stay idle.
fn idle(connections: usize, polls: usize) {
    let mut bench = Bench::new(connections + 1, Duration::ZERO);
    println!(
        "pool per idle connection {}",
        bench.pool.used() / (connections + 1)
    );
    let mut data = [0; 64];
    for _ in 0..polls {
        let client = &mut bench.clients[connections];
        client.segment(&mut bench.link, bench.now, TcpControl::Psh, &data);
        client.seq += data.len();
        bench.link.budget = BATCH;
        stack_poll(&mut bench);
        let socket = bench
            .sockets
            .get_mut::<tcp::Socket>(bench.clients[connections].handle);
        stack_recv(socket, &mut data);
        stack_send(socket, &data);
        bench.link.budget = BATCH;
        stack_poll(&mut bench);
        bench.deliver(&mut |_, _| false);
    }
    println!("polls {}", 2 * polls);
    println!("pool after small messages {}", bench.pool.used());
}

/// Sends 1 MiB over a path with 1 ms round-trip time that drops a burst of consecutive packets.
fn loss() {
    const BYTES: usize = 1 << 20;
    println!("lost at byte: time, packets sent (781 needed)");
    for (first, burst) in [
        (0, 0),
        (300_000, 1),
        (300_000, 3),
        (300_000, 10),
        (300_000, 20),
        (300_000, 40),
        (BYTES - 1000, 1),
        (BYTES - 9000, 10),
    ] {
        let mut bench = Bench::new(1, Duration::from_micros(500));
        let start = bench.now;
        let sent_before = bench.sent_packets;
        let first_seq = bench.clients[0].rcv_nxt;
        let mut highest = first_seq;
        let mut lost = 0;
        let mut queued = 0;
        let data = vec![0x5a; 16384];
        while bench.clients[0].received < BYTES {
            let socket = bench
                .sockets
                .get_mut::<tcp::Socket>(bench.clients[0].handle);
            if queued < BYTES && socket.can_send() {
                queued += stack_send(socket, &data[..data.len().min(BYTES - queued)]);
            }
            bench.cycle(&mut |_, packet| {
                let ip = Ipv4Packet::new_unchecked(packet);
                let tcp = TcpPacket::new_unchecked(ip.payload());
                let new = tcp.seq_number() >= highest && !tcp.payload().is_empty();
                highest = highest.max(tcp.seq_number() + tcp.payload().len());
                let lose = new && lost < burst && highest - first_seq > first;
                lost += lose as usize;
                lose
            });
            if bench.now - start > Duration::from_secs(300) {
                println!("STALLED at {} bytes", bench.clients[0].received);
                break;
            }
        }
        println!(
            "{burst:3} at {first:7}: {:8.1} ms, {} packets",
            (bench.now - start).total_micros() as f64 / 1000.0,
            bench.sent_packets - sent_before
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let number = |n: usize| args.get(n).map_or(0, |arg| arg.parse().unwrap());
    match args.first().map(String::as_str) {
        Some("send") => transfer(true, number(1), number(2), 32 << 20),
        Some("recv") => transfer(false, number(1), number(2), 32 << 20),
        Some("idle") => idle(number(1), 200),
        Some("loss") => loss(),
        _ => eprintln!("usage: tcp_profile send|recv <active> <idle> | idle <connections> | loss"),
    }
}
