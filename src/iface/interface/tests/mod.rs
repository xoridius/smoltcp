#[cfg(feature = "proto-ipv4")]
mod ipv4;
#[cfg(feature = "proto-ipv6")]
mod ipv6;
#[cfg(feature = "proto-sixlowpan")]
mod sixlowpan;

#[allow(unused)]
use std::vec::Vec;

use crate::tests::setup;

use rstest::*;

use super::*;

use crate::iface::Interface;
use crate::phy::ChecksumCapabilities;
#[cfg(feature = "alloc")]
use crate::phy::Loopback;
use crate::time::Instant;

#[allow(unused)]
fn fill_slice(s: &mut [u8], val: u8) {
    for x in s.iter_mut() {
        *x = val
    }
}

#[allow(unused)]
fn recv_all(device: &mut crate::tests::TestingDevice, timestamp: Instant) -> Vec<Vec<u8>> {
    let mut pkts = Vec::new();
    while let Some(pkt) = device.tx_queue.pop_front() {
        pkts.push(pkt)
    }
    pkts
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct MockTxToken;

impl TxToken for MockTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut junk = [0; 1536];
        f(&mut junk[..len])
    }
}

#[test]
#[should_panic(expected = "The hardware address does not match the medium of the interface.")]
#[cfg(all(feature = "medium-ip", feature = "medium-ethernet", feature = "alloc"))]
fn test_new_panic() {
    let mut device = Loopback::new(Medium::Ethernet);
    let config = Config::new(HardwareAddress::Ip);
    Interface::new(config, &mut device, Instant::ZERO);
}

#[cfg(feature = "socket-udp")]
#[rstest]
#[case::ip(Medium::Ip)]
#[cfg(feature = "medium-ip")]
#[case::ethernet(Medium::Ethernet)]
#[cfg(feature = "medium-ethernet")]
#[case::ieee802154(Medium::Ieee802154)]
#[cfg(feature = "medium-ieee802154")]
fn test_handle_udp_broadcast(#[case] medium: Medium) {
    use crate::socket::udp;
    use crate::wire::IpEndpoint;

    static UDP_PAYLOAD: [u8; 5] = [0x48, 0x65, 0x6c, 0x6c, 0x6f];

    let (mut iface, mut sockets, _device) = setup(medium);

    let rx_buffer = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 15]);
    let tx_buffer = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 15]);

    let udp_socket = udp::Socket::new(rx_buffer, tx_buffer);

    let mut udp_bytes = vec![0u8; 13];
    let mut packet = UdpPacket::new_unchecked(&mut udp_bytes);

    let socket_handle = sockets.add(udp_socket);

    #[cfg(feature = "proto-ipv6")]
    let src_ip = Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    #[cfg(all(not(feature = "proto-ipv6"), feature = "proto-ipv4"))]
    let src_ip = Ipv4Address::new(0x7f, 0x00, 0x00, 0x02);

    let udp_repr = UdpRepr {
        src_port: 67,
        dst_port: 68,
    };

    #[cfg(feature = "proto-ipv6")]
    let ip_repr = IpRepr::Ipv6(Ipv6Repr {
        src_addr: src_ip,
        dst_addr: IPV6_LINK_LOCAL_ALL_NODES,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + UDP_PAYLOAD.len(),
        hop_limit: 0x40,
    });
    #[cfg(all(not(feature = "proto-ipv6"), feature = "proto-ipv4"))]
    let ip_repr = IpRepr::Ipv4(Ipv4Repr {
        src_addr: src_ip,
        dst_addr: Ipv4Address::BROADCAST,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + UDP_PAYLOAD.len(),
        hop_limit: 0x40,
    });
    let dst_addr = ip_repr.dst_addr();

    // Bind the socket to port 68
    let socket = sockets.get_mut::<udp::Socket>(socket_handle);
    assert_eq!(socket.bind(68), Ok(()));
    assert!(!socket.can_recv());
    assert!(socket.can_send());

    udp_repr.emit(
        &mut packet,
        &ip_repr.src_addr(),
        &ip_repr.dst_addr(),
        UDP_PAYLOAD.len(),
        |buf| buf.copy_from_slice(&UDP_PAYLOAD),
        &ChecksumCapabilities::default(),
    );

    // Packet should be handled by bound UDP socket
    assert_eq!(
        iface.inner.process_udp(
            &mut sockets,
            PacketMeta::default(),
            false,
            ip_repr,
            packet.into_inner(),
        ),
        None
    );

    // Make sure the payload to the UDP packet processed by process_udp is
    // appended to the bound sockets rx_buffer
    let socket = sockets.get_mut::<udp::Socket>(socket_handle);
    assert!(socket.can_recv());
    assert_eq!(
        socket.recv(),
        Ok((
            &UDP_PAYLOAD[..],
            udp::UdpMetadata {
                local_address: Some(dst_addr),
                ..IpEndpoint::new(src_ip.into(), 67).into()
            }
        ))
    );
}

#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv6"))]
pub fn tcp_not_accepted() {
    let (mut iface, mut sockets, _) = setup(Medium::Ip);
    let tcp = TcpRepr {
        src_port: 4242,
        dst_port: 4243,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(-10001),
        ack_number: None,
        window_len: 256,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    let mut tcp_bytes = vec![0u8; tcp.buffer_len()];

    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).into(),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into(),
        &ChecksumCapabilities::default(),
    );

    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            false,
            IpRepr::Ipv6(Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                dst_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        ),
        Some(Packet::new_ipv6(
            Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                dst_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            },
            IpPayload::Tcp(TcpRepr {
                src_port: 4243,
                dst_port: 4242,
                control: TcpControl::Rst,
                seq_number: TcpSeqNumber(0),
                ack_number: Some(TcpSeqNumber(-10000)),
                window_len: 0,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            })
        ))
    );
    // Unspecified destination address.
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2).into(),
        &Ipv6Address::UNSPECIFIED.into(),
        &ChecksumCapabilities::default(),
    );

    assert_eq!(
        iface.inner.process_tcp(
            &mut sockets,
            false,
            IpRepr::Ipv6(Ipv6Repr {
                src_addr: Ipv6Address::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                dst_addr: Ipv6Address::UNSPECIFIED,
                next_header: IpProtocol::Tcp,
                payload_len: tcp.buffer_len(),
                hop_limit: 64,
            }),
            &tcp_bytes,
        ),
        None,
    );
}

#[test]
#[cfg(all(feature = "medium-ip", feature = "socket-tcp", feature = "proto-ipv4"))]
pub fn tcp_listen_drops_unspecified_src() {
    use crate::socket::tcp;

    let (mut iface, mut sockets, _) = setup(Medium::Ip);

    let tcp_socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 64]),
        tcp::SocketBuffer::new(vec![0; 64]),
    );
    let handle = sockets.add(tcp_socket);
    sockets.get_mut::<tcp::Socket>(handle).listen(1234).unwrap();

    let tcp = TcpRepr {
        src_port: 65000,
        dst_port: 1234,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(0),
        ack_number: None,
        window_len: 1024,
        window_scale: None,
        max_seg_size: Some(1460),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };

    let mut tcp_bytes = vec![0u8; tcp.buffer_len()];
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut tcp_bytes),
        &Ipv4Address::UNSPECIFIED.into(),
        &Ipv4Address::new(127, 0, 0, 1).into(),
        &ChecksumCapabilities::default(),
    );

    let reply = iface.inner.process_tcp(
        &mut sockets,
        false,
        IpRepr::Ipv4(Ipv4Repr {
            src_addr: Ipv4Address::UNSPECIFIED,
            dst_addr: Ipv4Address::new(127, 0, 0, 1),
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        }),
        &tcp_bytes,
    );

    assert_eq!(reply, None);
    assert!(sockets.get_mut::<tcp::Socket>(handle).is_listening());
}

/// Sockets are only polled when they changed or a timer expired, and segments find their socket
/// through a hint.
#[cfg(all(
    feature = "socket-tcp",
    feature = "medium-ip",
    feature = "proto-ipv4",
    feature = "alloc"
))]
mod tcp_connections {
    use super::*;
    use crate::iface::SocketHandle;
    use crate::socket::tcp::{Socket, SocketBuffer, State};

    const ADDR: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);

    struct Host {
        iface: Interface,
        device: Loopback,
        sockets: SocketSet<'static>,
        now: Instant,
    }

    impl Host {
        fn new() -> Host {
            let mut device = Loopback::new(Medium::Ip);
            let config = Config::new(HardwareAddress::Ip);
            let mut iface = Interface::new(config, &mut device, Instant::ZERO);
            iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(ADDR.into(), 24)).unwrap());
            Host {
                iface,
                device,
                sockets: SocketSet::new(vec![]),
                now: Instant::ZERO,
            }
        }

        fn poll_once(&mut self) -> PollResult {
            self.iface
                .poll(self.now, &mut self.device, &mut self.sockets)
        }

        fn poll(&mut self) {
            while self.poll_once() == PollResult::SocketStateChanged {}
        }

        /// Deliver what the clients send to the sockets of the host, and the replies.
        fn exchange(&mut self, clients: &mut SocketSet<'static>) {
            let (iface, device) = (&mut self.iface, &mut self.device);
            iface.poll_egress(self.now, device, clients);
            while iface.poll_ingress_single(self.now, device, &mut self.sockets)
                != PollIngressSingleResult::None
            {}
            iface.poll_egress(self.now, device, &mut self.sockets);
            while iface.poll_ingress_single(self.now, device, clients)
                != PollIngressSingleResult::None
            {}
        }

        /// Return both ends of a new connection from `port`.
        fn connect(&mut self, port: u16) -> (SocketHandle, SocketHandle) {
            let buffer = || SocketBuffer::new(vec![0; 1024]);
            let mut server = Socket::new(buffer(), buffer());
            server.listen(80).unwrap();
            let server = self.sockets.add(server);
            let client = self.sockets.add(Socket::new(buffer(), buffer()));
            self.sockets
                .get_mut::<Socket>(client)
                .connect(self.iface.context(), (ADDR, 80), port)
                .unwrap();
            self.poll();
            for handle in [client, server] {
                let socket = self.sockets.get_mut::<Socket>(handle);
                socket.set_nagle_enabled(false);
                assert_eq!(socket.state(), State::Established);
            }
            (client, server)
        }

        fn send(&mut self, from: SocketHandle, to: SocketHandle, data: &[u8]) {
            let socket = self.sockets.get_mut::<Socket>(from);
            assert_eq!(socket.send_slice(data), Ok(data.len()));
            self.poll();
            let mut received = [0; 64];
            let len = self.sockets.get_mut::<Socket>(to).recv_slice(&mut received);
            assert_eq!(&received[..len.unwrap()], data);
        }
    }

    #[test]
    fn data_reaches_its_connection() {
        let mut host = Host::new();
        // The hash of the ports is the same for all of them.
        let a = host.connect(50_000);
        let b = host.connect(50_000 + 1024);
        for _ in 0..2 {
            host.send(a.0, a.1, b"to a");
            host.send(b.0, b.1, b"to b");
            host.send(b.1, b.0, b"from b");
            host.send(a.1, a.0, b"from a");
        }
        host.sockets.remove(a.0);
        host.sockets.remove(a.1);
        host.send(b.1, b.0, b"from b");
        // Takes the slots of the first connection.
        let c = host.connect(50_000 + 2048);
        assert_eq!((c.0, c.1), a);
        host.send(c.1, c.0, b"from c");
        host.send(b.0, b.1, b"to b");
    }

    #[test]
    fn timers_of_an_idle_connection_expire() {
        let mut host = Host::new();
        let (client, server) = host.connect(50_000);
        host.now += Duration::from_secs(1);
        host.poll();
        assert_eq!(host.iface.poll_at(host.now, &host.sockets), None);

        let socket = host.sockets.get_mut::<Socket>(client);
        socket.set_keep_alive(Some(Duration::from_secs(15)));
        socket.set_timeout(Some(Duration::from_secs(60)));
        // The other end is gone, so only the timers of the client are left.
        host.sockets.remove(server);
        let mut polls = 0;
        while host.sockets.get::<Socket>(client).state() == State::Established {
            host.poll_once();
            host.device = Loopback::new(Medium::Ip);
            if let Some(at) = host.iface.poll_at(host.now, &host.sockets) {
                host.now = host.now.max(at);
            }
            polls += 1;
            assert!(polls < 100);
        }
        assert!(host.now <= Instant::from_secs(62));
    }

    #[test]
    fn idle_connection_closes_when_its_address_is_removed() {
        let mut host = Host::new();
        let (client, _) = host.connect(50_000);
        host.now += Duration::from_secs(1);
        host.poll();
        host.iface.update_ip_addrs(|addrs| addrs.clear());
        host.poll();
        assert_eq!(host.sockets.get::<Socket>(client).state(), State::Closed);
    }

    #[test]
    fn poll_at_is_right_after_a_single_egress_pass() {
        let mut host = Host::new();
        let (client, _) = host.connect(50_000);
        let socket = host.sockets.get_mut::<Socket>(client);
        socket.set_keep_alive(Some(Duration::from_secs(15)));
        host.now += Duration::from_secs(1);
        host.poll();
        host.now = host.iface.poll_at(host.now, &host.sockets).unwrap();
        // Sends a keep-alive.
        host.iface
            .poll_egress(host.now, &mut host.device, &mut host.sockets);
        let next = host.iface.poll_at(host.now, &host.sockets);
        assert_eq!(next, Some(host.now + Duration::from_secs(15)));
    }

    #[test]
    fn port_is_used_again_while_the_old_connection_exists() {
        let mut host = Host::new();
        let buffer = || SocketBuffer::new(vec![0; 1024]);
        let free = host.sockets.add(Socket::new(buffer(), buffer()));
        let mut servers = vec![];
        for _ in 0..2 {
            // The remote forgets the first connection, and the second one gets the slot before it.
            let mut clients = SocketSet::new(vec![]);
            let mut client = Socket::new(buffer(), buffer());
            client
                .connect(host.iface.context(), (ADDR, 80), 50_000)
                .unwrap();
            clients.add(client);
            let mut server = Socket::new(buffer(), buffer());
            server.listen(80).unwrap();
            servers.push(host.sockets.add(server));
            for _ in 0..3 {
                host.exchange(&mut clients);
            }
            let server = host.sockets.get::<Socket>(*servers.last().unwrap());
            assert_eq!(server.state(), State::Established);
            if servers.len() == 1 {
                host.sockets.remove(free);
            }
        }
        assert!(servers[1] < servers[0]);
    }

    #[test]
    fn idle_connection_closes_when_the_interface_is_replaced() {
        let mut host = Host::new();
        let (client, _) = host.connect(50_000);
        host.now += Duration::from_secs(1);
        host.poll();
        let config = Config::new(HardwareAddress::Ip);
        host.iface = Interface::new(config, &mut host.device, host.now);
        let addr = IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24);
        host.iface
            .update_ip_addrs(|addrs| addrs.push(addr).unwrap());
        host.poll();
        assert_eq!(host.sockets.get::<Socket>(client).state(), State::Closed);
    }
}

#[cfg(all(
    feature = "socket-dns",
    feature = "medium-ip",
    feature = "proto-ipv4",
    feature = "alloc"
))]
#[test]
fn dns_query_fails_after_its_timeout() {
    use crate::socket::dns;

    let (mut iface, mut sockets, mut device) = setup(Medium::Ip);
    let server = IpAddress::v4(192, 168, 1, 2);
    let handle = sockets.add(dns::Socket::new(&[server], vec![]));
    let socket = sockets.get_mut::<dns::Socket>(handle);
    let query = socket
        .start_query(iface.context(), "example.com", DnsQueryType::A)
        .unwrap();
    let mut now = Instant::ZERO;
    while let Some(at) = iface.poll_at(now, &sockets) {
        now = at;
        iface.poll(now, &mut device, &mut sockets);
    }
    assert_eq!(now, Instant::from_secs(10));
    let socket = sockets.get_mut::<dns::Socket>(handle);
    assert_eq!(
        socket.get_query_result(query),
        Err(dns::GetQueryResultError::Failed)
    );
}
