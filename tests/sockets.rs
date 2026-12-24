//! Data sockets own their port exclusively and release it as soon as the handle is gone.

mod common;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdp},
    time::Duration,
};

use common::{LO, drain, free_port, lo};

#[tokio::test]
async fn second_socket_on_the_same_port_is_refused() {
    let port = free_port();
    let _first: zudp::ZudpSocket<Vec<u8>> = lo().port(port).listen().await.unwrap();
    let second = lo().port(port).listen::<Vec<u8>>().await;
    assert!(second.is_err(), "a stale socket must not share the port");
}

#[tokio::test]
async fn port_is_released_promptly_after_drop() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let port = free_port();
    {
        let client = lo()
            .port(port)
            .connect::<Vec<u8>>(server_addr)
            .await
            .unwrap();
        for i in 0..20u8 {
            client.send(vec![i]).await.unwrap();
        }
        assert_eq!(
            drain(&mut server, Duration::from_millis(200)).await.len(),
            20
        );
    }
    let started = std::time::Instant::now();
    while StdUdp::bind((LO, port)).is_err() {
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "port still bound after the connection was dropped"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A socket on `::` holds sessions over IPv4 and over IPv6, and names each remote by its
/// plain address, however it was written.
#[tokio::test]
async fn one_socket_serves_ipv4_and_ipv6() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = zudp::Zudp::default()
        .bind_ip(Ipv6Addr::UNSPECIFIED.into())
        .port(0)
        .listen()
        .await
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let v6 = IpAddr::from(Ipv6Addr::LOCALHOST);
    for ip in [LO, v6] {
        let mut client: zudp::ZudpSocket<Vec<u8>> = zudp::Zudp::default()
            .bind_ip(ip)
            .port(0)
            .listen()
            .await
            .unwrap();
        let to = client.connect(SocketAddr::new(ip, port)).await.unwrap();
        client.send(vec![1], to).await.unwrap();
        let packet = server.recv().await.unwrap();
        assert_eq!(packet.from, client.local_addr().unwrap());
        server.send(vec![2], packet.from).await.unwrap();
        assert_eq!(client.recv().await.unwrap().msg, vec![2]);
    }

    let plain: zudp::ZudpSocket<Vec<u8>> = lo().port(0).listen().await.unwrap();
    let at = plain.local_addr().unwrap();
    let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), at.port());
    assert_eq!(server.connect(mapped).await.unwrap(), at);
}
