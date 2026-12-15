//! Every public async method returns a `Send` future, so callers can `tokio::spawn` tasks
//! that await them.  The checks are compile time: the functions are type checked, never run.

use std::net::SocketAddr;

use zudp::{PeerAddr, PeerEvents, RawBytes, Zudp, ZudpConn, ZudpSender, ZudpSocket};

fn assert_send<T: Send>(_: T) {}

fn zudp_futures(builder: Zudp, addr: SocketAddr) {
    assert_send(builder.clone().listen::<RawBytes>());
    assert_send(builder.clone().connect::<RawBytes>(addr));
    #[cfg(feature = "security")]
    {
        assert_send(builder.clone().connect_with_key::<RawBytes>(addr, [0; 32]));
        assert_send(builder.connect_via::<RawBytes>(addr, [0; 32]));
    }
}

fn socket_futures(
    socket: &mut ZudpSocket<RawBytes>,
    out: &mut Vec<zudp::Packet<RawBytes>>,
    addr: SocketAddr,
    peer: PeerAddr,
    msg: &RawBytes,
) {
    assert_send(socket.close());
    assert_send(socket.connect(addr));
    #[cfg(feature = "security")]
    {
        assert_send(socket.connect_with_key(addr, [0; 32]));
        assert_send(socket.connect_via(addr, [0; 32]));
    }
    assert_send(socket.send(msg.clone(), peer));
    assert_send(socket.send_stream(msg.clone(), peer, 1));
    assert_send(socket.send_unreliable(msg.clone(), peer));
    assert_send(socket.send_unreliable_many(vec![msg.clone()], peer));
    assert_send(socket.send_many(vec![msg.clone()], peer));
    assert_send(socket.recv());
    assert_send(socket.recv_many(out, 8));
}

fn conn_futures(
    conn: &mut ZudpConn<RawBytes>,
    out: &mut Vec<zudp::Packet<RawBytes>>,
    msg: &RawBytes,
) {
    assert_send(conn.close());
    assert_send(conn.send(msg.clone()));
    assert_send(conn.send_stream(msg.clone(), 1));
    assert_send(conn.send_unreliable(msg.clone()));
    assert_send(conn.send_unreliable_many(vec![msg.clone()]));
    assert_send(conn.send_many(vec![msg.clone()]));
    assert_send(conn.recv());
    assert_send(conn.recv_many(out, 8));
}

fn sender_futures(sender: &ZudpSender, addr: SocketAddr, peer: PeerAddr, msg: &RawBytes) {
    assert_send(sender.send(msg.clone(), peer));
    assert_send(sender.send_stream(msg.clone(), peer, 1));
    assert_send(sender.send_unreliable(msg.clone(), peer));
    assert_send(sender.send_unreliable_many(vec![msg.clone()], peer));
    assert_send(sender.send_many(vec![msg.clone()], peer));
    assert_send(sender.connect(addr));
    #[cfg(feature = "security")]
    {
        assert_send(sender.connect_with_key(addr, [0; 32]));
        assert_send(sender.connect_via(addr, [0; 32]));
    }
}

fn event_futures(events: &mut PeerEvents) {
    assert_send(events.recv());
}

#[cfg(feature = "discovery")]
fn discovery_futures(scan: &mut zudp::ScanStream<RawBytes>) {
    assert_send(scan.next());
    assert_send(scan.next_event());
    assert_send(zudp::Discovery::scan_stream::<RawBytes>(("app", 1)));
    assert_send(zudp::Discovery::scan_once::<RawBytes>(
        ("app", 1),
        std::time::Duration::ZERO,
    ));
}

#[test]
fn public_futures_are_send() {
    // Naming the checks is enough: their bodies only have to type check.
    let _ = zudp_futures as fn(_, _);
    let _ = socket_futures as fn(_, _, _, _, _);
    let _ = conn_futures as fn(_, _, _);
    let _ = sender_futures as fn(_, _, _, _);
    let _ = event_futures as fn(_);
    #[cfg(feature = "discovery")]
    let _ = discovery_futures as fn(_);
}
