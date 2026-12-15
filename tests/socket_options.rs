//! Socket options the application sets on zudp's data sockets, through the builder's hook
//! or on a live socket.

mod common;

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use common::{LO, lo};
use socket2::SockRef;
use zudp::{Error, ZudpSocket};

#[tokio::test]
async fn hook_runs_on_every_bound_socket_and_its_options_win() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let hook = move |socket: &zudp::SocketHandle<'_>| {
        counted.fetch_add(1, Ordering::Relaxed);
        assert_eq!(socket.local_addr().ip(), LO);
        assert_ne!(
            socket.local_addr().port(),
            0,
            "runs once the socket is bound"
        );
        // zudp asks for 4 MiB; the hook runs after it, so its smaller size stays.
        SockRef::from(socket).set_recv_buffer_size(4_096)
    };
    let mut server: ZudpSocket<Vec<u8>> =
        lo().configure_socket(hook.clone()).listen().await.unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let client = lo()
        .configure_socket(hook)
        .connect::<Vec<u8>>(server.local_addr().unwrap())
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 2);

    let size = server
        .configure_socket(|socket| SockRef::from(socket).recv_buffer_size())
        .unwrap();
    assert!(
        size < 1 << 20,
        "the hook's buffer size was overridden: {size}"
    );

    // The options do not get in the way of traffic.
    client.send(vec![7]).await.unwrap();
    let packet = tokio::time::timeout(std::time::Duration::from_secs(5), server.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(packet.msg, vec![7]);
}

#[tokio::test]
async fn a_failing_hook_fails_the_bind() {
    let refused = lo()
        .configure_socket(|_| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)))
        .listen::<Vec<u8>>()
        .await;
    assert!(
        matches!(&refused, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "{:?}",
        refused.err()
    );
}

#[tokio::test]
async fn live_sockets_take_options_later() {
    let server: ZudpSocket<Vec<u8>> = lo().listen().await.unwrap();
    let conn = lo()
        .connect::<Vec<u8>>(server.local_addr().unwrap())
        .await
        .unwrap();
    conn.configure_socket(|socket| SockRef::from(socket).set_send_buffer_size(8_192))
        .unwrap();
    let size = conn
        .configure_socket(|socket| SockRef::from(socket).send_buffer_size())
        .unwrap();
    assert!(size < 1 << 20, "{size}");
    let failed =
        conn.configure_socket(|_| -> std::io::Result<()> { Err(std::io::Error::other("refused")) });
    assert!(matches!(failed, Err(Error::Io(_))));
}

/// `SO_MARK` needs `CAP_NET_ADMIN`, so the test re-runs itself in a user and network
/// namespace (`unshare -rn`); where those are unavailable it says so and passes.
#[cfg(target_os = "linux")]
#[test]
fn hook_marks_the_socket() {
    const ENV: &str = "ZUDP_IN_NETNS";
    if std::env::var_os(ENV).is_none() {
        let probe = std::process::Command::new("unshare")
            .args(["-rn", "true"])
            .status();
        if !probe.is_ok_and(|status| status.success()) {
            eprintln!("hook_marks_the_socket: skipped, `unshare -rn` is unavailable");
            return;
        }
        let status = std::process::Command::new("unshare")
            .arg("-rn")
            .arg(std::env::current_exe().unwrap())
            .args(["hook_marks_the_socket", "--exact", "--nocapture"])
            .env(ENV, "1")
            .status()
            .unwrap();
        assert!(status.success(), "failed inside the namespace");
        return;
    }
    let up = std::process::Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status()
        .unwrap();
    assert!(up.success());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let server: ZudpSocket<Vec<u8>> = lo()
            .configure_socket(|socket| SockRef::from(socket).set_mark(0x5a17))
            .listen()
            .await
            .unwrap();
        let mark = server
            .configure_socket(|socket| SockRef::from(socket).mark())
            .unwrap();
        assert_eq!(mark, 0x5a17);
    });
}
