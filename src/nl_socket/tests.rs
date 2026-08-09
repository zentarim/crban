use super::*;

#[test]
fn open_netfilter_socket_succeeds_and_drop_closes_cleanly() {
    let mut socket =
        open_netfilter_socket().unwrap_or_else(|e| panic!("open_netfilter_socket failed: {e}"));
    assert_ne!(
        socket.obtain_portid(),
        0,
        "AUTOPID bind should yield a non-zero portid"
    );
    // Drop closes the socket at end of scope.
}
