# cloak-netstack

A userspace TCP/IP stack on a TUN device, for Linux, macOS and Windows. It
turns the packets programs send into TCP connections and hands each one to
your [`Handler`](https://docs.rs/cloak-netstack/latest/cloak_netstack/stack/trait.Handler.html),
which decides where it goes: through a VPN tunnel, directly, or nowhere. It
also answers DNS with placeholder addresses
([`FakeDns`](https://docs.rs/cloak-netstack/latest/cloak_netstack/fake_dns/struct.FakeDns.html)),
so each connection arrives with the host name the program looked up.

Built on [smoltcp](https://github.com/smoltcp-rs/smoltcp). It is the
packet side of [cloak](https://github.com/super-msv/cloak-rs): `cloak run`
(one program, in a network namespace) and `cloak up` (the whole system).
TCP only; other UDP than DNS is dropped.

```sh
cargo add cloak-netstack
```

```rust,no_run
use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;

use cloak_netstack::{BoxFuture, Config, Flow, Handler, Tun, Upstream};

/// Sends every connection out directly, and logs it.
struct Direct;

impl Handler for Direct {
    fn connect(&self, flow: Flow) -> BoxFuture<io::Result<Upstream>> {
        Box::pin(async move {
            println!("{} -> {}:{}", flow.src, flow.target(), flow.dst.port());
            let host = flow.target();
            let tcp = tokio::net::TcpStream::connect((host.as_str(), flow.dst.port())).await?;
            Ok(Upstream::Tcp(tcp))
        })
    }
}

#[tokio::main]
async fn main() -> io::Result<()> {
    // Needs root (CAP_NET_ADMIN on Linux, Administrator on Windows). Routing
    // traffic into the device is up to you.
    let tun = Tun::create("demo0")?;
    let config = Config { gateway: Ipv4Addr::new(10, 89, 0, 1), prefix: 24, mtu: 1500 };
    let stats = cloak_netstack::run(Arc::new(Direct), config, tun, std::future::pending()).await?;
    println!("{} connections", stats.connections);
    Ok(())
}
```

## More

- [API documentation](https://docs.rs/cloak-netstack/latest/cloak_netstack/)
- [cloak-reqwest](https://docs.rs/cloak-reqwest/latest/cloak_reqwest/), for VPN tunnels to hand connections to
- [cloak](https://github.com/super-msv/cloak-rs)

License: MIT.
