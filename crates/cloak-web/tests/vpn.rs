//! Fetching through a VPN tunnel: cloak-reqwest's fake WireGuard servers on
//! localhost, which answer HTTP (with their own name) from inside the
//! tunnel and resolve every name to themselves (10.0.0.1, a private
//! address: `site.example` is exempted from the address checks to reach
//! them).

#[path = "../../cloak-reqwest/tests/common/fake.rs"]
mod fake;

use cloak_reqwest::Client;
use cloak_web::{Exit, FetchOptions, Format, Network, Web};
use fake::fake_server;

async fn web(names: &[&'static str]) -> Web {
    let mut endpoints = Vec::new();
    for name in names {
        endpoints.push(fake_server(name).await);
    }
    let connector = Client::builder()
        .provider(endpoints)
        .build_connector()
        .await
        .unwrap();
    Web::builder(Network::from_connector(connector))
        .exempt_host("site.example")
        .build()
}

#[tokio::test]
async fn fetches_through_the_tunnel_and_says_where_from() {
    let web = web(&["alpha"]).await;
    assert_eq!(web.network().name(), "vpn");
    let page = web
        .fetch(
            "http://site.example/",
            &FetchOptions {
                format: Format::Raw,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.content, "alpha");
    assert_eq!(
        page.exit,
        Exit::Vpn {
            provider: "fake".into(),
            country: None,
            city: None
        }
    );
}

#[tokio::test]
async fn private_addresses_stay_refused_in_the_tunnel() {
    // The VPN server's own network (10.0.0.1 here, like a provider's
    // internal DNS) is private: refused before anything is sent.
    let web = web(&["beta"]).await;
    let e = web
        .fetch("http://10.0.0.1/", &FetchOptions::default())
        .await
        .unwrap_err();
    assert_eq!(e.kind(), "local", "{e}");
    // And a name the VPN's resolver answers with it: refused in the
    // tunnel, after the lookup, before connecting.
    let e = web
        .fetch("http://rebinds.example/", &FetchOptions::default())
        .await
        .unwrap_err();
    assert_eq!(e.kind(), "local", "{e}");
    assert!(e.to_string().contains("10.0.0.1"), "{e}");
}

#[tokio::test]
async fn names_that_dont_exist() {
    let web = web(&["gamma"]).await;
    let e = web
        .fetch("http://nxdomain.test/", &FetchOptions::default())
        .await
        .unwrap_err();
    assert_eq!(e.kind(), "network", "{e}");
}
