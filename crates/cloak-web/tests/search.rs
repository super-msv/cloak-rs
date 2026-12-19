//! Searching against stand-in engines on a local server: merging, partial
//! results when engines push back, and backing off.

mod common;

use cloak_web::{EngineStatus, Network, SearchOptions, TimeRange, Web};
use common::Server;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn web(server: &Server) -> Web {
    Web::builder(Network::LocalOnly)
        .exempt_host("127.0.0.1")
        .engines_at(&server.url(""))
        .build()
}

fn status(found: &cloak_web::SearchResults, engine: &str) -> EngineStatus {
    found
        .engines
        .iter()
        .find(|e| e.engine == engine)
        .unwrap()
        .status
}

#[tokio::test]
async fn partial_results_and_backoff() {
    let server = Server::start().await;
    let web = web(&server);
    let found = web.search(&SearchOptions::new("rust")).await.unwrap();
    assert!(found.untrusted);
    assert_eq!(status(&found, "duckduckgo"), EngineStatus::Ok);
    assert_eq!(status(&found, "brave"), EngineStatus::Blocked);
    assert_eq!(status(&found, "mojeek"), EngineStatus::Blocked);
    assert_eq!(status(&found, "startpage"), EngineStatus::NoResults);
    assert_eq!(status(&found, "marginalia"), EngineStatus::Ok);
    assert_eq!(status(&found, "wikipedia"), EngineStatus::Ok);
    // rust-lang.org from two engines, merged (tracking parameter gone).
    let top = &found.results[0];
    assert_eq!(top.url, "https://www.rust-lang.org/");
    assert_eq!(top.engines, vec!["duckduckgo", "marginalia"]);
    assert!(
        found
            .results
            .iter()
            .any(|r| r.url == "https://en.wikipedia.org/wiki/Rust_(programming_language)")
    );

    // The engines that pushed back are left alone now; the rest carry on.
    let again = web.search(&SearchOptions::new("rust again")).await.unwrap();
    assert_eq!(status(&again, "brave"), EngineStatus::BackingOff);
    assert_eq!(status(&again, "mojeek"), EngineStatus::BackingOff);
    assert_eq!(status(&again, "duckduckgo"), EngineStatus::Ok);
}

/// An engine that gives a page of results and then pushes back is left
/// alone too: its results count, and the next search doesn't ask it.
#[tokio::test]
async fn pushback_after_results_backs_off() {
    let server = Server::start().await;
    let web = web(&server);
    let options = SearchOptions {
        pages: 2,
        engines: Some(vec!["brave".into()]),
        ..SearchOptions::new("pushback")
    };
    let found = web.search(&options).await.unwrap();
    assert_eq!(status(&found, "brave"), EngineStatus::Ok);
    assert_eq!(found.engines[0].results, 1);
    assert!(
        found.engines[0]
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("pushback")
    );
    let again = web
        .search(&SearchOptions {
            fresh: true,
            engines: Some(vec!["brave".into(), "duckduckgo".into()]),
            ..SearchOptions::new("pushback again")
        })
        .await
        .unwrap();
    assert_eq!(status(&again, "brave"), EngineStatus::BackingOff);
}

#[tokio::test]
async fn options_pick_engines() {
    let server = Server::start().await;
    let web = web(&server);
    // A time range skips engines that can't filter by date.
    let options = SearchOptions {
        time_range: Some(TimeRange::Week),
        engines: Some(vec!["duckduckgo".into(), "wikipedia".into()]),
        ..SearchOptions::new("rust")
    };
    let found = web.search(&options).await.unwrap();
    assert_eq!(status(&found, "wikipedia"), EngineStatus::Skipped);
    assert_eq!(found.engines.len(), 2);
    // A site filter keeps only that site's results.
    let options = SearchOptions {
        site: Some("rust-lang.org".into()),
        engines: Some(vec!["duckduckgo".into()]),
        ..SearchOptions::new("rust")
    };
    let found = web.search(&options).await.unwrap();
    assert!(
        found
            .results
            .iter()
            .all(|r| r.url.contains("rust-lang.org"))
    );
    // Unknown engines are an error that lists the real ones.
    let e = web
        .search(&SearchOptions {
            engines: Some(vec!["nope".into()]),
            ..SearchOptions::new("x")
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("duckduckgo"), "{e}");
}

#[tokio::test]
async fn several_pages() {
    let server = Server::start().await;
    let web = web(&server);
    let options = SearchOptions {
        pages: 2,
        engines: Some(vec!["duckduckgo".into()]),
        ..SearchOptions::new("rust")
    };
    // The second page is the "Next" form posted back; the stand-in serves
    // the same results, which merge into the first page's.
    let found = web.search(&options).await.unwrap();
    assert_eq!(found.engines[0].results, 4);
    assert_eq!(found.results.len(), 2);
}

#[tokio::test]
async fn nobody_answering_is_an_error() {
    let server = Server::start().await;
    let web = web(&server);
    let options = SearchOptions {
        engines: Some(vec!["brave".into(), "mojeek".into()]),
        ..SearchOptions::new("rust")
    };
    let e = web.search(&options).await.unwrap_err();
    assert!(e.to_string().contains("brave"), "{e}");
}

/// One engine that never answers doesn't hold up the others: once two
/// have answered with results, it gets a short grace, then is left out,
/// and its request (and connection) is dropped.
#[tokio::test]
async fn a_hanging_engine_is_left_behind() {
    let server = Server::start().await;
    let web = web(&server);
    let options = SearchOptions {
        engines: Some(vec![
            "duckduckgo".into(),
            "startpage".into(),
            "marginalia".into(),
            "wikipedia".into(),
        ]),
        timeout_secs: Some(60),
        ..SearchOptions::new("slowpoke")
    };
    let heard = std::sync::Mutex::new(Vec::new());
    let started = std::time::Instant::now();
    let found = web
        .search_with_progress(&options, &|p| heard.lock().unwrap().push(p))
        .await
        .unwrap();
    let took = started.elapsed();
    assert!(
        took < cloak_web::search::STRAGGLER_GRACE + Duration::from_secs(2),
        "{took:?}"
    );
    let slow = found
        .engines
        .iter()
        .find(|e| e.engine == "startpage")
        .unwrap();
    assert_eq!(slow.status, EngineStatus::Timeout);
    assert_eq!(slow.detail.as_deref(), Some("too slow (skipped)"));
    assert_eq!(slow.summary(), "startpage: too slow (skipped)");
    // The others' results, merged as usual.
    assert_eq!(found.results[0].url, "https://www.rust-lang.org/");
    assert_eq!(found.results[0].engines, vec!["duckduckgo", "marginalia"]);
    assert!(
        found
            .results
            .iter()
            .any(|r| r.url.contains("wikipedia.org"))
    );
    // Reports in the engines' order, whatever order they came back in.
    let order: Vec<&str> = found.engines.iter().map(|e| e.engine.as_str()).collect();
    assert_eq!(
        order,
        ["duckduckgo", "startpage", "marginalia", "wikipedia"]
    );
    // Progress: one call per engine that came back, the slow one never.
    let heard = heard.into_inner().unwrap();
    assert_eq!(heard.len(), 3);
    assert!(heard.iter().all(|p| p.asked == 4));
    assert_eq!(heard.last().unwrap().answered, 3);
    // The slow engine's connection was closed, not left waiting.
    for _ in 0..50 {
        if common::SLOWPOKE_DROPPED.load(Ordering::SeqCst) > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the slow engine's connection was left open");
}

/// With one engine answering, a hanging one is waited for (up to the
/// timeout): there is nothing else to show.
#[tokio::test]
async fn one_answer_waits_for_the_rest() {
    let server = Server::start().await;
    let web = web(&server);
    let options = SearchOptions {
        engines: Some(vec!["duckduckgo".into(), "startpage".into()]),
        timeout_secs: Some(3),
        ..SearchOptions::new("slowpoke")
    };
    let started = std::time::Instant::now();
    let found = web.search(&options).await.unwrap();
    assert!(started.elapsed() >= Duration::from_secs(3));
    let slow = found
        .engines
        .iter()
        .find(|e| e.engine == "startpage")
        .unwrap();
    assert_eq!(slow.status, EngineStatus::Timeout);
    assert_eq!(slow.detail.as_deref(), Some("timed out"));
}

/// Each engine's reason is a few words: no URLs, no error chains.
#[tokio::test]
async fn short_reasons() {
    let server = Server::start().await;
    let web = web(&server);
    let options = SearchOptions {
        engines: Some(vec!["brave".into(), "mojeek".into(), "startpage".into()]),
        timeout_secs: Some(1),
        ..SearchOptions::new("slowpoke")
    };
    let e = web.search(&options).await.unwrap_err().to_string();
    assert_eq!(
        e,
        "no search engine answered (brave: rate limited, resting 60s; \
         startpage: timed out; mojeek: blocked (a challenge page), resting 60s)"
    );
    // Asked again, the two that pushed back are resting.
    let e = web.search(&options).await.unwrap_err().to_string();
    assert!(e.contains("brave: rate limited, resting "), "{e}");
    assert!(
        e.contains("mojeek: blocked (a challenge page), resting "),
        "{e}"
    );
}

/// When no engine could even be connected to, it's the connection out
/// that's failing, and the error says so.
#[tokio::test]
async fn no_connection_at_all() {
    // Nothing listens on port 1.
    let web = Web::builder(Network::LocalOnly)
        .exempt_host("127.0.0.1")
        .engines_at("http://127.0.0.1:1")
        .build();
    let e = web
        .search(&SearchOptions::new("rust"))
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(
        e,
        "no search engine could be reached: connections are failing; check your network \
         connection"
    );
}
