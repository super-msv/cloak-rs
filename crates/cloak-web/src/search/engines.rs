//! The engines: how to ask each one, and how to read its answer. Each
//! parser tells "no results" apart from "blocked" (a challenge page, or a
//! page that doesn't look like results at all).

use std::time::Duration;

use scraper::{ElementRef, Html, Selector};
use url::Url;

use super::{Query, SafeSearch, TimeRange};
use crate::extract::html::snippet_text;
use crate::http::Request;

/// One result as an engine gave it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Hit {
    pub title: String,
    pub url: String,
    pub snippet: String,
    pub published: Option<String>,
}

/// What an engine's page said.
#[derive(Debug)]
pub(crate) enum Parsed {
    /// Results, and the request for the next page when the page gives one.
    Results(Vec<Hit>, Option<Request>),
    /// The engine answered: nothing found.
    NoResults,
    /// A challenge, a refusal, or something that isn't a results page.
    Blocked(String),
}

/// A search engine cloak-web can ask.
#[derive(Clone)]
pub struct Engine {
    /// Its name, as options and reports give it.
    pub name: &'static str,
    /// Its weight when merging results.
    pub weight: f64,
    /// Asked unless the options name engines.
    pub default: bool,
    /// Whether it can filter by date.
    pub time_range: bool,
    /// The site it only searches (Wikipedia), if any.
    pub only_site: Option<&'static str>,
    /// The least time between two requests to it.
    pub min_gap: Duration,
    /// Its error pages are worth parsing (they may be challenges).
    pub(crate) parses_errors: bool,
    pub(crate) request: fn(&Query<'_>, usize) -> Option<Request>,
    pub(crate) parse: fn(&str, &Url) -> Parsed,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

/// Every engine, in the order they're listed. All of them answer with
/// plain HTML or JSON, so none needs a browser.
pub static ENGINES: &[Engine] = &[
    Engine {
        name: "duckduckgo",
        weight: 1.0,
        default: true,
        time_range: true,
        only_site: None,
        min_gap: Duration::from_secs(2),
        parses_errors: true,
        request: duckduckgo_request,
        parse: duckduckgo_parse,
    },
    Engine {
        name: "brave",
        weight: 1.0,
        default: true,
        time_range: true,
        only_site: None,
        min_gap: Duration::from_secs(2),
        parses_errors: true,
        request: brave_request,
        parse: brave_parse,
    },
    Engine {
        name: "startpage",
        weight: 1.0,
        default: true,
        time_range: true,
        only_site: None,
        min_gap: Duration::from_secs(3),
        parses_errors: true,
        request: startpage_request,
        parse: startpage_parse,
    },
    Engine {
        name: "mojeek",
        weight: 0.8,
        default: true,
        time_range: false,
        only_site: None,
        min_gap: Duration::from_secs(2),
        parses_errors: true,
        request: mojeek_request,
        parse: mojeek_parse,
    },
    Engine {
        name: "marginalia",
        weight: 0.5,
        default: true,
        time_range: false,
        only_site: None,
        min_gap: Duration::from_secs(2),
        parses_errors: false,
        request: marginalia_request,
        parse: marginalia_parse,
    },
    Engine {
        name: "wikipedia",
        weight: 0.6,
        default: true,
        time_range: false,
        only_site: Some("wikipedia.org"),
        min_gap: Duration::from_secs(1),
        parses_errors: false,
        request: wikipedia_request,
        parse: wikipedia_parse,
    },
];

fn url_with(base: &str, pairs: &[(&str, String)]) -> Url {
    let mut url = Url::parse(base).expect("engine URLs are valid");
    {
        let mut q = url.query_pairs_mut();
        for (k, v) in pairs {
            if !v.is_empty() {
                q.append_pair(k, v);
            }
        }
    }
    url
}

fn selector(s: &str) -> Selector {
    Selector::parse(s).expect("engine selectors are valid")
}

fn text_of(el: ElementRef<'_>) -> String {
    snippet_text(&el.inner_html())
}

fn first<'a>(el: ElementRef<'a>, sel: &str) -> Option<ElementRef<'a>> {
    el.select(&selector(sel)).next()
}

fn lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// Two-letter language and region from the options, lower case.
fn lang(q: &Query<'_>) -> Option<String> {
    q.options
        .language
        .as_deref()
        .map(|l| lower(l.trim()).chars().take(2).collect())
}

fn region(q: &Query<'_>) -> Option<String> {
    q.options.region.as_deref().map(|r| lower(r.trim()))
}

// DuckDuckGo's HTML version (html.duckduckgo.com/html): results in plain
// HTML, the next page by a form.

fn duckduckgo_request(q: &Query<'_>, page: usize) -> Option<Request> {
    // Later pages come from the previous page's "Next" form.
    if page > 0 {
        return None;
    }
    let kl = match (region(q), lang(q)) {
        (Some(r), Some(l)) => format!("{r}-{l}"),
        (Some(r), None) => format!("{r}-{r}"),
        (None, Some(l)) => format!("wt-{l}"),
        (None, None) => String::new(),
    };
    let df = match q.options.time_range {
        Some(TimeRange::Day) => "d",
        Some(TimeRange::Week) => "w",
        Some(TimeRange::Month) => "m",
        Some(TimeRange::Year) => "y",
        None => "",
    };
    let kp = match q.options.safe_search {
        SafeSearch::Strict => "1",
        SafeSearch::Moderate => "",
        SafeSearch::Off => "-2",
    };
    let url = url_with(
        "https://html.duckduckgo.com/html/",
        &[
            ("q", q.text.clone()),
            ("kl", kl),
            ("df", df.into()),
            ("kp", kp.into()),
        ],
    );
    Some(Request::get(url))
}

/// DuckDuckGo wraps result links in a redirect: `//duckduckgo.com/l/?uddg=…`.
fn duckduckgo_link(href: &str) -> Option<String> {
    let absolute = if href.starts_with("//") {
        format!("https:{href}")
    } else {
        href.to_string()
    };
    let url = Url::parse(&absolute).ok()?;
    if url
        .host_str()
        .is_some_and(|h| h.ends_with("duckduckgo.com"))
        && url.path().starts_with("/l/")
    {
        return url
            .query_pairs()
            .find(|(k, _)| k == "uddg")
            .map(|(_, v)| v.into_owned());
    }
    // Ads go through duckduckgo.com/y.js: not results.
    if url
        .host_str()
        .is_some_and(|h| h.ends_with("duckduckgo.com"))
    {
        return None;
    }
    Some(absolute)
}

fn duckduckgo_parse(body: &str, _url: &Url) -> Parsed {
    let doc = Html::parse_document(body);
    let lowered = lower(body);
    if lowered.contains("anomaly-modal")
        || lowered.contains("bots use duckduckgo too")
        || lowered.contains("/anomaly.js")
    {
        return Parsed::Blocked("a challenge page".into());
    }
    let mut hits = Vec::new();
    for result in doc.select(&selector("div.result")) {
        let classes: Vec<&str> = result.value().classes().collect();
        if classes.iter().any(|c| c.contains("result--ad")) {
            continue;
        }
        let Some(a) = first(result, "a.result__a") else {
            continue;
        };
        let Some(url) = a.value().attr("href").and_then(duckduckgo_link) else {
            continue;
        };
        let snippet = first(result, ".result__snippet")
            .map(text_of)
            .unwrap_or_default();
        hits.push(Hit {
            title: text_of(a),
            url,
            snippet,
            published: None,
        });
    }
    if hits.is_empty() {
        if doc.select(&selector(".no-results")).next().is_some() || lowered.contains("no results.")
        {
            return Parsed::NoResults;
        }
        return Parsed::Blocked("not a results page".into());
    }
    // The "Next" form: its fields, posted back.
    let next = doc.select(&selector(".nav-link form")).find_map(|form| {
        let is_next = form.select(&selector("input[type=submit]")).any(|i| {
            i.value()
                .attr("value")
                .is_some_and(|v| lower(v).contains("next"))
        });
        if !is_next {
            return None;
        }
        let fields: Vec<(String, String)> = form
            .select(&selector("input[name]"))
            .filter(|i| i.value().attr("type") != Some("submit"))
            .map(|i| {
                (
                    i.value().attr("name").unwrap_or("").to_string(),
                    i.value().attr("value").unwrap_or("").to_string(),
                )
            })
            .collect();
        let mut request = Request::get(Url::parse("https://html.duckduckgo.com/html/").ok()?);
        request.form = Some(fields);
        Some(request)
    });
    Parsed::Results(hits, next)
}

// Brave Search (search.brave.com): server-rendered results.

fn brave_request(q: &Query<'_>, page: usize) -> Option<Request> {
    let tf = match q.options.time_range {
        Some(TimeRange::Day) => "pd",
        Some(TimeRange::Week) => "pw",
        Some(TimeRange::Month) => "pm",
        Some(TimeRange::Year) => "py",
        None => "",
    };
    let offset = if page > 0 {
        page.to_string()
    } else {
        String::new()
    };
    let url = url_with(
        "https://search.brave.com/search",
        &[
            ("q", q.text.clone()),
            ("source", "web".into()),
            ("offset", offset),
            ("tf", tf.into()),
        ],
    );
    let mut request = Request::get(url);
    // Settings Brave keeps in cookies: set here, never fetched.
    let safe = match q.options.safe_search {
        SafeSearch::Off => "off",
        SafeSearch::Moderate => "moderate",
        SafeSearch::Strict => "strict",
    };
    request.cookies.push(("safesearch".into(), safe.into()));
    request.cookies.push(("useLocation".into(), "0".into()));
    if let Some(r) = region(q) {
        request.cookies.push(("country".into(), r));
    }
    if let Some(l) = lang(q) {
        request
            .headers
            .push(("accept-language".into(), format!("{l};q=0.9")));
    }
    Some(request)
}

fn brave_parse(body: &str, _url: &Url) -> Parsed {
    let lowered = lower(body);
    if lowered.contains("/search/captcha")
        || lowered.contains("captcha-container")
        || lowered.contains("pow-captcha")
    {
        return Parsed::Blocked("a challenge page".into());
    }
    let doc = Html::parse_document(body);
    let mut hits = Vec::new();
    for snippet in doc.select(&selector("[data-type=\"web\"]")) {
        let Some(a) = snippet.select(&selector("a[href]")).find(|a| {
            a.value()
                .attr("href")
                .is_some_and(|h| h.starts_with("http"))
        }) else {
            continue;
        };
        let url = a.value().attr("href").unwrap_or_default().to_string();
        if url.contains("brave.com/") && url.contains("search.brave.com") {
            continue;
        }
        let title = first(snippet, ".title, .snippet-title, .search-snippet-title")
            .map(text_of)
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| text_of(a));
        let mut description = first(
            snippet,
            ".snippet-description, .generic-snippet .content, .description",
        )
        .map(text_of)
        .unwrap_or_default();
        // "3 days ago - text": the age is a date of sorts.
        let mut published = None;
        if let Some((age, rest)) = description.split_once(" - ")
            && age.len() < 30
            && (age.contains("ago") || age.chars().any(|c| c.is_ascii_digit()))
        {
            published = Some(age.trim().to_string());
            description = rest.trim().to_string();
        }
        hits.push(Hit {
            title,
            url,
            snippet: description,
            published,
        });
    }
    if hits.is_empty() {
        if lowered.contains("not many great matches") || lowered.contains("no results found") {
            return Parsed::NoResults;
        }
        return Parsed::Blocked("not a results page".into());
    }
    Parsed::Results(hits, None)
}

// Startpage (startpage.com/sp/search): Google's results, served by
// Startpage, server-rendered.

fn startpage_request(q: &Query<'_>, page: usize) -> Option<Request> {
    let with_date = match q.options.time_range {
        Some(TimeRange::Day) => "d",
        Some(TimeRange::Week) => "w",
        Some(TimeRange::Month) => "m",
        Some(TimeRange::Year) => "y",
        None => "",
    };
    let qadf = match q.options.safe_search {
        SafeSearch::Off => "none",
        _ => "heavy",
    };
    let language = match lang(q).as_deref() {
        Some("de") => "deutsch",
        Some("fr") => "francais",
        Some("es") => "espanol",
        Some("it") => "italiano",
        Some("nl") => "nederlands",
        Some("pt") => "portugues",
        Some("en") => "english",
        _ => "",
    };
    let url = url_with(
        "https://www.startpage.com/sp/search",
        &[
            ("query", q.text.clone()),
            ("cat", "web".into()),
            (
                "page",
                if page > 0 {
                    (page + 1).to_string()
                } else {
                    String::new()
                },
            ),
            ("with_date", with_date.into()),
            ("qadf", qadf.into()),
            ("language", language.into()),
            ("qloc", region(q).unwrap_or_default()),
        ],
    );
    Some(Request::get(url))
}

fn startpage_parse(body: &str, _url: &Url) -> Parsed {
    let lowered = lower(body);
    if lowered.contains("/sp/captcha") || lowered.contains("g-recaptcha") {
        return Parsed::Blocked("a challenge page".into());
    }
    let doc = Html::parse_document(body);
    let mut hits = Vec::new();
    for result in doc.select(&selector("div.result, div.w-gl__result")) {
        let Some(a) = first(
            result,
            "a.result-title, a.w-gl__result-title, a.result-link",
        ) else {
            continue;
        };
        let Some(url) = a.value().attr("href").filter(|h| h.starts_with("http")) else {
            continue;
        };
        let title = first(result, ".wgl-title, h2, h3")
            .map(text_of)
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| text_of(a));
        let snippet = first(result, "p.description, .w-gl__description")
            .map(text_of)
            .unwrap_or_default();
        hits.push(Hit {
            title,
            url: url.to_string(),
            snippet,
            published: None,
        });
    }
    if hits.is_empty() {
        if lowered.contains("did not match any") || lowered.contains("no results found") {
            return Parsed::NoResults;
        }
        return Parsed::Blocked("not a results page".into());
    }
    Parsed::Results(hits, None)
}

// Mojeek (mojeek.com): its own index, plain HTML.

fn mojeek_request(q: &Query<'_>, page: usize) -> Option<Request> {
    let start = if page > 0 {
        (page * 10 + 1).to_string()
    } else {
        String::new()
    };
    let safe = match q.options.safe_search {
        SafeSearch::Strict => "1",
        _ => "",
    };
    let url = url_with(
        "https://www.mojeek.com/search",
        &[
            ("q", q.text.clone()),
            ("s", start),
            ("safe", safe.into()),
            ("lb", lang(q).unwrap_or_default()),
            ("arc", region(q).unwrap_or_default()),
        ],
    );
    Some(Request::get(url))
}

fn mojeek_parse(body: &str, _url: &Url) -> Parsed {
    let lowered = lower(body);
    if lowered.contains("automated queries") || lowered.contains("captcha") {
        return Parsed::Blocked("a challenge page".into());
    }
    let doc = Html::parse_document(body);
    let mut hits = Vec::new();
    for li in doc.select(&selector("ul.results-standard > li")) {
        let Some(a) = first(li, "a.title, h2 a") else {
            continue;
        };
        let Some(url) = a.value().attr("href").filter(|h| h.starts_with("http")) else {
            continue;
        };
        let snippet = first(li, "p.s").map(text_of).unwrap_or_default();
        hits.push(Hit {
            title: text_of(a),
            url: url.to_string(),
            snippet,
            published: None,
        });
    }
    if hits.is_empty() {
        if lowered.contains("no pages found") {
            return Parsed::NoResults;
        }
        return Parsed::Blocked("not a results page".into());
    }
    Parsed::Results(hits, None)
}

// Marginalia (marginalia.nu): an independent index of the small web, with
// a public JSON interface ("public" is its documented key for everyone).

fn marginalia_request(q: &Query<'_>, page: usize) -> Option<Request> {
    // One request, sized for every page asked for.
    if page > 0 {
        return None;
    }
    let mut url = Url::parse("https://api.marginalia.nu/public/search/").ok()?;
    url.path_segments_mut().ok()?.pop_if_empty().push(&q.text);
    let count = (q.options.max_results.max(10) * q.options.pages.clamp(1, 5)).min(100);
    url.query_pairs_mut()
        .append_pair("count", &count.to_string());
    let mut request = Request::get(url);
    request
        .headers
        .push(("accept".into(), "application/json".into()));
    Some(request)
}

fn marginalia_parse(body: &str, _url: &Url) -> Parsed {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Parsed::Blocked("not a results page".into());
    };
    let Some(results) = v.get("results").and_then(|r| r.as_array()) else {
        return Parsed::Blocked("not a results page".into());
    };
    let hits: Vec<Hit> = results
        .iter()
        .filter_map(|r| {
            Some(Hit {
                title: snippet_text(r.get("title")?.as_str()?),
                url: r.get("url")?.as_str()?.to_string(),
                snippet: snippet_text(r.get("description").and_then(|d| d.as_str()).unwrap_or("")),
                published: None,
            })
        })
        .collect();
    if hits.is_empty() {
        Parsed::NoResults
    } else {
        Parsed::Results(hits, None)
    }
}

// Wikipedia's search, through MediaWiki's JSON interface.

fn wikipedia_request(q: &Query<'_>, page: usize) -> Option<Request> {
    let lang = lang(q)
        .filter(|l| l.chars().all(|c| c.is_ascii_lowercase()))
        .unwrap_or_else(|| "en".into());
    // `site:` means nothing to Wikipedia's search.
    let text = match &q.options.site {
        Some(_) => q.options.query.trim().to_string(),
        None => q.text.clone(),
    };
    let limit = q.options.max_results.clamp(5, 20);
    let url = url_with(
        &format!("https://{lang}.wikipedia.org/w/api.php"),
        &[
            ("action", "query".into()),
            ("list", "search".into()),
            ("format", "json".into()),
            ("utf8", "1".into()),
            ("srsearch", text),
            ("srlimit", limit.to_string()),
            (
                "sroffset",
                if page > 0 {
                    (page * limit).to_string()
                } else {
                    String::new()
                },
            ),
        ],
    );
    let mut request = Request::get(url);
    request
        .headers
        .push(("accept".into(), "application/json".into()));
    Some(request)
}

fn wikipedia_parse(body: &str, url: &Url) -> Parsed {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Parsed::Blocked("not a results page".into());
    };
    let Some(results) = v.pointer("/query/search").and_then(|r| r.as_array()) else {
        return Parsed::Blocked("not a results page".into());
    };
    // Which wiki: the one asked.
    let lang = url
        .host_str()
        .and_then(|h| h.strip_suffix(".wikipedia.org"))
        .unwrap_or("en");
    let hits: Vec<Hit> = results
        .iter()
        .filter_map(|r| {
            let title = r.get("title")?.as_str()?;
            Some(Hit {
                title: title.to_string(),
                url: wikipedia_url(lang, title),
                snippet: snippet_text(r.get("snippet").and_then(|s| s.as_str()).unwrap_or("")),
                published: r
                    .get("timestamp")
                    .and_then(|t| t.as_str())
                    .map(str::to_string),
            })
        })
        .collect();
    if hits.is_empty() {
        Parsed::NoResults
    } else {
        Parsed::Results(hits, None)
    }
}

fn wikipedia_url(lang: &str, title: &str) -> String {
    let mut url = Url::parse(&format!("https://{lang}.wikipedia.org/wiki/")).expect("valid");
    url.path_segments_mut()
        .expect("a base")
        .pop_if_empty()
        .push(&title.replace(' ', "_"));
    url.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::SearchOptions;

    fn results(p: Parsed) -> (Vec<Hit>, Option<Request>) {
        match p {
            Parsed::Results(h, n) => (h, n),
            other => panic!("expected results, got {other:?}"),
        }
    }

    fn any() -> Url {
        Url::parse("https://en.wikipedia.org/w/api.php").unwrap()
    }

    fn query(options: &SearchOptions) -> Query<'_> {
        Query {
            text: options.query.clone(),
            options,
        }
    }

    const DDG: &str = r#"<!DOCTYPE html><html><body><div id="links" class="results">
      <div class="result results_links results_links_deep result--ad">
        <h2 class="result__title"><a class="result__a" href="https://duckduckgo.com/y.js?ad_domain=x">Ad</a></h2>
      </div>
      <div class="result results_links results_links_deep web-result">
        <div class="links_main links_deep result__body">
          <h2 class="result__title"><a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.rust-lang.org%2F&amp;rut=abc">Rust Programming <b>Language</b></a></h2>
          <a class="result__url" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.rust-lang.org%2F">www.rust-lang.org</a>
          <a class="result__snippet" href="//duckduckgo.com/l/?uddg=x">A language empowering everyone to build <b>reliable</b> software.</a>
        </div>
      </div>
      <div class="result results_links results_links_deep web-result">
        <h2 class="result__title"><a class="result__a" href="https://doc.rust-lang.org/book/">The Book</a></h2>
        <a class="result__snippet">Learn Rust.</a>
      </div>
      <div class="nav-link">
        <form action="/html/" method="post">
          <input type="submit" class="btn btn--alt" value="Next" />
          <input type="hidden" name="q" value="rust" />
          <input type="hidden" name="s" value="10" />
          <input type="hidden" name="dc" value="11" />
          <input type="hidden" name="vqd" value="4-123" />
        </form>
      </div></div></body></html>"#;

    #[test]
    fn duckduckgo() {
        let (hits, next) = results(duckduckgo_parse(DDG, &any()));
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].url, "https://www.rust-lang.org/");
        assert_eq!(hits[0].title, "Rust Programming Language");
        assert_eq!(
            hits[0].snippet,
            "A language empowering everyone to build reliable software."
        );
        assert_eq!(hits[1].url, "https://doc.rust-lang.org/book/");
        let next = next.unwrap();
        let form = next.form.unwrap();
        assert!(form.contains(&("s".into(), "10".into())));
        assert!(form.contains(&("vqd".into(), "4-123".into())));
        assert!(matches!(
            duckduckgo_parse(
                r#"<html><body><div class="no-results">No results.</div></body></html>"#,
                &any()
            ),
            Parsed::NoResults
        ));
        assert!(matches!(
            duckduckgo_parse(
                r#"<html><body><div class="anomaly-modal__title">Unfortunately, bots use DuckDuckGo too.</div></body></html>"#,
                &any()
            ),
            Parsed::Blocked(_)
        ));
        assert!(matches!(
            duckduckgo_parse("<html><body>Something else</body></html>", &any()),
            Parsed::Blocked(_)
        ));
    }

    #[test]
    fn duckduckgo_requests() {
        let options = SearchOptions {
            region: Some("CH".into()),
            language: Some("de".into()),
            time_range: Some(TimeRange::Week),
            safe_search: SafeSearch::Off,
            ..SearchOptions::new("käse fondue")
        };
        let r = duckduckgo_request(&query(&options), 0).unwrap();
        assert_eq!(
            r.url.as_str(),
            "https://html.duckduckgo.com/html/?q=k%C3%A4se+fondue&kl=ch-de&df=w&kp=-2"
        );
        assert!(duckduckgo_request(&query(&options), 1).is_none());
    }

    const BRAVE: &str = r#"<html><body><div id="results">
      <div class="snippet svelte-1" data-type="web" data-pos="1">
        <a href="https://tokio.rs/" class="h svelte-1"><div class="title search-snippet-title">Tokio - An asynchronous Rust runtime</div></a>
        <div class="generic-snippet"><div class="content">2 days ago - Tokio is an <strong>asynchronous</strong> runtime.</div></div>
      </div>
      <div class="snippet" data-type="web"><a href="https://docs.rs/tokio"><div class="title">tokio - Rust</div></a>
        <div class="snippet-description">API docs.</div></div>
      <div class="snippet" data-type="video"><a href="https://video.example/">Video</a></div>
    </div></body></html>"#;

    #[test]
    fn brave() {
        let (hits, _) = results(brave_parse(BRAVE, &any()));
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].url, "https://tokio.rs/");
        assert_eq!(hits[0].title, "Tokio - An asynchronous Rust runtime");
        assert_eq!(hits[0].snippet, "Tokio is an asynchronous runtime.");
        assert_eq!(hits[0].published.as_deref(), Some("2 days ago"));
        assert_eq!(hits[1].snippet, "API docs.");
        assert!(matches!(
            brave_parse(
                r#"<html><body><div id="no-results">Not many great matches came back for your search</div></body></html>"#,
                &any()
            ),
            Parsed::NoResults
        ));
        assert!(matches!(
            brave_parse(
                r#"<html><body><form action="/search/captcha"><div class="captcha-container"></div></form></body></html>"#,
                &any()
            ),
            Parsed::Blocked(_)
        ));
        let options = SearchOptions {
            region: Some("de".into()),
            ..SearchOptions::new("x")
        };
        let r = brave_request(&query(&options), 2).unwrap();
        assert!(r.url.as_str().contains("offset=2"));
        assert!(r.cookies.contains(&("country".into(), "de".into())));
        assert!(
            r.cookies
                .contains(&("safesearch".into(), "moderate".into()))
        );
    }

    const STARTPAGE: &str = r#"<html><body><section class="w-gl">
      <div class="result css-1">
        <a class="result-title result-link css-2" href="https://www.python.org/"><h2 class="wgl-title">Welcome to Python.org</h2></a>
        <p class="description css-3">The official home of the <b>Python</b> language.</p>
      </div>
      <div class="result"><a class="result-link" href="/sp/redirect?x">Internal</a></div>
    </section></body></html>"#;

    #[test]
    fn startpage() {
        let (hits, _) = results(startpage_parse(STARTPAGE, &any()));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "Welcome to Python.org");
        assert_eq!(hits[0].snippet, "The official home of the Python language.");
        assert!(matches!(
            startpage_parse(
                "<html><body><p>Your search did not match any documents.</p></body></html>",
                &any()
            ),
            Parsed::NoResults
        ));
        assert!(matches!(
            startpage_parse(
                r#"<html><body><form action="/sp/captcha"></form></body></html>"#,
                &any()
            ),
            Parsed::Blocked(_)
        ));
        let options = SearchOptions {
            time_range: Some(TimeRange::Year),
            ..SearchOptions::new("x")
        };
        let r = startpage_request(&query(&options), 1).unwrap();
        assert!(r.url.as_str().contains("page=2") && r.url.as_str().contains("with_date=y"));
    }

    const MOJEEK: &str = r#"<html><body><ul class="results-standard">
      <li class="r1"><a class="ob" href="https://www.gnu.org/">https://www.gnu.org/</a>
        <h2><a class="title" href="https://www.gnu.org/">The GNU Operating System</a></h2>
        <p class="s">GNU is an operating system that is <strong>free</strong> software.</p></li>
      <li><h2><a class="title" href="https://fsf.org/">FSF</a></h2><p class="s">Free software.</p></li>
    </ul></body></html>"#;

    #[test]
    fn mojeek() {
        let (hits, _) = results(mojeek_parse(MOJEEK, &any()));
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].title, "The GNU Operating System");
        assert_eq!(
            hits[0].snippet,
            "GNU is an operating system that is free software."
        );
        assert!(matches!(
            mojeek_parse(
                "<html><body><p>No pages found matching: zzzz</p></body></html>",
                &any()
            ),
            Parsed::NoResults
        ));
        assert!(matches!(
            mojeek_parse(
                "<html><body><p>Sorry, your network appears to be sending automated queries</p></body></html>",
                &any()
            ),
            Parsed::Blocked(_)
        ));
        let options = SearchOptions::new("x");
        assert!(
            mojeek_request(&query(&options), 1)
                .unwrap()
                .url
                .as_str()
                .contains("s=11")
        );
    }

    #[test]
    fn marginalia() {
        let body = r#"{"license":"CC-BY-NC-SA 4.0","query":"rust","results":[
          {"url":"https://blog.example/rust","title":"Rust notes","description":"Notes on <b>Rust</b>.","quality":-1.5},
          {"url":"https://other.example/","title":"Other","description":""}]}"#;
        let (hits, _) = results(marginalia_parse(body, &any()));
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].snippet, "Notes on Rust.");
        assert!(matches!(
            marginalia_parse(r#"{"query":"x","results":[]}"#, &any()),
            Parsed::NoResults
        ));
        assert!(matches!(
            marginalia_parse("<html>slow down</html>", &any()),
            Parsed::Blocked(_)
        ));
        let options = SearchOptions::new("a/b c");
        let r = marginalia_request(&query(&options), 0).unwrap();
        assert_eq!(
            r.url.as_str(),
            "https://api.marginalia.nu/public/search/a%2Fb%20c?count=10"
        );
    }

    #[test]
    fn wikipedia() {
        let body = r#"{"batchcomplete":"","query":{"searchinfo":{"totalhits":2},"search":[
          {"ns":0,"title":"Rust (programming language)","pageid":1,"snippet":"<span class=\"searchmatch\">Rust</span> is a general-purpose language","timestamp":"2026-12-01T10:00:00Z"},
          {"ns":0,"title":"Rust","pageid":2,"snippet":"iron oxide","timestamp":"2026-11-01T10:00:00Z"}]}}"#;
        let (hits, _) = results(wikipedia_parse(body, &any()));
        assert_eq!(
            hits[0].url,
            "https://en.wikipedia.org/wiki/Rust_(programming_language)"
        );
        assert_eq!(hits[0].snippet, "Rust is a general-purpose language");
        assert_eq!(hits[0].published.as_deref(), Some("2026-12-01T10:00:00Z"));
        assert!(matches!(
            wikipedia_parse(r#"{"query":{"search":[]}}"#, &any()),
            Parsed::NoResults
        ));
        assert!(matches!(
            wikipedia_parse(r#"{"error":{"code":"x"}}"#, &any()),
            Parsed::Blocked(_)
        ));
        let options = SearchOptions {
            language: Some("de".into()),
            ..SearchOptions::new("Käse")
        };
        let r = wikipedia_request(&query(&options), 0).unwrap();
        assert!(
            r.url
                .as_str()
                .starts_with("https://de.wikipedia.org/w/api.php?")
        );
    }
}
