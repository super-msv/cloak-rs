//! Private web fetch and search (`cloak-web`), for the Python layer in
//! `python/cloak/web.py`. Options and results cross as JSON: the Rust
//! library's own serde types, so Python gets exactly what the library
//! returns.

use std::time::Duration;

use clap::Parser;
use cloak_web::{Error, FetchOptions, Network, SearchOptions};
use pyo3::prelude::*;

use crate::send::wait;
use crate::{ConfigError, Options, RefusedUrl, RequestError, Timeout, clean_clap};

/// A Python exception for a cloak-web error.
fn py_error(e: Error) -> PyErr {
    let message = e.to_string();
    match e {
        Error::Config(_) => ConfigError::new_err(message),
        Error::Timeout(_) => Timeout::new_err(message),
        Error::InvalidUrl(_) | Error::Local(_) => RefusedUrl::new_err(message),
        Error::Network(_) | Error::Search(_) => RequestError::new_err(message),
    }
}

/// A `cloak_web::Web`: one route (VPN, Tor or direct), one local proxy,
/// shared engine pacing and cache.
#[pyclass(frozen, module = "cloak._cloak")]
pub struct Web {
    web: cloak_web::Web,
}

#[pymethods]
impl Web {
    /// `args` are command-line style VPN options. `direct`: connect
    /// directly (also `CLOAK_WEB_DIRECT`); `tor`: over Tor.
    #[new]
    #[pyo3(signature = (args, direct=false, tor=false, allow_local=false, max_body=None, cache_secs=None, browser=None))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        args: Vec<String>,
        direct: bool,
        tor: bool,
        allow_local: bool,
        max_body: Option<usize>,
        cache_secs: Option<u64>,
        browser: Option<String>,
    ) -> PyResult<Self> {
        let options =
            Options::try_parse_from(&args).map_err(|e| ConfigError::new_err(clean_clap(&e)))?;
        if direct && tor {
            return Err(ConfigError::new_err(
                "direct=True and tor=True don't go together: pick one",
            ));
        }
        let builder = options.vpn.builder();
        let locked = cloak_reqwest::envfile::locked();
        let network = wait(py, async move {
            if tor {
                return Network::tor().await.map_err(|e| e.to_string());
            }
            Network::connect(direct, builder, locked)
                .await
                .map_err(|e| e.to_string())
        })
        .map_err(|e| ConfigError::new_err(e.to_string()))?;
        let mut builder = cloak_web::Web::builder(network)
            .allow_local(allow_local)
            .persona(cloak_reqwest::persona::Persona::from_env());
        if let Some(b) = max_body {
            builder = builder.max_body(b);
        }
        if let Some(s) = cache_secs {
            builder = builder.cache(Duration::from_secs(s));
        }
        if let Some(b) = browser {
            builder = builder.browser(b);
        }
        Ok(Web {
            web: builder.build(),
        })
    }

    /// "vpn", "tor" or "direct".
    #[getter]
    fn route(&self) -> &'static str {
        self.web.network().name()
    }

    /// Fetches `url`; `options` and the answer are JSON.
    fn fetch(&self, py: Python<'_>, url: String, options: String) -> PyResult<String> {
        let options: FetchOptions = serde_json::from_str(&options)
            .map_err(|e| ConfigError::new_err(format!("fetch options: {e}")))?;
        let web = self.web.clone();
        let page = wait_web(py, async move { web.fetch(&url, &options).await })?;
        serde_json::to_string(&page).map_err(|e| RequestError::new_err(e.to_string()))
    }

    /// Searches; `options` and the answer are JSON.
    fn search(&self, py: Python<'_>, options: String) -> PyResult<String> {
        let options: SearchOptions = serde_json::from_str(&options)
            .map_err(|e| ConfigError::new_err(format!("search options: {e}")))?;
        let web = self.web.clone();
        let found = wait_web(py, async move { web.search(&options).await })?;
        serde_json::to_string(&found).map_err(|e| RequestError::new_err(e.to_string()))
    }
}

/// Like `wait`, keeping cloak-web's error kinds.
fn wait_web<T: Send + 'static>(
    py: Python<'_>,
    fut: impl std::future::Future<Output = Result<T, Error>> + Send + 'static,
) -> PyResult<T> {
    let slot = std::sync::Arc::new(std::sync::Mutex::new(None));
    let kept = slot.clone();
    let result = wait(py, async move {
        fut.await.map_err(|e| {
            let text = e.to_string();
            *kept.lock().unwrap() = Some(e);
            text
        })
    });
    match result {
        Ok(v) => Ok(v),
        Err(e) => match slot.lock().unwrap().take() {
            Some(web_error) => Err(py_error(web_error)),
            None => Err(e),
        },
    }
}
