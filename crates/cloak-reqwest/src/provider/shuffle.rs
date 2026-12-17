use rand::seq::SliceRandom;

use super::{BoxFuture, Provider};
use crate::{Endpoint, Result};

/// A provider whose servers come in random order. See [`ProviderExt::shuffled`].
#[derive(Clone, Debug)]
pub struct Shuffled<P>(pub P);

impl<P: Provider> Provider for Shuffled<P> {
    fn endpoints<'a>(&'a self, http: &'a reqwest::Client) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move {
            let mut endpoints = self.0.endpoints(http).await?;
            endpoints.shuffle(&mut rand::rng());
            Ok(endpoints)
        })
    }
}

/// Adapters available on every provider.
pub trait ProviderExt: Provider + Sized {
    /// Randomises the order of this provider's servers, once, when the client
    /// is built. The strategy still decides how they are used: `RoundRobin`
    /// and `Sequential` then go through them in a random order instead of the
    /// provider's listing order (which is usually by country).
    fn shuffled(self) -> Shuffled<Self> {
        Shuffled(self)
    }
}

impl<P: Provider> ProviderExt for P {}
