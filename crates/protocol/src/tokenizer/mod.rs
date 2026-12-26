//! Accurate token counting against llama.cpp `/tokenize` or KoboldCPP
//! `/api/extra/tokencount`, with a heuristic fallback.

use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::error::{ApiError, Result};
use adamantine_core::text::error_chain;
use lru::LruCache;
use tokio::time::timeout;

use crate::client::ApiClient;

/// How long one tokenize request, a probe's or a count's, may take before it counts as failed.
pub const TOKENIZE_TIMEOUT: Duration = Duration::from_secs(5);

/// Awaits `count`, failing with [`ApiError::Timeout`] naming `request` once
/// [`TOKENIZE_TIMEOUT`] passes.
async fn within_tokenize_timeout(
    count: impl Future<Output = Result<usize>>,
    request: &str,
) -> Result<usize> {
    timeout(TOKENIZE_TIMEOUT, count).await.unwrap_or_else(|_| {
        Err(ApiError::Timeout(format!(
            "{request} timed out after {TOKENIZE_TIMEOUT:?}"
        )))
    })
}

/// Tokens an estimate takes for every [`ESTIMATE_BYTES`] of text.
const ESTIMATE_TOKENS: usize = 10;
const ESTIMATE_BYTES: usize = 33;
/// Tokens an estimate adds for the framing of each message.
const ESTIMATE_TOKENS_PER_MESSAGE: usize = 2;

/// The tokens of `text`, which holds `message_count` messages, estimated without a server: 3.3
/// bytes a token, rounded up, and a fixed number for each message.
pub fn estimate_tokens(text: &str, message_count: usize) -> usize {
    (text.len() * ESTIMATE_TOKENS).div_ceil(ESTIMATE_BYTES)
        + ESTIMATE_TOKENS_PER_MESSAGE * message_count
}

/// What a [`TokenCounter`] counts with.
pub enum TokenizerBackend {
    /// llama.cpp `POST /tokenize` with `{content, add_special}` returning `{tokens: [...]}`.
    LlamaCpp(ApiClient),
    /// KoboldCPP `POST /api/extra/tokencount` with `{prompt}` returning `{value, ids}`.
    KoboldCpp(ApiClient),
    /// [`estimate_tokens`], for when no server counts.
    Heuristic,
}

impl TokenizerBackend {
    /// Counts the tokens of `text`, which an estimate takes as one message.
    async fn count(&self, text: &str) -> Result<usize> {
        match self {
            Self::LlamaCpp(client) => client.tokenize(text).await,
            Self::KoboldCpp(client) => client.tokenize_kobold(text).await,
            Self::Heuristic => Ok(estimate_tokens(text, 1)),
        }
    }
}

const CACHE_CAPACITY: NonZeroUsize = NonZeroUsize::new(512).unwrap();

/// A poisoned lock means another thread panicked while holding it. The cache has no
/// cross-operation invariant a half-finished update could break, so recover the guard instead
/// of cascading the panic.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Facade over `TokenizerBackend` that caches authoritative counts by text. Clones are cheap
/// and share the cache.
#[derive(Clone)]
pub struct TokenCounter {
    backend: Arc<TokenizerBackend>,
    cache: Arc<Mutex<LruCache<u64, usize>>>,
}

impl TokenCounter {
    pub fn new_with_backend(backend: TokenizerBackend) -> Self {
        Self {
            backend: Arc::new(backend),
            cache: Arc::new(Mutex::new(LruCache::new(CACHE_CAPACITY))),
        }
    }

    /// Probes server tokenize endpoints and picks the first one that succeeds: llama.cpp
    /// `/tokenize` first, then KoboldCPP `/api/extra/tokencount`. Falls back to
    /// [`TokenizerBackend::Heuristic`] when neither responds. Backend is fixed for the lifetime
    /// of this counter.
    pub async fn new(client: ApiClient) -> Self {
        let llama = TokenizerBackend::LlamaCpp(client.clone());
        let llama_probe =
            within_tokenize_timeout(llama.count("probe"), "llama.cpp /tokenize probe").await;
        let backend = match llama_probe {
            Ok(_) => {
                tracing::info!(
                    phase = "probe",
                    result = "ok",
                    kind = "server",
                    flavor = "llama_cpp",
                    "tokenizer.init"
                );
                llama
            }
            Err(llama_err) => {
                let kobold = TokenizerBackend::KoboldCpp(client);
                let kobold_probe = within_tokenize_timeout(
                    kobold.count("probe"),
                    "KoboldCPP /api/extra/tokencount probe",
                )
                .await;
                match kobold_probe {
                    Ok(_) => {
                        tracing::info!(
                            phase = "probe",
                            result = "ok",
                            kind = "server",
                            flavor = "kobold_cpp",
                            llama_error = %error_chain(&llama_err),
                            "tokenizer.init"
                        );
                        kobold
                    }
                    Err(kobold_err) => {
                        tracing::warn!(
                            phase = "probe",
                            result = "fallback",
                            kind = "heuristic",
                            llama_error = %error_chain(&llama_err),
                            kobold_error = %error_chain(&kobold_err),
                            "tokenizer.init"
                        );
                        TokenizerBackend::Heuristic
                    }
                }
            }
        };
        Self::new_with_backend(backend)
    }

    pub fn is_heuristic(&self) -> bool {
        matches!(*self.backend, TokenizerBackend::Heuristic)
    }

    fn hash_key(text: &str) -> u64 {
        xxhash_rust::xxh3::xxh3_64(text.as_bytes())
    }

    /// Counts `text`, from the cache when it was counted before and otherwise with the backend.
    /// Fails with the backend's error, or with [`ApiError::Timeout`] when the backend has not
    /// answered within [`TOKENIZE_TIMEOUT`]; a failed count is not cached.
    pub async fn count_authoritative(&self, text: &str) -> Result<usize> {
        let key = Self::hash_key(text);
        if let Some(&n) = lock(&self.cache).get(&key) {
            return Ok(n);
        }
        let n = within_tokenize_timeout(self.backend.count(text), "tokenize request").await?;
        lock(&self.cache).put(key, n);
        Ok(n)
    }

    /// Counts `text` with the server's tokenizer, as [`Self::count_authoritative`] does, for a
    /// check that an estimate must not pass. Fails with [`ApiError::TokenizerUnavailable`]
    /// when the startup probe found no server tokenizer and the counter only estimates.
    pub async fn count_by_server(&self, text: &str) -> Result<usize> {
        if self.is_heuristic() {
            return Err(ApiError::TokenizerUnavailable);
        }
        self.count_authoritative(text).await
    }
}

/// Whether `prompt` counts at most `budget` tokens. Fails as [`TokenCounter::count_authoritative`]
/// does.
pub async fn fits_within(counter: &TokenCounter, budget: usize, prompt: String) -> Result<bool> {
    Ok(counter.count_authoritative(&prompt).await? <= budget)
}

/// The smallest `k` in `0..=max_drop` for which `fits(k)` holds, or `max_drop` when none does.
/// `fits` must keep holding once it holds, as dropping more messages never makes a prompt longer.
///
/// A `likely_drop` of 0 asks about 0 and then bisects. Any other starts there and widens in
/// doubling steps until the answer is bracketed, so a right guess takes two questions.
pub async fn smallest_drop<F, Fut, E>(
    max_drop: usize,
    likely_drop: usize,
    fits: F,
) -> std::result::Result<usize, E>
where
    F: Fn(usize) -> Fut,
    Fut: Future<Output = std::result::Result<bool, E>>,
{
    let start = likely_drop.min(max_drop);
    // Nothing below `lo` fits, and `hi` either fits or is `max_drop`.
    let (mut lo, mut hi) = (0, max_drop);
    let mut step = 1;
    if start == 0 {
        if fits(0).await? {
            return Ok(0);
        }
        lo = 1;
    } else if fits(start).await? {
        hi = start;
        while lo < hi {
            let probe = start.saturating_sub(step);
            if !fits(probe).await? {
                lo = probe + 1;
                break;
            }
            hi = probe;
            step *= 2;
        }
    } else {
        lo = start + 1;
        while lo < hi {
            let probe = (start + step).min(hi - 1);
            if fits(probe).await? {
                hi = probe;
                break;
            }
            lo = probe + 1;
            step *= 2;
        }
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if fits(mid).await? {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(hi)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn probed_paths(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| request.url.path().to_owned())
            .collect()
    }

    #[test]
    fn heuristic_matches_3_3_formula() {
        // ceil(0 * 10 / 33) + 2 * 0 = 0
        assert_eq!(estimate_tokens("", 0), 0);
        // ceil(0 * 10 / 33) + 2 * 1 = 2
        assert_eq!(estimate_tokens("", 1), 2);
        // ceil(3 * 10 / 33) + 2 * 0 = ceil(30/33) = 1
        assert_eq!(estimate_tokens("abc", 0), 1);
        // ceil(5 * 10 / 33) + 2 * 1 = ceil(50/33) + 2 = 2 + 2 = 4
        assert_eq!(estimate_tokens("abcde", 1), 4);
        // ceil(33 * 10 / 33) + 2 * 0 = 10
        assert_eq!(estimate_tokens(&"a".repeat(33), 0), 10);
        // ceil(34 * 10 / 33) + 2 * 0 = ceil(340/33) = 11
        assert_eq!(estimate_tokens(&"a".repeat(34), 0), 11);
    }

    #[tokio::test]
    async fn the_drop_search_finds_the_same_answer_from_any_start() {
        for max_drop in 0..=20 {
            // A `first_fit` past `max_drop` is a prompt that never fits.
            for first_fit in 0..=max_drop + 1 {
                for likely_drop in 0..=max_drop + 2 {
                    let asked = std::cell::Cell::new(0);
                    let found = smallest_drop(max_drop, likely_drop, |k| {
                        assert!(k <= max_drop, "asked about {k} of {max_drop}");
                        asked.set(asked.get() + 1);
                        std::future::ready(Ok::<_, std::convert::Infallible>(k >= first_fit))
                    })
                    .await
                    .unwrap();

                    let case =
                        format!("max {max_drop}, first fit {first_fit}, start {likely_drop}");
                    assert_eq!(found, first_fit.min(max_drop), "{case}");
                    assert!(asked.get() <= 10, "{case} asked {}", asked.get());
                    if likely_drop == first_fit && first_fit <= max_drop {
                        assert!(asked.get() <= 2, "{case} asked {}", asked.get());
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn new_probes_server_and_selects_server_backend() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tokenize"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "tokens": [1, 2]
            })))
            .mount(&server)
            .await;

        let base = format!("{}/v1", server.uri());
        let client = ApiClient::new(&base, false, adamantine_core::config::Auth::None);

        let counter = TokenCounter::new(client).await;
        assert!(!counter.is_heuristic());
        assert_eq!(probed_paths(&server).await, ["/tokenize"]);
    }

    #[tokio::test]
    async fn new_falls_through_to_kobold_when_llama_cpp_probe_fails() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tokenize"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/extra/tokencount"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": 1,
                "ids": [42]
            })))
            .mount(&server)
            .await;

        let base = format!("{}/v1", server.uri());
        let client = ApiClient::new(&base, false, adamantine_core::config::Auth::None);

        let counter = TokenCounter::new(client).await;
        assert!(!counter.is_heuristic());
        assert_eq!(
            probed_paths(&server).await,
            ["/tokenize", "/api/extra/tokencount"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_count_the_server_does_not_answer_times_out() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tokenize"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(3600)))
            .mount(&server)
            .await;
        let client = ApiClient::new(
            &format!("{}/v1", server.uri()),
            false,
            adamantine_core::config::Auth::None,
        );
        let counter = TokenCounter::new_with_backend(TokenizerBackend::LlamaCpp(client));

        // Paused time jumps to the next timer whenever the runtime waits on the server, so the
        // count's own limit must fire before this longer one does.
        let counted = timeout(TOKENIZE_TIMEOUT * 2, counter.count_authoritative("text"))
            .await
            .expect("the count gives up within its own limit");

        assert!(matches!(counted, Err(ApiError::Timeout(_))), "{counted:?}");
    }

    #[tokio::test]
    async fn counting_by_server_asks_the_server_tokenizer() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tokenize"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "tokens": [1, 2, 3]
            })))
            .mount(&server)
            .await;
        let base = format!("{}/v1", server.uri());
        let client = ApiClient::new(&base, false, adamantine_core::config::Auth::None);
        let counter = TokenCounter::new_with_backend(TokenizerBackend::LlamaCpp(client));

        assert_eq!(counter.count_by_server("some text").await.unwrap(), 3);
    }

    #[tokio::test]
    async fn new_falls_back_to_heuristic_when_probe_fails() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/tokenize"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let base = format!("{}/v1", server.uri());
        let client = ApiClient::new(&base, false, adamantine_core::config::Auth::None);

        let counter = TokenCounter::new(client).await;
        assert!(counter.is_heuristic());
    }
}
