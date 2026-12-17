use std::time::Duration;

use reqwest::StatusCode;
use reqwest::header::{CONTENT_TYPE, RETRY_AFTER};
use time::OffsetDateTime;
use tokio::time::{Instant, sleep, sleep_until};

use crate::cache::{RawEntry, ResponseMeta, sha256_hex};
use crate::sources::{Expect, Method, Request};

#[derive(Clone, Debug)]
pub struct HttpConfig {
    pub user_agent: String,
    pub timeout: Duration,
    pub min_interval: Duration,
    pub retries: u32,
    pub backoff_base: Duration,
    pub max_retry_after: Duration,
}

impl HttpConfig {
    pub fn new(user_agent: impl Into<String>) -> Self {
        Self {
            user_agent: user_agent.into(),
            timeout: Duration::from_secs(60),
            min_interval: Duration::from_secs(1),
            retries: 3,
            backoff_base: Duration::from_secs(2),
            max_retry_after: Duration::from_secs(300),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("could not build HTTP client: {0}")]
    Client(reqwest::Error),
    #[error("{url}: {source}")]
    Transport { url: String, source: reqwest::Error },
    #[error("{url}: HTTP {status}: {snippet}")]
    Status {
        url: String,
        status: u16,
        snippet: String,
    },
    #[error("{url}: empty body")]
    Empty { url: String },
    #[error("{url}: got an HTML page instead of data")]
    Html { url: String },
    #[error("{url}: content type {found:?}, expected {expected}")]
    ContentType {
        url: String,
        found: Option<String>,
        expected: &'static str,
    },
}

pub struct HttpClient {
    client: reqwest::Client,
    config: HttpConfig,
    next_allowed: Option<Instant>,
}

struct Attempt {
    status: StatusCode,
    content_type: Option<String>,
    retry_after: Option<Duration>,
    body: Vec<u8>,
    fetched_at: OffsetDateTime,
}

impl HttpClient {
    pub fn new(config: HttpConfig) -> Result<Self, FetchError> {
        let client = reqwest::Client::builder()
            .user_agent(&config.user_agent)
            .timeout(config.timeout)
            .gzip(true)
            .build()
            .map_err(FetchError::Client)?;
        Ok(Self {
            client,
            config,
            next_allowed: None,
        })
    }

    pub async fn fetch(&mut self, request: &Request) -> Result<RawEntry, FetchError> {
        let attempt = self.send_with_retries(request).await?;
        check_response(request, &attempt)?;
        Ok(RawEntry {
            source: request.source,
            name: request.name.clone(),
            meta: ResponseMeta {
                url: request.url.clone(),
                method: request.method.name().to_owned(),
                request_body: request.method.body().map(str::to_owned),
                fetched_at: attempt.fetched_at,
                status: attempt.status.as_u16(),
                content_type: attempt.content_type,
                size: attempt.body.len() as u64,
                sha256: sha256_hex(&attempt.body),
            },
            body: attempt.body,
        })
    }

    async fn send_with_retries(&mut self, request: &Request) -> Result<Attempt, FetchError> {
        let mut attempt_number = 0;
        loop {
            let retries_left = attempt_number < self.config.retries;
            let delay = self.backoff(attempt_number);
            attempt_number = attempt_number.saturating_add(1);
            match self.send_once(request).await {
                Ok(attempt) if retries_left && is_retryable(attempt.status) => {
                    let wait = attempt
                        .retry_after
                        .map_or(delay, |after| after.min(self.config.max_retry_after));
                    tracing::warn!(url = %request.url, status = %attempt.status, ?wait, "retrying");
                    sleep(wait).await;
                }
                Ok(attempt) => return Ok(attempt),
                Err(error) if retries_left && (error.is_timeout() || error.is_connect()) => {
                    tracing::warn!(url = %request.url, %error, ?delay, "retrying");
                    sleep(delay).await;
                }
                Err(source) => {
                    return Err(FetchError::Transport {
                        url: request.url.clone(),
                        source,
                    });
                }
            }
        }
    }

    fn backoff(&self, attempt_number: u32) -> Duration {
        self.config
            .backoff_base
            .saturating_mul(2u32.saturating_pow(attempt_number))
    }

    async fn send_once(&mut self, request: &Request) -> Result<Attempt, reqwest::Error> {
        if let Some(next_allowed) = self.next_allowed {
            sleep_until(next_allowed).await;
        }
        tracing::info!(method = request.method.name(), url = %request.url, "fetching");
        let builder = match &request.method {
            Method::Get => self.client.get(&request.url),
            Method::Post { json } => self
                .client
                .post(&request.url)
                .header(CONTENT_TYPE, "application/json; charset=utf-8")
                .body(json.clone()),
        };
        let result = send(builder).await;
        self.next_allowed = Instant::now().checked_add(self.config.min_interval);
        result
    }
}

async fn send(builder: reqwest::RequestBuilder) -> Result<Attempt, reqwest::Error> {
    let response = builder.send().await?;
    let status = response.status();
    let headers = response.headers();
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let retry_after = headers
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_secs);
    let body = response.bytes().await?.to_vec();
    Ok(Attempt {
        status,
        content_type,
        retry_after,
        body,
        fetched_at: OffsetDateTime::now_utc(),
    })
}

fn is_retryable(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

fn check_response(request: &Request, attempt: &Attempt) -> Result<(), FetchError> {
    let url = || request.url.clone();
    if attempt.status != StatusCode::OK {
        let snippet: String = String::from_utf8_lossy(&attempt.body)
            .chars()
            .take(200)
            .collect();
        return Err(FetchError::Status {
            url: url(),
            status: attempt.status.as_u16(),
            snippet,
        });
    }
    let text_start = attempt.body.iter().find(|byte| !byte.is_ascii_whitespace());
    match text_start {
        None => return Err(FetchError::Empty { url: url() }),
        Some(b'<') => return Err(FetchError::Html { url: url() }),
        Some(_) => {}
    }
    let expected = match request.expect {
        Expect::Csv => "csv",
        Expect::Json => "json",
    };
    let content_type_matches = attempt
        .content_type
        .as_deref()
        .is_some_and(|found| found.to_ascii_lowercase().contains(expected));
    if !content_type_matches {
        return Err(FetchError::ContentType {
            url: url(),
            found: attempt.content_type.clone(),
            expected,
        });
    }
    Ok(())
}
