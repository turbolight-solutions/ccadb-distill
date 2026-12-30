#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use ccadb_distill::cache::{ApiOutcome, ResponseMeta};
use ccadb_distill::fetch::{FetchOptions, fetch};
use ccadb_distill::http::{FetchError, HttpClient, HttpConfig};
use ccadb_distill::options::{ApiMode, RecordsMode};
use ccadb_distill::sources::{Endpoints, Expect, Method, Request, SourceId};
use common::*;
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const REAL_REPORTS: &str = "https://ccadb.my.salesforce-sites.com/ccadb";
const REAL_API: &str = "https://ccadb.my.site.com/services/apexrest/v1/allcertificaterecords";
const USER_AGENT: &str = "ccadb-distill-test";

fn fast_config() -> HttpConfig {
    HttpConfig {
        min_interval: Duration::ZERO,
        backoff_base: Duration::from_millis(5),
        ..HttpConfig::new(USER_AGENT)
    }
}

fn csv_get(url: String) -> Request {
    Request {
        source: SourceId::V5,
        name: "v5.csv".into(),
        url,
        method: Method::Get,
        expect: Expect::Csv,
    }
}

fn csv_response(body: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_raw(body.as_bytes().to_vec(), "text/csv; charset=UTF-8")
}

#[tokio::test]
async fn retries_server_errors_then_succeeds() {
    let server = MockServer::start().await;
    Mock::given(path("/report"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(2)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(path("/report"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .up_to_n_times(1)
        .with_priority(2)
        .mount(&server)
        .await;
    Mock::given(path("/report"))
        .and(header("user-agent", USER_AGENT))
        .respond_with(csv_response("a,b\n1,2\n"))
        .with_priority(3)
        .mount(&server)
        .await;
    let mut client = HttpClient::new(fast_config()).unwrap();
    let entry = client
        .fetch(&csv_get(format!("{}/report", server.uri())))
        .await
        .unwrap();
    assert_eq!(entry.body, b"a,b\n1,2\n");
    assert_eq!(entry.meta.status, 200);
    assert_eq!(server.received_requests().await.unwrap().len(), 4);
}

#[tokio::test]
async fn gives_up_after_three_retries() {
    let server = MockServer::start().await;
    Mock::given(path("/report"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let mut client = HttpClient::new(fast_config()).unwrap();
    let error = client
        .fetch(&csv_get(format!("{}/report", server.uri())))
        .await
        .unwrap_err();
    assert!(
        matches!(error, FetchError::Status { status: 500, .. }),
        "{error}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 4);
}

#[tokio::test]
async fn does_not_retry_client_errors() {
    let server = MockServer::start().await;
    Mock::given(path("/report"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let mut client = HttpClient::new(fast_config()).unwrap();
    let error = client
        .fetch(&csv_get(format!("{}/report", server.uri())))
        .await
        .unwrap_err();
    assert!(
        matches!(error, FetchError::Status { status: 404, .. }),
        "{error}"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn rejects_html_empty_and_mistyped_responses() {
    let server = MockServer::start().await;
    Mock::given(path("/html"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(b"\n<!DOCTYPE html><p>Maintenance</p>".to_vec(), "text/csv"),
        )
        .mount(&server)
        .await;
    Mock::given(path("/empty"))
        .respond_with(csv_response("  \n"))
        .mount(&server)
        .await;
    Mock::given(path("/typed"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(b"a,b\n".to_vec(), "application/octet-stream"),
        )
        .mount(&server)
        .await;
    let mut client = HttpClient::new(fast_config()).unwrap();
    let fetch = |p: &str| csv_get(format!("{}/{p}", server.uri()));
    assert!(matches!(
        client.fetch(&fetch("html")).await,
        Err(FetchError::Html { .. })
    ));
    assert!(matches!(
        client.fetch(&fetch("empty")).await,
        Err(FetchError::Empty { .. })
    ));
    assert!(matches!(
        client.fetch(&fetch("typed")).await,
        Err(FetchError::ContentType { .. })
    ));
}

#[tokio::test]
async fn spaces_requests_apart() {
    let server = MockServer::start().await;
    Mock::given(path("/report"))
        .respond_with(csv_response("a\n1\n"))
        .mount(&server)
        .await;
    let mut client = HttpClient::new(HttpConfig {
        min_interval: Duration::from_millis(300),
        ..fast_config()
    })
    .unwrap();
    let request = csv_get(format!("{}/report", server.uri()));
    let started = Instant::now();
    for _ in 0..3 {
        client.fetch(&request).await.unwrap();
    }
    assert!(started.elapsed() >= Duration::from_millis(600));
}

async fn serve_fixtures(server: &MockServer, api_up: bool) {
    let raw = fixture_raw();
    for source in fs::read_dir(&raw).unwrap() {
        let dir = source.unwrap().path();
        if !dir.is_dir() {
            continue;
        }
        for file in fs::read_dir(&dir).unwrap() {
            let meta_path = file.unwrap().path();
            let Some(body_name) = meta_path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .strip_suffix(".meta.json")
            else {
                continue;
            };
            let meta: ResponseMeta =
                serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
            let body = fs::read(dir.join(body_name)).unwrap();
            let response = ResponseTemplate::new(200)
                .set_body_raw(body, meta.content_type.as_deref().unwrap());
            if let Some(request_body) = &meta.request_body {
                let response = if api_up {
                    response
                } else {
                    ResponseTemplate::new(503)
                };
                let expected: serde_json::Value = serde_json::from_str(request_body).unwrap();
                Mock::given(method("POST"))
                    .and(path("/api"))
                    .and(header("content-type", "application/json; charset=utf-8"))
                    .and(body_json(expected))
                    .respond_with(response)
                    .mount(server)
                    .await;
            } else {
                let relative = meta.url.strip_prefix(REAL_REPORTS).unwrap();
                let (report_path, query) = relative.split_once('?').unwrap_or((relative, ""));
                let mut mock = Mock::given(method("GET")).and(path(format!("/ccadb{report_path}")));
                if let Some((key, value)) = query.split_once('=') {
                    mock = mock.and(query_param(key, value));
                }
                mock.respond_with(response).mount(server).await;
            }
        }
    }
}

fn options(
    server: &MockServer,
    raw_dir: &Path,
    api: ApiMode,
    records: RecordsMode,
) -> FetchOptions {
    FetchOptions {
        raw_dir: raw_dir.to_owned(),
        api,
        records,
        clean: false,
        endpoints: Endpoints {
            reports: format!("{}/ccadb", server.uri()),
            api: format!("{}/api", server.uri()),
        },
        http: fast_config(),
    }
}

#[tokio::test]
async fn fetches_every_source_including_api_pages() {
    let server = MockServer::start().await;
    serve_fixtures(&server, true).await;
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("raw");

    let summary = fetch(&options(&server, &raw, ApiMode::Daily, RecordsMode::Auto))
        .await
        .unwrap();
    assert_eq!(summary.api, ApiOutcome::Succeeded);

    let fixture = fixture_raw();
    for source in [
        "v5",
        "api",
        "pem",
        "trust-bits",
        "root-store",
        "inclusion-requests",
    ] {
        let mut names: Vec<_> = fs::read_dir(fixture.join(source))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| !n.ends_with(".meta.json"))
            .collect();
        names.sort();
        for name in names {
            assert_eq!(
                fs::read(raw.join(source).join(&name)).unwrap(),
                fs::read(fixture.join(source).join(&name)).unwrap(),
                "{source}/{name}"
            );
        }
    }
    let api_page: ResponseMeta =
        serde_json::from_slice(&fs::read(raw.join("api/2010s-page-002.json.meta.json")).unwrap())
            .unwrap();
    assert_eq!(api_page.method, "POST");
    assert!(api_page.url.ends_with("/api"));
    assert_ne!(api_page.url, REAL_API);

    let out = dir.path().join("out");
    let report = ccadb_distill::build::build(&raw, &out, None).unwrap();
    assert_eq!(report.stats.rows, 13);
}

#[tokio::test]
async fn api_failure_falls_back_to_v5() {
    let server = MockServer::start().await;
    serve_fixtures(&server, false).await;
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("raw");
    let summary = fetch(&options(&server, &raw, ApiMode::Daily, RecordsMode::Auto))
        .await
        .unwrap();
    assert!(
        matches!(summary.api, ApiOutcome::Failed { .. }),
        "{:?}",
        summary.api
    );
    let report = ccadb_distill::build::build(&raw, &dir.path().join("out"), None).unwrap();
    assert_eq!(report.stats.rows, 12);
}

#[tokio::test]
async fn api_failure_is_fatal_when_api_records_are_required() {
    let server = MockServer::start().await;
    serve_fixtures(&server, false).await;
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("raw");
    let error = fetch(&options(&server, &raw, ApiMode::Daily, RecordsMode::Api))
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("--records api"), "{error:#}");
}

#[tokio::test]
async fn api_off_makes_no_posts() {
    let server = MockServer::start().await;
    serve_fixtures(&server, true).await;
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("raw");
    let summary = fetch(&options(&server, &raw, ApiMode::Off, RecordsMode::Auto))
        .await
        .unwrap();
    assert_eq!(summary.api, ApiOutcome::NotScheduled);
    let posts = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.method.as_str() == "POST")
        .count();
    assert_eq!(posts, 0);
}

#[tokio::test]
async fn refuses_to_reuse_a_non_empty_raw_dir() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("stale"), "x").unwrap();
    let error = fetch(&options(
        &server,
        dir.path(),
        ApiMode::Off,
        RecordsMode::Auto,
    ))
    .await
    .unwrap_err();
    assert!(error.to_string().contains("--clean"), "{error}");
    assert!(dir.path().join("stale").exists());
}
