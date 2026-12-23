// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Serves requests through a dropshot server that logs to tracing and checks that every request
//! reports its completion, including requests that never reach a handler.

#![cfg(feature = "slog")]

use dropshot::{
    ApiDescription, ConfigDropshot, HttpError, HttpResponseOk, RequestContext, ServerBuilder,
    TypedBody, endpoint,
};
use schemars::JsonSchema;
use serde::Deserialize;
use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};
use v_api_telemetry::slog::{QueryRedaction, TracingDrain};

/// The output of the tracing subscriber.
#[derive(Clone, Default)]
struct Output(Arc<Mutex<Vec<u8>>>);

impl Output {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).expect("The tracing output is not UTF-8")
    }

    fn completions(&self) -> Vec<String> {
        self.text()
            .lines()
            .filter(|line| line.contains("request completed"))
            .map(str::to_string)
            .collect()
    }
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Deserialize, JsonSchema)]
struct Greeting {
    #[allow(dead_code)]
    name: String,
}

#[endpoint {
    method = POST,
    path = "/greet",
}]
async fn greet(
    _rqctx: RequestContext<()>,
    _body: TypedBody<Greeting>,
) -> Result<HttpResponseOk<()>, HttpError> {
    Ok(HttpResponseOk(()))
}

/// A value sent in the query of every request that must never appear in the logs.
const SECRET: &str = "query-secret-marker";

#[tokio::test]
async fn test_every_request_reports_completion() {
    let output = Output::default();
    let writer = output.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let mut api = ApiDescription::new();
    api.register(greet)
        .expect("Failed to register the greet endpoint");
    let logger = TracingDrain::default()
        .with_redaction(QueryRedaction::new(["name"]))
        .logger();
    let server = ServerBuilder::new(api, (), logger)
        .config(ConfigDropshot {
            bind_address: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        })
        .start()
        .expect("Failed to start the server");
    let base = format!("http://{}", server.local_addr());
    let client = reqwest::Client::new();

    let success = client
        .post(format!("{base}/greet?code={SECRET}&page=2"))
        .json(&serde_json::json!({ "name": "v-api" }))
        .send()
        .await
        .expect("Failed to send a valid greeting");
    let request_id = success
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("The response has no request id")
        .to_string();
    assert_eq!(success.status().as_u16(), 200);

    let rejected = client
        .post(format!("{base}/greet?code={SECRET}&page=2"))
        .header("content-type", "application/json")
        .body("{")
        .send()
        .await
        .expect("Failed to send a malformed greeting");
    assert_eq!(rejected.status().as_u16(), 400);

    let missing = client
        .get(format!(
            "{base}/missing?c%6Fde={SECRET}&name={SECRET}&page=2"
        ))
        .send()
        .await
        .expect("Failed to request a missing route");
    assert_eq!(missing.status().as_u16(), 404);

    server.close().await.expect("Failed to stop the server");

    let completions = output.completions();
    assert_eq!(completions.len(), 3, "{completions:#?}");
    assert!(completions[0].contains(&format!("request_id=\"{request_id}\"")));
    assert!(completions[0].contains("http.response.status_code=200"));
    assert!(completions[0].contains("latency_us="));
    assert!(completions[1].contains("http.response.status_code=400"));
    assert!(completions[1].contains("error_message_internal="));
    assert!(completions[0].contains("uri=\"/greet?code=redacted&page=2\""));
    assert!(completions[1].contains("uri=\"/greet?code=redacted&page=2\""));
    assert!(completions[2].contains("uri=\"/missing?c%6Fde=redacted&name=redacted&page=2\""));
    assert!(!output.text().contains(SECRET));
    assert!(completions[2].contains("http.response.status_code=404"));
    assert!(completions[2].contains("http.request.method=\"GET\""));
}
