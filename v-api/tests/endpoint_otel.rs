// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Serves endpoints defined with `v_api::endpoint` and checks the spans that they export to
//! OpenTelemetry.

#![cfg(feature = "otel")]

use dropshot::{
    ApiDescription, ConfigDropshot, ConfigLogging, ConfigLoggingLevel, HttpError, HttpResponseOk,
    RequestContext, ServerBuilder,
};
use opentelemetry::{
    Array, Value,
    trace::{SpanKind, Status, TracerProvider},
};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
use tracing_subscriber::prelude::*;

const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT_SPAN_ID: &str = "00f067aa0ba902b7";

#[v_api::endpoint {
    method = GET,
    path = "/traced",
}]
async fn traced(rqctx: RequestContext<()>) -> Result<HttpResponseOk<String>, HttpError> {
    Ok(HttpResponseOk(rqctx.request_id.clone()))
}

#[v_api::endpoint {
    method = GET,
    path = "/failed",
}]
async fn failed(_rqctx: RequestContext<()>) -> Result<HttpResponseOk<()>, HttpError> {
    Err(HttpError::for_internal_error("failure".to_string()))
}

fn attribute(span: &SpanData, key: &str) -> Option<Value> {
    span.attributes
        .iter()
        .find(|attribute| attribute.key.as_str() == key)
        .map(|attribute| attribute.value.clone())
}

fn exported_span(exporter: &InMemorySpanExporter, name: &str) -> SpanData {
    exporter
        .get_finished_spans()
        .expect("Failed to read the exported spans")
        .into_iter()
        .find(|span| span.name == name)
        .unwrap_or_else(|| panic!("No span named {name} was exported"))
}

#[tokio::test]
async fn test_endpoint_spans_join_the_remote_trace() {
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("test")))
        .init();

    let mut api = ApiDescription::new();
    api.register(traced)
        .expect("Failed to register the traced endpoint");
    api.register(failed)
        .expect("Failed to register the failed endpoint");

    let log = ConfigLogging::StderrTerminal {
        level: ConfigLoggingLevel::Error,
    }
    .to_logger("endpoint-otel")
    .expect("Failed to create a logger");
    let server = ServerBuilder::new(api, (), log)
        .config(ConfigDropshot {
            bind_address: "127.0.0.1:0".parse().unwrap(),
            log_headers: vec!["X-Forwarded-For".to_string()],
            ..Default::default()
        })
        .start()
        .expect("Failed to start the server");
    let local_addr = server.local_addr();
    let base = format!("http://{local_addr}");
    let client = reqwest::Client::new();

    let request_id = client
        .get(format!("{base}/traced"))
        .header("traceparent", format!("00-{TRACE_ID}-{PARENT_SPAN_ID}-01"))
        .header("x-forwarded-for", "203.0.113.7")
        .send()
        .await
        .expect("Failed to call the traced endpoint")
        .json::<String>()
        .await
        .expect("Failed to read the request id");
    let status = client
        .get(format!("{base}/failed"))
        .send()
        .await
        .expect("Failed to call the failed endpoint")
        .status();
    assert_eq!(status.as_u16(), 500);

    let span = exported_span(&exporter, "GET /traced");
    assert_eq!(span.span_kind, SpanKind::Server);
    assert_eq!(span.span_context.trace_id().to_string(), TRACE_ID);
    assert_eq!(span.parent_span_id.to_string(), PARENT_SPAN_ID);
    assert!(span.parent_span_is_remote);
    assert_eq!(attribute(&span, "http.route"), Some("/traced".into()));
    assert_eq!(attribute(&span, "request_id"), Some(request_id.into()));
    assert_eq!(
        attribute(&span, "http.response.status_code"),
        Some(200i64.into())
    );
    assert!(matches!(span.status, Status::Unset));
    assert_eq!(attribute(&span, "client.address"), Some("127.0.0.1".into()));
    assert!(matches!(
        attribute(&span, "client.port"),
        Some(Value::I64(port)) if port > 0
    ));
    assert_eq!(
        attribute(&span, "network.local.address"),
        Some(local_addr.ip().to_string().into())
    );
    assert_eq!(
        attribute(&span, "network.local.port"),
        Some(i64::from(local_addr.port()).into())
    );
    assert_eq!(
        attribute(&span, "http.request.header.x-forwarded-for"),
        Some(Value::Array(Array::String(vec!["203.0.113.7".into()])))
    );

    let span = exported_span(&exporter, "GET /failed");
    assert_ne!(span.span_context.trace_id().to_string(), TRACE_ID);
    assert_eq!(
        attribute(&span, "http.response.status_code"),
        Some(500i64.into())
    );
    assert!(matches!(span.status, Status::Error { .. }));

    server.close().await.expect("Failed to stop the server");
}
