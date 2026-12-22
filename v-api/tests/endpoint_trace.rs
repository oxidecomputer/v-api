// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Serves endpoints defined with `v_api::endpoint` and checks the request spans that they record.

use dropshot::{
    ApiDescription, ConfigDropshot, ConfigLogging, ConfigLoggingLevel, HttpError, HttpResponseOk,
    RequestContext, ServerBuilder,
};
use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex},
};
use tracing::{
    Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};
use tracing_subscriber::{Layer, layer::Context, prelude::*, registry::LookupSpan};

/// The fields of a span, rendered as text.
#[derive(Clone, Debug, Default)]
struct Fields(BTreeMap<String, String>);

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_string(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0
            .insert(field.name().to_string(), format!("{value:?}"));
    }
}

/// A layer that keeps the fields of every closed span.
#[derive(Clone, Default)]
struct ClosedSpans(Arc<Mutex<Vec<Fields>>>);

impl ClosedSpans {
    fn named(&self, name: &str) -> Fields {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find(|fields| fields.0.get("otel.name").map(String::as_str) == Some(name))
            .cloned()
            .unwrap_or_else(|| panic!("No span named {name} was closed"))
    }
}

impl<S> Layer<S> for ClosedSpans
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut fields = Fields::default();
        attrs.record(&mut fields);
        if let Some(span) = ctx.span(id) {
            span.extensions_mut().insert(fields);
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id)
            && let Some(fields) = span.extensions_mut().get_mut::<Fields>()
        {
            values.record(fields);
        }
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        if let Some(fields) = ctx
            .span(&id)
            .and_then(|span| span.extensions().get::<Fields>().cloned())
        {
            self.0.lock().unwrap().push(fields);
        }
    }
}

#[v_api::endpoint {
    method = GET,
    path = "/traced",
}]
async fn traced(rqctx: RequestContext<()>) -> Result<HttpResponseOk<String>, HttpError> {
    Ok(HttpResponseOk(rqctx.request_id.clone()))
}

#[v_api::endpoint {
    method = GET,
    path = "/rejected",
}]
async fn rejected(_rqctx: RequestContext<()>) -> Result<HttpResponseOk<()>, HttpError> {
    Err(HttpError::for_bad_request(None, "rejected".to_string()))
}

#[v_api::endpoint {
    method = GET,
    path = "/failed",
}]
async fn failed(_rqctx: RequestContext<()>) -> Result<HttpResponseOk<()>, HttpError> {
    Err(HttpError::for_internal_error("failure".to_string()))
}

#[tokio::test]
async fn test_endpoints_record_request_spans() {
    let spans = ClosedSpans::default();
    tracing_subscriber::registry().with(spans.clone()).init();

    let mut api = ApiDescription::new();
    api.register(traced)
        .expect("Failed to register the traced endpoint");
    api.register(rejected)
        .expect("Failed to register the rejected endpoint");
    api.register(failed)
        .expect("Failed to register the failed endpoint");

    let log = ConfigLogging::StderrTerminal {
        level: ConfigLoggingLevel::Error,
    }
    .to_logger("endpoint-trace")
    .expect("Failed to create a logger");
    let server = ServerBuilder::new(api, (), log)
        .config(ConfigDropshot {
            bind_address: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        })
        .start()
        .expect("Failed to start the server");
    let base = format!("http://{}", server.local_addr());
    let client = reqwest::Client::new();

    let request_id = client
        .get(format!("{base}/traced"))
        .send()
        .await
        .expect("Failed to call the traced endpoint")
        .json::<String>()
        .await
        .expect("Failed to read the request id");
    for (path, status) in [("rejected", 400), ("failed", 500)] {
        let response = client
            .get(format!("{base}/{path}"))
            .send()
            .await
            .unwrap_or_else(|err| panic!("Failed to call the {path} endpoint: {err}"));
        assert_eq!(response.status().as_u16(), status);
    }

    server.close().await.expect("Failed to stop the server");

    let span = spans.named("GET /traced");
    assert_eq!(span.0["otel.kind"], "server");
    assert_eq!(span.0["http.request.method"], "GET");
    assert_eq!(span.0["http.route"], "/traced");
    assert_eq!(span.0["url.path"], "/traced");
    assert_eq!(span.0["operation_id"], "traced");
    assert_eq!(span.0["request_id"], request_id);
    assert_eq!(span.0["http.response.status_code"], "200");
    assert!(!span.0.contains_key("otel.status_code"));

    // Client errors are expected outcomes, so only server errors mark the span as failed.
    let span = spans.named("GET /rejected");
    assert_eq!(span.0["http.response.status_code"], "400");
    assert!(!span.0.contains_key("otel.status_code"));

    let span = spans.named("GET /failed");
    assert_eq!(span.0["http.response.status_code"], "500");
    assert_eq!(span.0["otel.status_code"], "ERROR");
}
