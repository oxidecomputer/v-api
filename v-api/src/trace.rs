// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use dropshot::{HttpResponse, HttpResponseError, RequestContext, ServerContext};
use http::StatusCode;
use std::future::Future;
use tracing::{Instrument, Span, field::Empty};

/// The telemetry of a single request to an endpoint
pub struct RequestTrace {
    span: Span,
    #[cfg(feature = "metrics")]
    meta: RequestMetadata,
    #[cfg(feature = "metrics")]
    duration: RequestDuration,
}

/// Request metadata needed for advanced tracking
#[cfg(feature = "metrics")]
struct RequestMetadata {
    method: http::Method,
    route: &'static str,
}

/// Start time of a request duration measurement
#[cfg(feature = "metrics")]
struct RequestDuration {
    start: std::time::Instant,
}

impl RequestTrace {
    /// Start tracing a request to the route
    pub fn new<C>(rqctx: &RequestContext<C>, route: &'static str) -> Self
    where
        C: ServerContext,
    {
        let method = rqctx.request.method();
        let client = rqctx.request.remote_addr();
        let local = rqctx.server.local_addr;
        let span = tracing::info_span!(
            "request",
            otel.name = %format_args!("{method} {route}"),
            otel.kind = "server",
            otel.status_code = Empty,
            http.request.method = %method,
            http.route = route,
            http.response.status_code = Empty,
            url.path = rqctx.request.uri().path(),
            client.address = %client.ip(),
            client.port = i64::from(client.port()),
            network.local.address = %local.ip(),
            network.local.port = i64::from(local.port()),
            request_id = %rqctx.request_id,
            operation_id = %rqctx.endpoint.operation_id,
        );

        #[cfg(feature = "otel")]
        v_api_telemetry::opentelemetry::record_request_headers(
            &span,
            rqctx.request.headers(),
            &rqctx.server.config.log_headers,
        );

        #[cfg(feature = "otel")]
        if let Err(err) =
            v_api_telemetry::opentelemetry::set_remote_parent(&span, rqctx.request.headers())
        {
            tracing::debug!(
                ?err,
                "Failed to attach the request span to the remote trace"
            );
        }

        Self {
            span,
            #[cfg(feature = "metrics")]
            meta: RequestMetadata {
                method: method.clone(),
                route,
            },
            #[cfg(feature = "metrics")]
            duration: RequestDuration {
                start: std::time::Instant::now(),
            },
        }
    }

    /// Run an endpoint handler inside the request span
    pub async fn run<T, E, F>(self, handler: F) -> Result<T, E>
    where
        F: Future<Output = Result<T, E>>,
        T: HttpResponse,
        E: HttpResponseError,
    {
        let result = handler.instrument(self.span.clone()).await;
        let status = match &result {
            Ok(response) => response.status_code(),
            Err(err) => err.status_code().as_status(),
        };
        self.finish(status);

        result
    }

    fn finish(self, status: StatusCode) {
        self.span
            .record("http.response.status_code", i64::from(status.as_u16()));

        // Only server errors mark a server span as failed. Client errors are
        // expected outcomes.
        if status.is_server_error() {
            self.span.record("otel.status_code", "ERROR");
        }

        #[cfg(feature = "metrics")]
        v_api_telemetry::prometheus::record_request_duration(
            self.meta.method.as_str(),
            self.meta.route,
            status.as_u16(),
            self.duration.start.elapsed(),
        );
    }
}
