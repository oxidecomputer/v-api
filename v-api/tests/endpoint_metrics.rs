// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Serves endpoints defined with `v_api::endpoint` and checks the request durations that they
//! report to Prometheus.

#![cfg(feature = "metrics")]

use dropshot::{
    ApiDescription, ConfigDropshot, ConfigLogging, ConfigLoggingLevel, HttpError, HttpResponseOk,
    RequestContext, ServerBuilder,
};
use v_api_telemetry::prometheus::{VApiPrometheus, render};

#[v_api::endpoint {
    method = GET,
    path = "/measured",
}]
async fn measured(_rqctx: RequestContext<()>) -> Result<HttpResponseOk<()>, HttpError> {
    Ok(HttpResponseOk(()))
}

#[v_api::endpoint {
    method = GET,
    path = "/failed",
}]
async fn failed(_rqctx: RequestContext<()>) -> Result<HttpResponseOk<()>, HttpError> {
    Err(HttpError::for_internal_error("failure".to_string()))
}

#[tokio::test]
async fn test_endpoints_record_request_durations() {
    VApiPrometheus::new("endpoint-metrics")
        .install_handler()
        .expect("Failed to install the metrics recorder");

    let mut api = ApiDescription::new();
    api.register(measured)
        .expect("Failed to register the measured endpoint");
    api.register(failed)
        .expect("Failed to register the failed endpoint");

    let log = ConfigLogging::StderrTerminal {
        level: ConfigLoggingLevel::Error,
    }
    .to_logger("endpoint-metrics")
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

    for (path, status) in [("measured", 200), ("failed", 500)] {
        let response = client
            .get(format!("{base}/{path}"))
            .send()
            .await
            .unwrap_or_else(|err| panic!("Failed to call the {path} endpoint: {err}"));
        assert_eq!(response.status().as_u16(), status);
    }

    server.close().await.expect("Failed to stop the server");

    // Histograms are exported with buckets so that durations can be aggregated across instances.
    let exposition = render().expect("Failed to render the metrics");
    for expected in [
        r#"http_server_request_duration_seconds_bucket{service="endpoint-metrics",method="GET",route="/measured",status="200",le="0.005"} 1"#,
        r#"http_server_request_duration_seconds_count{service="endpoint-metrics",method="GET",route="/failed",status="500"} 1"#,
    ] {
        assert!(
            exposition.contains(expected),
            "The exposition is missing {expected}: {exposition}"
        );
    }
}
