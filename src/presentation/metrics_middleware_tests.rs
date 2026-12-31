// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 100monkeys.ai
//! The labels of the gateway's request metrics (aegis-architecture ITEM-334).

use super::{http_metrics_middleware, GrpcMetricsLayer};
use axum::body::Body;
use axum::http::{HeaderValue, Request, Response};
use axum::routing::get;
use axum::{middleware, Router};
use metrics_exporter_prometheus::PrometheusBuilder;
use std::collections::BTreeMap;
use tower::{service_fn, Layer, ServiceExt};

/// The value of the sample `name` whose label set is exactly `labels`.
fn sample(scrape: &str, name: &str, labels: &[(&str, &str)]) -> Option<f64> {
    let want: BTreeMap<&str, &str> = labels.iter().copied().collect();
    scrape.lines().find_map(|line| {
        let rest = line.strip_prefix(name)?.strip_prefix('{')?;
        let (set, value) = rest.split_once("} ")?;
        let got: BTreeMap<&str, &str> = set
            .split(',')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, v)| (k, v.trim_matches('"')))
            .collect();
        (got == want).then(|| value.trim().parse().ok())?
    })
}

/// The scrape that `requests` leave behind, sent through a router with the
/// HTTP metrics layer. The recorder is local to the test's thread.
async fn http_scrape_after(requests: &[(&str, &str)]) -> String {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _local = metrics::set_default_local_recorder(&recorder);
    let app = Router::new()
        .route("/v1/specs/{id}", get(|| async { "ok" }))
        .layer(middleware::from_fn(http_metrics_middleware));
    for (method, uri) in requests {
        let request = Request::builder()
            .method(*method)
            .uri(*uri)
            .body(Body::empty())
            .unwrap();
        app.clone().oneshot(request).await.unwrap();
    }
    handle.render()
}

/// A method the gateway serves, as the gRPC layer sees its path.
const SERVED: &str = "/aegis.seal_gateway.v1.GatewayInvocationService/InvokeTool";

/// The scrape that calls to `paths` leave behind, sent through the gRPC
/// metrics layer over a service that answers as tonic does: the served method
/// with its status in the trailers, any other path with `grpc-status: 12`
/// (UNIMPLEMENTED) in the headers.
async fn grpc_scrape_after(paths: &[&str]) -> String {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _local = metrics::set_default_local_recorder(&recorder);
    let inner = service_fn(|request: Request<()>| async move {
        let mut response = Response::new(());
        if request.uri().path() != SERVED {
            response
                .headers_mut()
                .insert("grpc-status", HeaderValue::from_static("12"));
        }
        Ok::<_, std::convert::Infallible>(response)
    });
    let service = GrpcMetricsLayer.layer(inner);
    for path in paths {
        let request = Request::builder().uri(*path).body(()).unwrap();
        service.clone().oneshot(request).await.unwrap();
    }
    handle.render()
}

#[tokio::test]
async fn an_extension_method_is_labelled_other() {
    let scrape = http_scrape_after(&[("PURGE", "/v1/specs/1"), ("BREW", "/v1/specs/2")]).await;
    let labels = [
        ("method", "OTHER"),
        ("path_template", "/v1/specs/{id}"),
        ("status_code", "405"),
    ];
    let counted = sample(&scrape, "aegis_seal_http_requests_total", &labels);
    assert_eq!(counted, Some(2.0), "{scrape}");
    assert!(!scrape.contains("PURGE"), "{scrape}");
}

#[tokio::test]
async fn a_standard_method_keeps_its_name_and_route_template() {
    let scrape = http_scrape_after(&[("GET", "/v1/specs/0b1e-raw-id")]).await;
    let labels = [
        ("method", "GET"),
        ("path_template", "/v1/specs/{id}"),
        ("status_code", "200"),
    ];
    let counted = sample(&scrape, "aegis_seal_http_requests_total", &labels);
    assert_eq!(counted, Some(1.0), "{scrape}");
    assert!(!scrape.contains("0b1e-raw-id"), "{scrape}");
}

/// Every call to a path no service serves is one series; a served method
/// keeps its name.
#[tokio::test]
async fn unserved_grpc_paths_share_one_series() {
    let scrape = grpc_scrape_after(&["/some.Other/A1", "/unserved", SERVED]).await;
    let unserved = [("method", "unimplemented"), ("code", "12")];
    let counted = sample(&scrape, "aegis_seal_grpc_requests_total", &unserved);
    assert_eq!(counted, Some(2.0), "{scrape}");
    assert!(!scrape.contains("some.Other"), "{scrape}");

    let method = "aegis.seal_gateway.v1.GatewayInvocationService.InvokeTool";
    let served = [("method", method), ("code", "0")];
    let counted = sample(&scrape, "aegis_seal_grpc_requests_total", &served);
    assert_eq!(counted, Some(1.0), "{scrape}");
}
