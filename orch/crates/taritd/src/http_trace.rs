//! Keep request span fields bounded. Raw URIs can include PTY tokens in the
//! query, and unmatched paths and custom methods are entirely client-controlled.
use axum::{extract::MatchedPath, http::Request};

pub(super) fn request_span<B>(request: &Request<B>) -> tracing::Span {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str);
    let method = match request.method().as_str() {
        m @ ("GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "CONNECT"
        | "TRACE") => m,
        _ => "OTHER",
    };
    tracing::debug_span!(target: "tower_http::trace", "request", method, route)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, routing::get, Router};
    use std::{io::Read, os::unix::net::UnixStream, sync::Arc};
    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;

    #[test]
    fn log_format_http_spans_use_templates_and_exclude_request_inputs() {
        let (mut reader, writer) = UnixStream::pair().unwrap();
        let dispatch = crate::log_dispatch(true, "tower_http=debug".into(), Arc::new(writer));
        tracing::dispatcher::with_default(&dispatch, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            rt.block_on(async {
                let app = Router::new()
                    .route("/vms/{id}/pty", get(|| async {}))
                    .fallback(|| async {})
                    .layer(TraceLayer::new_for_http().make_span_with(request_span));
                for (method, uri) in [
                    ("GET", "/vms/private-id/pty?token=private-query"),
                    ("PRIVATE-METHOD", "/private-path?token=private-query"),
                ] {
                    let request = Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("host", "private-host.example")
                        .header("authorization", "Bearer private-header")
                        .body(Body::empty())
                        .unwrap();
                    assert!(app
                        .clone()
                        .oneshot(request)
                        .await
                        .unwrap()
                        .status()
                        .is_success());
                }
            });
        });
        drop(dispatch);
        let mut output = String::new();
        reader.read_to_string(&mut output).unwrap();
        for private in [
            "private-id",
            "private-query",
            "private-path",
            "private-host",
            "private-header",
            "PRIVATE-METHOD",
        ] {
            assert!(!output.contains(private));
        }
        let records: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        for (method, route) in [("GET", "/vms/{id}/pty"), ("OTHER", "unmatched")] {
            assert!(
                records
                    .iter()
                    .any(|r| r["span"]["method"] == method && r["span"]["route"] == route),
                "{records:?}"
            );
        }
    }
}
