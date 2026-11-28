//! Local web panel: three static files built into the binary and served from the API address.
//!
//! The panel loads nothing from other origins; a strict Content-Security-Policy enforces it.
//! The pages are public because a browser cannot attach a bearer token to a navigation, but
//! every API call the page makes still needs the token when one is configured. These routes
//! are merged after the API layers, so they carry their own `Host` check (DNS rebinding).

use axum::extract::Request;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

const INDEX: &str = include_str!("../ui/index.html");
const SCRIPT: &str = include_str!("../ui/app.js");
const STYLE: &str = include_str!("../ui/app.css");

/// Everything comes from this server; no inline script or style is allowed.
const POLICY: &str = concat!(
    "default-src 'none'; ",
    "script-src 'self'; ",
    "style-src 'self'; ",
    "connect-src 'self'; ",
    "base-uri 'none'; ",
    "form-action 'none'; ",
    "frame-ancestors 'none'"
);

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (CONTENT_TYPE, content_type),
            (CACHE_CONTROL, "no-store"),
            (CONTENT_SECURITY_POLICY, POLICY),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (REFERRER_POLICY, "no-referrer"),
        ],
        body,
    )
        .into_response()
}

async fn index() -> Response {
    asset("text/html; charset=utf-8", INDEX)
}

async fn script() -> Response {
    asset("text/javascript; charset=utf-8", SCRIPT)
}

async fn style() -> Response {
    asset("text/css; charset=utf-8", STYLE)
}

async fn home() -> Redirect {
    Redirect::to("/ui")
}

/// Same rules as the API guard: the name part of `Host` must be a loopback name.
fn is_loopback_host(authority: &str) -> bool {
    let name = if authority.starts_with('[') {
        authority
            .find(']')
            .map_or(authority, |end| &authority[..=end])
    } else {
        match authority.rsplit_once(':') {
            Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) => name,
            _ => authority,
        }
    };
    name == "127.0.0.1" || name == "[::1]" || name.eq_ignore_ascii_case("localhost")
}

async fn guard_host(request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok());
    let allowed = match host {
        Some(host) => is_loopback_host(host),
        None => true,
    };
    if !allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "the Host header is not a loopback address"})),
        )
            .into_response();
    }
    next.run(request).await
}

/// Adds `/ui`, `/ui/app.js`, `/ui/app.css` and a redirect from `/` to the API router.
pub fn with_panel(app: Router) -> Router {
    let panel = Router::new()
        .route("/", get(home))
        .route("/ui", get(index))
        .route("/ui/app.js", get(script))
        .route("/ui/app.css", get(style))
        .layer(middleware::from_fn(guard_host));
    app.merge(panel)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use axum::body::{to_bytes, Body};
    use tokio::sync::Mutex;
    use tower::ServiceExt;

    use crate::api;
    use crate::supervisor::{Orchestrator, RunOptions};

    const LOCAL: &str = "127.0.0.1:8787";
    const TOKEN: &str = "0123456789abcdef";

    fn app(token: Option<&str>) -> Router {
        let orchestrator = Orchestrator::start(Vec::new(), RunOptions::default());
        let shared = Arc::new(Mutex::new(orchestrator));
        let routes = api::router_with_token(shared, token.map(str::to_string));
        with_panel(routes)
    }

    async fn fetch(app: Router, method: &str, uri: &str, host: &str) -> Response {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", host)
            .body(Body::empty())
            .unwrap();
        app.oneshot(request).await.unwrap()
    }

    async fn text_of(response: Response) -> String {
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn the_page_is_served_with_a_strict_policy() {
        let response = fetch(app(None), "GET", "/ui", LOCAL).await;
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        let content_type = headers[CONTENT_TYPE].to_str().unwrap();
        assert!(content_type.starts_with("text/html"));
        let policy = headers[CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(policy.contains("script-src 'self'"));
        assert!(!policy.contains("unsafe-inline"));
        assert_eq!(headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
        let text = text_of(response).await;
        assert!(text.contains("AVScan"));
    }

    #[tokio::test]
    async fn script_and_style_have_their_own_content_types() {
        let script = fetch(app(None), "GET", "/ui/app.js", LOCAL).await;
        assert_eq!(script.status(), StatusCode::OK);
        let kind = script.headers()[CONTENT_TYPE].to_str().unwrap();
        assert!(kind.starts_with("text/javascript"));
        let style = fetch(app(None), "GET", "/ui/app.css", LOCAL).await;
        assert_eq!(style.status(), StatusCode::OK);
        let kind = style.headers()[CONTENT_TYPE].to_str().unwrap();
        assert!(kind.starts_with("text/css"));
    }

    #[tokio::test]
    async fn the_root_redirects_to_the_panel() {
        let response = fetch(app(None), "GET", "/", LOCAL).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()["location"], "/ui");
    }

    #[tokio::test]
    async fn only_the_page_is_public_when_a_token_is_set() {
        let guarded = app(Some(TOKEN));
        let page = fetch(guarded.clone(), "GET", "/ui", LOCAL).await;
        assert_eq!(page.status(), StatusCode::OK);
        let api = fetch(guarded, "GET", "/modules", LOCAL).await;
        assert_eq!(api.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn foreign_hosts_cannot_load_the_panel() {
        for host in ["evil.example", "127.0.0.1.evil.example", "10.0.0.5:8787"] {
            for uri in ["/ui", "/ui/app.js", "/ui/app.css", "/"] {
                let response = fetch(app(None), "GET", uri, host).await;
                assert_eq!(response.status(), StatusCode::FORBIDDEN, "{host} {uri}");
            }
        }
    }

    #[tokio::test]
    async fn the_panel_is_read_only() {
        let response = fetch(app(None), "POST", "/ui", LOCAL).await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[test]
    fn the_panel_names_no_external_address() {
        for (name, text) in [("html", INDEX), ("script", SCRIPT), ("style", STYLE)] {
            assert!(!text.contains("http://"), "{name} names a URL");
            assert!(!text.contains("https://"), "{name} names a URL");
        }
    }

    #[test]
    fn the_script_never_builds_markup_from_data() {
        assert!(!SCRIPT.contains("innerHTML"));
        assert!(!SCRIPT.contains("outerHTML"));
        assert!(!SCRIPT.contains("insertAdjacentHTML"));
        assert!(!SCRIPT.contains("document.write"));
        assert!(!SCRIPT.contains("eval("));
    }

    #[test]
    fn the_token_is_never_persisted() {
        assert!(!SCRIPT.contains("localStorage"));
        assert!(!SCRIPT.contains("sessionStorage"));
        assert!(!SCRIPT.contains("document.cookie"));
    }

    #[test]
    fn loopback_names_are_recognised() {
        assert!(is_loopback_host("127.0.0.1:8787"));
        assert!(is_loopback_host("LOCALHOST"));
        assert!(is_loopback_host("[::1]:8787"));
        assert!(!is_loopback_host("localhost.evil.example"));
        assert!(!is_loopback_host("[::2]:1"));
    }
}
