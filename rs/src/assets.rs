//! Files below `static/`: the built interface. A `.br` or `.gz` copy made at build time is sent when the browser accepts it and
//! it is not older than the file; names with a content hash are cached for good, the rest is revalidated by ETag.

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Response, StatusCode};
use std::path::Path;
use std::time::UNIX_EPOCH;

fn plain(status: StatusCode) -> Response<Body> {
    Response::builder().status(status).body(Body::empty()).expect("static response")
}

fn stamp(meta: &std::fs::Metadata) -> u128 {
    meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos())
}

/// `path` is the request path and starts with `/static/`.
pub async fn serve(base: &Path, path: &str, headers: &HeaderMap) -> Response<Body> {
    if path.split('/').any(|p| p == "..") || path.contains('\0') {
        return plain(StatusCode::NOT_FOUND);
    }
    let full = base.join(path.trim_start_matches('/'));
    let meta = match tokio::fs::metadata(&full).await {
        Ok(m) if m.is_file() => m,
        _ => return plain(StatusCode::NOT_FOUND),
    };
    let mut file = full.clone();
    let mut packed = None;
    let accepts = headers.get(header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or("");
    for (name, ext) in [("br", "br"), ("gzip", "gz")] {
        if !accepts.split(',').any(|a| a.split(';').next().is_some_and(|a| a.trim() == name)) {
            continue;
        }
        let copy = full.with_file_name(format!("{}.{ext}", full.file_name().unwrap_or_default().to_string_lossy()));
        if tokio::fs::metadata(&copy).await.is_ok_and(|m| stamp(&m) >= stamp(&meta)) {
            file = copy;
            packed = Some(name);
            break;
        }
    }
    let etag = format!("\"{:x}-{:x}{}\"", stamp(&meta), meta.len(), packed.map(|p| format!("-{p}")).unwrap_or_default());
    let cache = if path.starts_with("/static/dist/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let mut out = Response::builder()
        .header(header::ETAG, &etag)
        .header(header::CACHE_CONTROL, cache)
        .header(header::VARY, "Accept-Encoding");
    if headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()).is_some_and(|v| v.split(',').any(|t| t.trim() == etag)) {
        return out.status(StatusCode::NOT_MODIFIED).body(Body::empty()).expect("static response");
    }
    let data = match tokio::fs::read(&file).await {
        Ok(d) => d,
        Err(_) => return plain(StatusCode::NOT_FOUND),
    };
    let mime = mime_guess::from_path(&full).first_raw().unwrap_or("application/octet-stream");
    let mime = if mime.starts_with("text/") || mime == "application/javascript" || mime == "application/json" {
        format!("{mime}; charset=utf-8")
    } else {
        mime.to_string()
    };
    out = out.header(header::CONTENT_TYPE, HeaderValue::from_str(&mime).expect("mime"));
    if let Some(p) = packed {
        out = out.header(header::CONTENT_ENCODING, p);
    }
    out.body(Body::from(data)).expect("static response")
}
