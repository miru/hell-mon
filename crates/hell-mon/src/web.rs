//! 画面と、画面が使う読み取り専用の API (`/api/v1`) を配る HTTP サーバー。
//!
//! API は [`crate::query`] の薄い入口で、どれも GET だけ。データベースには書かない。
//! 画面のファイルは `web/dist` をバイナリに埋め込んで配る。

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures_util::stream::{self, Stream};
use hell_mon_core::ParserSet;
use serde::Serialize;
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::query::{
    attr_name, auto_bucket, Aggregate, Dim, Filter, Invalid, Metric, Queries, TimeRange,
};

#[derive(rust_embed::RustEmbed)]
#[folder = "../../web/dist"]
struct Assets;

#[derive(Clone)]
pub struct AppState {
    pub queries: Queries,
    pub parsers: Arc<ParserSet>,
    /// `Host` ヘッダーに来てよい名前 (アドレスそのものと localhost は常に通す)
    pub allowed_hosts: Arc<Vec<String>>,
}

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/summary", get(summary))
        .route("/aggregate", get(aggregate))
        .route("/events", get(events))
        .route("/events/{id}", get(event))
        .route("/entities/ip/{ip}", get(ip_profile))
        .route("/sources", get(sources))
        .route("/stream", get(stream))
        .fallback(|| async { ApiError::not_found("そのパスは無い") });
    Router::new()
        .nest("/api/v1", api)
        .fallback(asset)
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

pub async fn serve(listen: SocketAddr, state: AppState) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("http://{} で待ち受ける", listener.local_addr()?);
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

/// 知らない名前あての要求を断り、応答に安全のためのヘッダーを付ける。
///
/// 認証はまだ無い。悪意のあるページが自分のドメインをこのサーバーのアドレスに向け直して
/// (DNS リバインディング) ブラウザ越しにログを読むのを防ぐため、`Host` を確かめる。
async fn guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(host_name);
    let allowed = host.is_some_and(|h| {
        h == "localhost"
            || h.parse::<IpAddr>().is_ok()
            || state
                .allowed_hosts
                .iter()
                .any(|a| a.eq_ignore_ascii_case(h))
    });
    if !allowed {
        return ApiError(
            StatusCode::FORBIDDEN,
            "この名前では開けない。アドレスで開くか、設定の allowed_hosts に名前を足す".into(),
        )
        .into_response();
    }
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; \
             frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    res
}

/// `Host` ヘッダーからポートと IPv6 の角かっこを外す
fn host_name(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}

#[derive(Debug)]
struct ApiError(StatusCode, String);

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        ApiError(StatusCode::BAD_REQUEST, message.into())
    }

    fn not_found(message: impl Into<String>) -> Self {
        ApiError(StatusCode::NOT_FOUND, message.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({ "error": { "status": self.0.as_u16(), "message": self.1 } });
        (self.0, Json(body)).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        match e.downcast_ref::<Invalid>() {
            Some(invalid) => ApiError::bad_request(invalid.0.clone()),
            None => {
                // 中の失敗の詳しい内容は外に出さず、ログにだけ残す
                tracing::error!("{e:#}");
                ApiError(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "サーバーの中で失敗した".into(),
                )
            }
        }
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

/// クエリ文字列。読んだ項目を取り除いていき、最後に知らない項目が残っていれば誤りにする。
struct Params(HashMap<String, String>);

impl Params {
    fn take(&mut self, key: &str) -> Option<String> {
        self.0.remove(key).filter(|v| !v.is_empty())
    }

    fn take_int(&mut self, key: &str) -> Result<Option<i64>, ApiError> {
        self.take(key)
            .map(|v| {
                v.parse()
                    .map_err(|_| ApiError::bad_request(format!("{key} は整数にする")))
            })
            .transpose()
    }

    /// `from` と `to` (UNIX 時刻の秒)、または `range=24h` (今までの長さ。m / h / d)
    fn range(&mut self) -> Result<TimeRange, ApiError> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let range = match (self.take_int("from")?, self.take_int("to")?) {
            (Some(from), Some(to)) => TimeRange { from, to },
            (None, None) => {
                let text = self.take("range").unwrap_or_else(|| "24h".into());
                let span = parse_span(&text)
                    .ok_or_else(|| ApiError::bad_request("range は 30m、24h、7d のように書く"))?;
                // 今の 1 分が終わるところまで。区間の境目にそろえる
                let to = (now / 60 + 1) * 60;
                TimeRange {
                    from: to - span,
                    to,
                }
            }
            _ => return Err(ApiError::bad_request("from と to は両方指定する")),
        };
        if range.from < 0 || range.span() <= 0 || range.span() > 20 * 366 * 86400 {
            return Err(ApiError::bad_request("期間が正しくない"));
        }
        Ok(range)
    }

    fn filter(&mut self) -> Result<Filter, ApiError> {
        let mut filter = Filter {
            kind: self.take("kind"),
            action: self.take("action"),
            src_ip: self.take("src_ip"),
            dst_port: self.take_int("dst_port")?,
            proto: self.take("proto"),
            severity: self.take("severity"),
            dst_ip: self.take("dst_ip"),
            attrs: Vec::new(),
            q: self.take("q"),
        };
        let mut names: Vec<String> = self
            .0
            .keys()
            .filter(|k| k.starts_with("attr."))
            .cloned()
            .collect();
        names.sort();
        for key in names {
            let name = attr_name(&key["attr.".len()..])?.to_owned();
            if let Some(value) = self.take(&key) {
                filter.attrs.push((name, value));
            }
        }
        Ok(filter)
    }

    fn finish(self) -> Result<(), ApiError> {
        match self.0.keys().min() {
            Some(key) => Err(ApiError::bad_request(format!("知らない項目: {key}"))),
            None => Ok(()),
        }
    }
}

fn parse_span(text: &str) -> Option<i64> {
    let unit = match text.chars().last()? {
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => return None,
    };
    let n: i64 = text[..text.len() - 1].parse().ok()?;
    (1..=100_000).contains(&n).then_some(n * unit)
}

async fn summary(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<crate::query::Summary> {
    let mut params = Params(params);
    let range = params.range()?;
    let filter = params.filter()?;
    params.finish()?;
    Ok(Json(state.queries.summary(range, &filter).await?))
}

async fn aggregate(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<crate::query::AggregateResult> {
    let mut params = Params(params);
    let range = params.range()?;
    let filter = params.filter()?;
    let metric = match params.take("metric").as_deref() {
        None | Some("count") => Metric::Count,
        Some("unique_src_ips") => Metric::UniqueSrcIps,
        Some(_) => return Err(ApiError::bad_request("metric は count か unique_src_ips")),
    };
    let group_by = params
        .take("group_by")
        .map(|list| {
            list.split(',')
                .map(Dim::parse)
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    let bucket = match params.take("bucket").as_deref() {
        None => None,
        Some("auto") => Some(auto_bucket(range.span())),
        Some(secs) => Some(
            secs.parse::<i64>()
                .ok()
                .filter(|s| *s > 0)
                .ok_or_else(|| ApiError::bad_request("bucket は auto か秒数"))?,
        ),
    };
    let limit = match params.take_int("limit")? {
        Some(limit) => limit,
        None if bucket.is_some() => 20_000,
        None => 10,
    };
    params.finish()?;
    let query = Aggregate {
        metric,
        group_by,
        bucket,
        filter,
        limit,
    };
    Ok(Json(state.queries.aggregate(range, &query).await?))
}

async fn events(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<crate::query::EventPage> {
    let mut params = Params(params);
    let range = params.range()?;
    let filter = params.filter()?;
    let cursor = params.take("cursor");
    let limit = params.take_int("limit")?.unwrap_or(100);
    params.finish()?;
    let page = state
        .queries
        .events(range, &filter, cursor.as_deref(), limit)
        .await?;
    Ok(Json(page))
}

async fn event(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<crate::query::EventRow> {
    match state.queries.event(id).await? {
        Some(event) => Ok(Json(event)),
        None => Err(ApiError::not_found("その id のイベントは無い")),
    }
}

async fn ip_profile(
    State(state): State<AppState>,
    Path(ip): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<crate::query::IpProfile> {
    let ip: IpAddr = ip
        .parse()
        .map_err(|_| ApiError::bad_request("IP アドレスの形が違う"))?;
    let mut params = Params(params);
    let range = params.range()?;
    params.finish()?;
    Ok(Json(
        state.queries.ip_profile(&ip.to_string(), range).await?,
    ))
}

#[derive(Serialize)]
struct Field {
    name: &'static str,
    #[serde(rename = "type")]
    ty: String,
    description: &'static str,
}

#[derive(Serialize)]
struct ParserInfo {
    /// イベントの `kind` に入る名前
    id: &'static str,
    version: &'static str,
    programs: &'static [&'static str],
    /// `attrs` に入る項目。`attr.<name>` で絞り込みと切り口に使える
    fields: Vec<Field>,
}

async fn sources(State(state): State<AppState>) -> ApiResult<Value> {
    let parsers: Vec<ParserInfo> = state
        .parsers
        .iter()
        .map(|p| ParserInfo {
            id: p.id(),
            version: p.version(),
            programs: p.programs(),
            fields: p
                .fields()
                .iter()
                .map(|f| Field {
                    name: f.name,
                    ty: format!("{:?}", f.ty).to_lowercase(),
                    description: f.description,
                })
                .collect(),
        })
        .collect();
    let (total, recent) = state.queries.parse_errors(20).await?;
    Ok(Json(json!({
        "parsers": parsers,
        "pipelines": state.queries.pipelines().await?,
        "parse_errors": { "total": total, "recent": recent },
    })))
}

/// 新しく保存されたイベントを 1 秒に 1 回まで、まとめて流す (Server-Sent Events)。
///
/// 取り込みは別のプロセスでもよい。データベースの最後の id を見て、増えた分を送る。
async fn stream(
    State(state): State<AppState>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let start = state.queries.last_event_id().await?;
    let stream = stream::unfold((state.queries, start), |(queries, after)| async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            match queries.events_after(after, 200).await {
                Ok((events, count, last)) if count > 0 => {
                    let body = json!({ "count": count, "last_id": last, "events": events });
                    let event = Event::default().event("batch").data(body.to_string());
                    return Some((Ok(event), (queries, last)));
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("新着を読めない: {e:#}"),
            }
        }
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

/// 画面のファイル。知らないパスには index.html を返し、画面側が URL を読んで表示を決める。
async fn asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let (name, file) = match Assets::get(path) {
        Some(file) if !path.is_empty() => (path, file),
        _ => match Assets::get("index.html") {
            Some(file) => ("index.html", file),
            None => return (
                StatusCode::SERVICE_UNAVAILABLE,
                "画面がまだビルドされていない。web/ で npm ci && npm run build を実行してから、\
                     hell-mon をビルドし直す。API は /api/v1 で使える。\n",
            )
                .into_response(),
        },
    };
    let mime = mime_guess::from_path(name).first_or_octet_stream();
    // ビルドが名前にハッシュを入れるファイルは変わらないので、長く覚えさせてよい
    let cache = if name.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    (
        [
            (header::CONTENT_TYPE, mime.as_ref().to_owned()),
            (header::CACHE_CONTROL, cache.to_owned()),
        ],
        file.data,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_host_names_and_spans() {
        assert_eq!(host_name("localhost:8317"), "localhost");
        assert_eq!(host_name("[::1]:8317"), "::1");
        assert_eq!(host_name("100.64.0.1"), "100.64.0.1");
        assert_eq!(host_name("evil.example"), "evil.example");
        assert_eq!(parse_span("30m"), Some(1800));
        assert_eq!(parse_span("7d"), Some(7 * 86400));
        assert_eq!(parse_span("0h"), None);
        assert_eq!(parse_span("h"), None);
        assert_eq!(parse_span("5 d"), None);
    }
}
