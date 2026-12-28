//! 画面と REST API (`/api/v1`)、MCP (`/mcp`) を配る HTTP サーバー。
//!
//! API は [`crate::query`] の薄い入口で、データを返すものはどれも GET だけ。データベースに書くのは、
//! ユーザーとトークン ([`account`])、手動の遮断と解除 ([`control`]) の入口だけで、どれも画面の
//! ログインからだけ使える。ユーザーが 1 人でもいれば、データを返す入口はすべて認証を求める
//! ([`crate::auth`])。ユーザーとトークンを扱う入口は [`account`] にある。API の文書は utoipa で作り、`/api/v1/openapi.json` と `/api/docs` で配る。
//! 画面のファイルは `web/dist` をバイナリに埋め込んで配る。

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{ConnectInfo, Extension, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures_util::stream::{self, Stream};
use hell_mon_core::ParserSet;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::openapi::RefOr;
use utoipa::{IntoParams, Modify, OpenApi, ToSchema};
use utoipa_swagger_ui::SwaggerUi;

use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};

use crate::arrival::{ArrivalStatus, ArrivalWatch};
use crate::audit::{AuditStatus, AuditWatch};
use crate::auth::{AccountError, Auth, Principal, Role, SESSION_COOKIE, SESSION_SECONDS};
use crate::blocks::{BlockArgs, BlockPage, BlockSearch};
use crate::config::Listen;
use crate::control::Control;
use crate::filter::{self, Column, Field, Filter};
use crate::findings::{AuditFindings, AuditReport, AuditReports, DateError};
use crate::geo::{DatabaseInfo, Geo, GeoMap, Home, Network, Place};
use crate::mcp::{self, HellMonMcp};
use crate::query::{
    attr_name, auto_bucket, Aggregate, AggregateResult, Dim, EventPage, EventRow, HostInfo,
    Invalid, IpProfile, Metric, ParseErrorRow, PipelineStatus, Queries, Summary, TimeRange,
};
use crate::receive::{Limited, Slots};
use crate::reputation::{IpReputation, Reputation};

mod account;
mod control;

/// 同時につなげる数。ブラウザは 1 つの画面で 6 本まで使う
const MAX_CONNECTIONS: usize = 128;
const MAX_PER_ADDRESS: usize = 32;
/// つないでから、最初の要求の頭が届くまで
const FIRST_REQUEST: Duration = Duration::from_secs(10);
/// 次の要求の頭が届くまで。過ぎたら切る (使うときにブラウザがつなぎ直す)
const NEXT_REQUEST: Duration = Duration::from_secs(60);

#[derive(rust_embed::RustEmbed)]
#[folder = "../../web/dist"]
struct Assets;

#[derive(Clone)]
pub struct AppState {
    pub queries: Queries,
    pub parsers: Arc<ParserSet>,
    /// `Host` ヘッダーに来てよい名前 (アドレスそのものと localhost は常に通す)
    pub allowed_hosts: Arc<Vec<String>>,
    /// ユーザーとトークン、画面のセッション。ユーザーがいなければ認証なしで動く
    pub auth: Arc<Auth>,
    /// 送信元アドレスから国と都市を引く。データベースが無ければ何も引けない
    pub geo: Arc<Geo>,
    /// 送信元アドレスの評判 (VirusTotal)。API キーが無ければリンクだけを返す
    pub reputation: Arc<Reputation>,
    /// ログが届いているかの見張り。設定で切っていれば無い
    pub arrival: Option<ArrivalWatch>,
    /// 毎日の監査の見張り。設定に `[audit]` が無ければ見ない
    pub audit: Option<AuditWatch>,
    /// 毎日の監査の結果。設定に `[audit] out` が無ければ見せない
    pub findings: Option<AuditReports>,
    /// 手動の遮断と解除。設定に `[manual_block]` が無ければ使えない
    pub control: Option<Arc<Control>>,
    /// MCP の 1 つのツールの結果の長さの上限 (文字数)
    pub mcp_max_output_chars: usize,
    /// HTTPS で届いた要求に答えている。セッションのクッキーに `Secure` を付ける
    pub secure: bool,
}

/// API の文書 (OpenAPI)。`/api/v1/openapi.json` で配り、`/api/docs` で読める
#[derive(OpenApi)]
#[openapi(
    info(title = "hell-mon API", description = "placeholder"),
    paths(
        summary, aggregate, blocks, geo_map, geo_lookup, reputations, events, event, ip_profile,
        ip_reputation, sources, hosts, arrival, audit, audit_findings, audit_report, stream,
        session, login, logout,
        control::check, control::block, control::unblock, control::release,
        account::me, account::change_password, account::end_my_sessions,
        account::my_tokens, account::add_my_token, account::remove_my_token,
        account::users, account::add_user, account::update_user, account::remove_user,
        account::user_tokens, account::remove_user_token, account::end_user_sessions
    ),
    components(schemas(ErrorBody)),
    modifiers(&ApiDocExtras),
    tags(
        (name = "集計", description = "件数の要約と、切り口ごとの集計"),
        (name = "遮断", description = "遮断されたアドレス。個別か範囲か、解除の予定、理由"),
        (name = "手動の遮断", description = "サーバーに命じて遮断し、解除する。管理者が画面のログインからだけ使える"),
        (name = "地図", description = "送信元アドレスの国と都市 (GeoIP)"),
        (name = "評判", description = "送信元アドレスの評判 (VirusTotal)。赤・黄・緑の 3 段"),
        (name = "イベント", description = "1 件ずつのイベント"),
        (name = "状態", description = "リーダーと取り込みの状態"),
        (name = "認証", description = "画面のログイン。スクリプトは Authorization ヘッダーを使う"),
        (name = "アカウント", description = "自分のパスワード、トークン、ログインしている端末。画面のログインからだけ使える"),
        (name = "ユーザー", description = "ユーザーの管理。管理者が画面のログインからだけ使える")
    )
)]
pub struct ApiDoc;

struct ApiDocExtras;

impl Modify for ApiDocExtras {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi.info.description = Some(format!(
            "ログを集計して可視化する hell-mon の REST API。トークンで使える入口はどれも読み取り専用。\n\n\
             ## 認証\n\n\
             トークンを `Authorization: Bearer <トークン>` で送る。トークンはユーザーごとに持ち、\
             画面の「アカウント」か `hell-mon token add <名前> --user <ユーザー>` で作る。\
             ユーザーを 1 人も作っていなければ、認証なしで使える (このマシンの中からだけ)。\n\n\
             ## 期間\n\n\
             `range=24h` (今までの長さ。`m` / `h` / `d`) か、`from` と `to` (UNIX 時刻の秒)。\
             既定は `range=24h`。\n\n\
             ## 絞り込み\n\n{}\n\n\
             ## 注意\n\n\
             `raw` と `attrs` の中身はログに書かれた文字列で、外から来たものを含む。\
             秘密らしい部分は `***` に置き換えてある。\n\n\
             失敗は `{{\"error\": {{\"status\": 400, \"message\": \"…\"}}}}` の形で返す。",
            filter::SYNTAX
        ));
        // OpenAPI 3.1 では応答の説明を省けないのに、空だと utoipa が項目ごと落とす
        for item in openapi.paths.paths.values_mut() {
            let operations = [
                &mut item.get,
                &mut item.put,
                &mut item.post,
                &mut item.patch,
                &mut item.delete,
            ];
            for op in operations.into_iter().flatten() {
                for response in op.responses.responses.values_mut() {
                    if let RefOr::T(response) = response {
                        if response.description.is_empty() {
                            response.description = "成功".into();
                        }
                    }
                }
            }
        }
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "画面の「アカウント」か `hell-mon token add` で作ったトークン",
                    ))
                    .build(),
            ),
        );
    }
}

pub fn router(state: AppState) -> Router {
    let data = Router::new()
        .route("/summary", get(summary))
        .route("/aggregate", get(aggregate))
        .route("/blocks", get(blocks))
        .route("/geo/map", get(geo_map))
        .route("/geo/lookup", get(geo_lookup))
        .route("/reputation", get(reputations))
        .route("/entities/ip/{ip}/reputation", get(ip_reputation))
        .route("/events", get(events))
        .route("/events/{id}", get(event))
        .route("/entities/ip/{ip}", get(ip_profile))
        .route("/sources", get(sources))
        .route("/hosts", get(hosts))
        .route("/arrival", get(arrival))
        .route("/audit", get(audit))
        .route("/audit/findings", get(audit_findings))
        .route("/audit/report", get(audit_report))
        .route("/stream", get(stream))
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));
    let api = Router::new()
        .route("/session", get(session).post(login).delete(logout))
        .merge(data)
        .merge(control::routes().layer(middleware::from_fn_with_state(state.clone(), require_auth)))
        .merge(account::routes().layer(middleware::from_fn_with_state(state.clone(), require_auth)))
        .fallback(|| async { ApiError::not_found("そのパスは無い") });
    // MCP (Streamable HTTP)。REST API と同じトークンで認証する
    let mcp = Router::new()
        .route_service(
            "/mcp",
            mcp::http_service(
                HellMonMcp::new(state.queries.clone(), state.parsers.clone())
                    .with_reputation(state.reputation.clone())
                    .with_arrival(state.arrival.clone())
                    .with_audit(state.audit.clone())
                    .with_findings(state.findings.clone())
                    .over_http()
                    .with_max_output_chars(state.mcp_max_output_chars),
            ),
        )
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));
    Router::new()
        .nest("/api/v1", api)
        .merge(mcp)
        // 文書は秘密ではないので、認証なしで読める (データは返さない)
        .merge(SwaggerUi::new("/api/docs").url("/api/v1/openapi.json", ApiDoc::openapi()))
        .fallback(asset)
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

/// すべてのアドレスで待ち受ける。1 つでもできなければ誤りにする。`bool` は HTTPS か
pub(crate) fn bind(
    listen: &[Listen],
    has_tls: bool,
) -> anyhow::Result<Vec<(std::net::TcpListener, bool)>> {
    let mut listeners = Vec::new();
    for (i, entry) in listen.iter().enumerate() {
        if listen[..i].iter().any(|l| l.addr == entry.addr) {
            anyhow::bail!("listen に {} が 2 度ある", entry.addr);
        }
        if entry.tls && !has_tls {
            anyhow::bail!("{entry} で待ち受けるには [server.tls] に証明書と秘密鍵を書く");
        }
        let listener = std::net::TcpListener::bind(entry.addr).map_err(|e| {
            anyhow::anyhow!(
                "{} で待ち受けられない: {e} (このマシンに無いアドレスか、ポートが使われている)",
                entry.addr
            )
        })?;
        listener.set_nonblocking(true)?;
        tracing::info!(
            "{}://{} で待ち受ける",
            entry.scheme(),
            listener.local_addr()?
        );
        listeners.push((listener, entry.tls));
    }
    anyhow::ensure!(!listeners.is_empty(), "待ち受けるアドレスが無い");
    Ok(listeners)
}

/// `listen` のアドレスすべてで待ち受ける。1 つでも開けなければ、どれも配らずに失敗する。
/// `tls` は HTTPS のアドレスがあるときに要る
pub async fn serve(
    listen: &[Listen],
    tls: Option<RustlsConfig>,
    state: AppState,
) -> anyhow::Result<()> {
    let listeners = bind(listen, tls.is_some())?;
    let plain = router(AppState {
        secure: false,
        ..state.clone()
    });
    let secure = router(AppState {
        secure: true,
        ..state
    });
    // Ctrl-C を 1 度受けたら、すべての待ち受けを止める。つながったままの相手 (SSE) は少しだけ待つ
    let handle = axum_server::Handle::new();
    tokio::spawn({
        let handle = handle.clone();
        async move {
            let _ = tokio::signal::ctrl_c().await;
            handle.graceful_shutdown(Some(Duration::from_secs(3)));
        }
    });
    let slots = Slots::new(MAX_CONNECTIONS, MAX_PER_ADDRESS);
    let mut servers = tokio::task::JoinSet::new();
    for (listener, is_tls) in listeners {
        let router = if is_tls { &secure } else { &plain };
        servers.spawn(answer(
            listener,
            tls.clone().filter(|_| is_tls),
            router.clone(),
            slots.clone(),
            (FIRST_REQUEST, NEXT_REQUEST),
            handle.clone(),
        ));
    }
    while let Some(done) = servers.join_next().await {
        done??;
    }
    Ok(())
}

/// 1 つのアドレスで配る。つなぐだけで何も送らない相手に、接続を使い切らせない。
/// `first` と `next` は、最初の要求と次の要求の頭を待つ長さ
async fn answer(
    listener: std::net::TcpListener,
    tls: Option<RustlsConfig>,
    router: Router,
    slots: Arc<Slots>,
    (first, next): (Duration, Duration),
    handle: axum_server::Handle<SocketAddr>,
) -> std::io::Result<()> {
    let mut server = axum_server::from_tcp(listener)?
        .first_request_timeout(first)
        .handle(handle);
    server.http_builder().http1().header_read_timeout(next);
    // HTTP/2 では、応えなくなった相手だけを切る
    server.http_builder().http2().keep_alive_interval(next);
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    // 新着の流れ (SSE) は開いたままにするので、接続の長さは決めない
    let time = None;
    match tls {
        Some(tls) => {
            let inner = RustlsAcceptor::new(tls);
            let server = server.acceptor(Limited { inner, slots, time });
            server.serve(service).await
        }
        None => {
            let server = server.map(|inner| Limited { inner, slots, time });
            server.serve(service).await
        }
    }
}

/// 知らない名前あての要求を断り、応答に安全のためのヘッダーを付ける。
///
/// 認証とは別に、悪意のあるページが自分のドメインをこのサーバーのアドレスに向け直して
/// (DNS リバインディング) ブラウザ越しにログを読むのを防ぐため、`Host` を確かめる。
async fn guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    // HTTP/2 (HTTPS のとき) は Host ヘッダーの代わりに、URL に相手の名前が入る
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .map(host_name);
    let allowed = host.is_some_and(|h| {
        h == "localhost"
            || h.parse::<IpAddr>().is_ok()
            || state
                .allowed_hosts
                .iter()
                .any(|a| a.eq_ignore_ascii_case(h))
    });
    let path = req.uri().path();
    let data = path.starts_with("/api/v1") || path.starts_with("/mcp");
    let mut res = if !allowed {
        ApiError::forbidden(
            "この名前では開けない。アドレスで開くか、設定の allowed_hosts に名前を足す",
        )
        .into_response()
    } else if data && from_another_page(&req) {
        ApiError::forbidden("ほかのページからは使えない").into_response()
    } else {
        next.run(req).await
    };
    let headers = res.headers_mut();
    if data {
        // ログの中身を、ブラウザや途中のキャッシュに残さない
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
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

/// ほかのサイトか、同じマシンの別のポートのページが、利用者のブラウザに送らせた要求か。
/// リンクで開いただけのものは数えない。ブラウザでない相手は `Sec-Fetch-Site` を送らない
fn from_another_page(req: &Request) -> bool {
    let is = |name: &str, value: &str| req.headers().get(name).is_some_and(|v| v == value);
    let link = req.method() == Method::GET
        && is("sec-fetch-mode", "navigate")
        && is("sec-fetch-dest", "document");
    (is("sec-fetch-site", "cross-site") || is("sec-fetch-site", "same-site")) && !link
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

/// データを返す入口の前に立ち、トークンか画面のセッションを確かめる。
/// 通った相手 ([`Principal`]) は要求の extensions に入れる (ユーザーがいなければ入れない)
async fn require_auth(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    match state.auth.required().await {
        Ok(false) => {}
        Ok(true) => match authenticate(&state.auth, req.headers()).await {
            Ok(Some(who)) => {
                req.extensions_mut().insert(who);
            }
            Ok(None) => {
                let mut res = ApiError(
                    StatusCode::UNAUTHORIZED,
                    "ログインするか、Authorization: Bearer <トークン> を付ける".into(),
                )
                .into_response();
                res.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Bearer realm=\"hell-mon\""),
                );
                return res;
            }
            Err(e) => return ApiError::from(e).into_response(),
        },
        Err(e) => return ApiError::from(e).into_response(),
    }
    next.run(req).await
}

async fn authenticate(auth: &Auth, headers: &HeaderMap) -> anyhow::Result<Option<Principal>> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| {
            let (scheme, token) = h.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
        });
    match (bearer, session_cookie(headers)) {
        // ヘッダーがあるならそれだけで決める (間違ったトークンをクッキーで救わない)
        (Some(token), _) => auth.check_token(token).await,
        (None, Some(id)) => auth.check_session(id).await,
        (None, None) => Ok(None),
    }
}

fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(';'))
        .find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name == SESSION_COOKIE).then_some(value)
        })
}

/// セッションのクッキー。スクリプトから読めず、ほかのサイトからの要求には付かない。
/// HTTPS で届いた要求への答えには `Secure` を付け、平文の HTTP には送らせない
fn cookie(id: &str, max_age: i64, secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={id}; Path=/api; Max-Age={max_age}; HttpOnly; SameSite=Strict{secure}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// 失敗の応答
#[derive(Serialize, ToSchema)]
struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Serialize, ToSchema)]
struct ErrorDetail {
    /// HTTP のステータス
    status: u16,
    message: String,
}

#[derive(Debug)]
pub(crate) struct ApiError(pub(crate) StatusCode, pub(crate) String);

impl ApiError {
    fn forbidden(message: impl Into<String>) -> Self {
        ApiError(StatusCode::FORBIDDEN, message.into())
    }
}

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
        let body = ErrorBody {
            error: ErrorDetail {
                status: self.0.as_u16(),
                message: self.1,
            },
        };
        (self.0, Json(body)).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        if let Some(e) = e.downcast_ref::<AccountError>() {
            let status = match e {
                AccountError::Invalid(_) => StatusCode::BAD_REQUEST,
                AccountError::NotFound(_) => StatusCode::NOT_FOUND,
                AccountError::Conflict(_) => StatusCode::CONFLICT,
                AccountError::Busy => StatusCode::SERVICE_UNAVAILABLE,
            };
            return ApiError(status, e.to_string());
        }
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

    /// 書いていなければ false
    fn take_bool(&mut self, key: &str) -> Result<bool, ApiError> {
        match self.take(key).as_deref() {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(_) => Err(ApiError::bad_request(format!(
                "{key} は true か false にする"
            ))),
        }
    }

    /// `from` と `to` (UNIX 時刻の秒)、または `range=24h` (今までの長さ。m / h / d)
    fn range(&mut self) -> Result<TimeRange, ApiError> {
        let (from, to) = (self.take_int("from")?, self.take_int("to")?);
        // from と to があるときの range は読まずに残し、知らない項目として誤りにする
        let range = match (from, to) {
            (None, None) => self.take("range"),
            _ => None,
        };
        let now = OffsetDateTime::now_utc().unix_timestamp();
        Ok(TimeRange::resolve(range.as_deref(), from, to, now)?)
    }

    /// 項目ごとの指定 (`kind=sshd`、`attr.status=404`、`q=…`) と式 (`filter=…`)。
    /// 両方あれば、すべてを満たすものだけにする
    fn filter(&mut self) -> Result<Filter, ApiError> {
        let mut filter = Filter::default();
        for name in [
            "host", "kind", "action", "src_ip", "dst_port", "proto", "severity", "dst_ip",
            "country", "city", "asn", "org",
        ] {
            if let Some(value) = self.take(name) {
                filter = filter.and(Filter::eq(Field::parse(name)?, &value)?);
            }
        }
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
                filter = filter.and(Filter::eq(Field::Attr(name), &value)?);
            }
        }
        if let Some(q) = self.take("q") {
            filter = filter.and(Filter::eq(Field::Raw, &q)?);
        }
        if let Some(expr) = self.take("filter") {
            filter = filter.and(Filter::parse(&expr)?);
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

// ここから下の `…Params` は文書のためだけの型。実際の読み取りは `Params` がする
// (知らない項目を誤りにするため)。

#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
struct RangeParams {
    /// 今までの長さ。`30m`、`24h`、`7d` のように書く。既定は `24h`
    range: Option<String>,
    /// 期間の始まり (UNIX 時刻の秒)。`to` と一緒に使う
    from: Option<i64>,
    /// 期間の終わり (UNIX 時刻の秒。この時刻は含まない)
    to: Option<i64>,
}

#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
struct FilterParams {
    /// 絞り込みの式。例: `action:drop AND dst_port:<1024 AND NOT src_ip:10.*`。
    /// 書き方はこの文書の先頭の「絞り込み」
    filter: Option<String>,
    /// ログを出したホストが等しい (`/hosts` の `host`)。下の項目ごとの指定は `filter` と
    /// 一緒に使え、すべてを満たすものが残る
    host: Option<String>,
    /// `kind` が等しい
    kind: Option<String>,
    action: Option<String>,
    src_ip: Option<String>,
    dst_port: Option<u16>,
    proto: Option<String>,
    severity: Option<String>,
    dst_ip: Option<String>,
    /// 送信元の国。ISO 3166-1 の 2 文字 (`JP`、`US` など)。GeoIP のデータベースが要る
    country: Option<String>,
    /// 送信元の都市の名前。GeoIP のデータベースが要る
    city: Option<String>,
    /// 送信元の AS 番号 (`AS64500` か `64500`)。ASN のデータベースが要る
    asn: Option<String>,
    /// 送信元のアドレスを配っている組織の名前。ASN のデータベースが要る
    org: Option<String>,
    /// 生の行に含まれる文字列。ほかに `attr.<名前>=値` (例: `attr.status=404`) も使える
    q: Option<String>,
}

#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
struct AggregateParams {
    /// `count` (件数。既定) か `unique_src_ips` (送信元アドレスの種類の数)
    metric: Option<String>,
    /// 切り口。カンマ区切りで 3 つまで: `host` `kind` `action` `src_ip` `dst_port` `proto` `severity`
    /// `dst_ip` `attr.<名前>` `country` `city` (国と都市は送信元を GeoIP で引く。国は 2 文字のコード)
    /// `asn` `org` (送信元のアドレスを配っている組織の AS 番号と名前)
    group_by: Option<String>,
    /// 付けると時系列になる。`auto` か、区間の長さ (秒)
    bucket: Option<String>,
    /// 返す行数の上限。既定は 10 (時系列のときは 20000)
    limit: Option<i64>,
}

#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
struct EventsParams {
    /// 前の結果の `next_cursor`。続きを読む
    cursor: Option<String>,
    /// 返す件数。既定は 100、最大 1000
    limit: Option<i64>,
}

/// 件数の要約
///
/// 件数の合計、送信元アドレスの数、種類と動きごとの件数。それぞれ直前の同じ長さの期間の値も返す。
#[utoipa::path(
    get, path = "/api/v1/summary", tag = "集計",
    params(RangeParams, FilterParams),
    responses(
        (status = 200, body = Summary),
        (status = 400, body = ErrorBody, description = "指定の誤り"),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn summary(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Summary> {
    let mut params = Params(params);
    let range = params.range()?;
    let filter = params.filter()?;
    params.finish()?;
    Ok(Json(state.queries.summary(range, &filter).await?))
}

/// 汎用の集計
///
/// `group_by` で上位の一覧、`bucket` を付けると時系列。件数は事前集計の表から読み、`attrs` の
/// 項目や `severity` などを使ったときだけ `events` を読む (応答の `table` に読んだ表が入る)。
#[utoipa::path(
    get, path = "/api/v1/aggregate", tag = "集計",
    params(RangeParams, FilterParams, AggregateParams),
    responses(
        (status = 200, body = AggregateResult),
        (status = 400, body = ErrorBody, description = "指定の誤り"),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn aggregate(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<AggregateResult> {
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

#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
struct BlocksParams {
    /// 遮断した相手。アドレス (`203.0.113.5`。それを含む /24 や /64 の遮断も当たる)、
    /// 範囲 (`203.0.113.0/24`)、先頭の部分 (`203.0.113.`) のどれか
    ip: Option<String>,
    /// `webscan` `portscan` `scanblock` `geoblock` `manual` (カンマ区切り)。`auto` (既定) は期限の
    /// ある自動遮断 (webscan と portscan)、`all` はすべて
    mechanism: Option<String>,
    /// `address` (個別)、`net` (/24 か /64)、`list` (一覧による遮断)
    scope: Option<String>,
    /// `active` (遮断中)、`expired` (期限切れ)、`lifted` (手で解除)、`replaced` (登録し直し)、
    /// `listed` (期限の無い一覧)、`failed` と `unknown` (手動の遮断が効いていない、分からない)
    status: Option<String>,
    /// 遮断したサーバー (`/hosts` の `host`)
    host: Option<String>,
    /// 相手の国。ISO 3166-1 の 2 文字。GeoIP のデータベースが要る
    country: Option<String>,
    /// 返す件数。既定は 100、最大 1000
    limit: Option<i64>,
    /// 先頭から飛ばす件数。続きは前の結果の `next_offset` を渡して読む
    offset: Option<i64>,
    /// `true` なら、遮断の前に正常に使えていた相手 (誤検知かもしれない遮断) だけを返し、
    /// `causes` に原因のルールとパスを数えて返す
    prior_use: Option<bool>,
}

/// 遮断されたアドレスの検索
///
/// 期間の中で遮断された相手を新しい順に返す。1 つのアドレスか範囲 (/24、/64) か、遮断した時刻、
/// 解除の予定、今の状態、遮断した理由が分かる。
///
/// nftables の今の中身は見ておらず、ログからの推定である。解除の予定は、遮断した時刻に遮断の長さ
/// (`hours`。設定の `[blocks]`) を足したもので、webscan は起動し直したときの残り時間の記録が
/// あればそれに合わせる。sudo の `nft delete element` での解除は `lifted` になる。nftables の
/// 読み直しや再起動で消えた portscan の登録と、sudo を通さない解除は分からない。
///
/// 手動の遮断 (`manual`) は、画面から命じた記録から作り、期間のどこかで効いていたものを返す。
///
/// `prior_use` は、遮断した相手が、その前の 7 日に正常に使えていた記録。Web の要求が 10 件以上成功し、
/// 失敗より多く、最初の成功が遮断の 1 時間以上前のときか、SSH のログインに成功していたときに付く。
/// 誤検知を探すための目安で、攻撃でないという意味ではない。
#[utoipa::path(
    get, path = "/api/v1/blocks", tag = "遮断",
    params(RangeParams, BlocksParams),
    responses(
        (status = 200, body = BlockPage),
        (status = 400, body = ErrorBody, description = "指定の誤り"),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn blocks(
    State(state): State<AppState>,
    who: Option<Extension<Principal>>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<BlockPage> {
    let mut params = Params(params);
    let range = params.range()?;
    let search = BlockSearch::new(BlockArgs {
        ip: params.take("ip"),
        mechanism: params.take("mechanism"),
        scope: params.take("scope"),
        status: params.take("status"),
        host: params.take("host"),
        country: params.take("country"),
        prior_use: params.take_bool("prior_use")?,
        limit: params.take_int("limit")?,
        offset: params.take_int("offset")?,
        show_orders: who.is_some_and(|Extension(who)| who.is_admin_on_screen()),
    })?;
    params.finish()?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    Ok(Json(state.queries.blocks(range, &search, now).await?))
}

#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
struct GeoMapParams {
    /// 返す場所の数の上限。既定は 300、最大 2000
    limit: Option<i64>,
}

/// 送信元の場所ごとの件数
///
/// 送信元アドレスを GeoIP で引き、国と都市ごとに件数をまとめる。場所ごとに種類と動きの内訳と、
/// 件数の多い送信元も返す。`home` は線が集まる先 (サーバーの場所) で、設定に書いていなければ
/// いちばん多い宛先アドレスから引く。データベースが無いときは `available` が false になる。
#[utoipa::path(
    get, path = "/api/v1/geo/map", tag = "地図",
    params(RangeParams, FilterParams, GeoMapParams),
    responses(
        (status = 200, body = GeoMap),
        (status = 400, body = ErrorBody, description = "指定の誤り"),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn geo_map(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<GeoMap> {
    let mut params = Params(params);
    let range = params.range()?;
    let filter = params.filter()?;
    let limit = params.take_int("limit")?.unwrap_or(300).clamp(1, 2000) as usize;
    params.finish()?;
    let mut map = state.queries.geo_map(range, &filter, limit).await?;
    if map.available {
        fill_homes(&state, range, &mut map).await?;
    }
    Ok(Json(map))
}

/// 設定に場所が無いホストの場所を、そのホストのファイアウォールでいちばん多かった宛先アドレスから
/// 引いて埋める。引いた場所はしばらく覚えておく
async fn fill_homes(state: &AppState, range: TimeRange, map: &mut GeoMap) -> anyhow::Result<()> {
    let mut missing = false;
    for h in map.homes.iter_mut().filter(|h| h.home.is_none()) {
        h.home = state.geo.detected_home(h.host.as_deref());
        missing |= h.home.is_none();
    }
    if missing {
        let detected = detect_homes(state, range).await?;
        for h in map.homes.iter_mut().filter(|h| h.home.is_none()) {
            if let Some(home) = detected.get(&h.host) {
                state.geo.set_detected_home(h.host.as_deref(), home.clone());
                h.home = Some(home.clone());
            }
        }
    }
    map.home = map.homes.first().and_then(|h| h.home.clone()).or_else(|| {
        // 送信元の場所が 1 つも分からないときも、設定の場所は出す
        state.geo.home().cloned()
    });
    Ok(())
}

/// ホストごとに、ファイアウォールでいちばん多かった宛先アドレスの場所。
/// 数えるのは期間の終わりの 24 時間ぶんまで
async fn detect_homes(
    state: &AppState,
    range: TimeRange,
) -> anyhow::Result<HashMap<Option<String>, Home>> {
    let range = TimeRange {
        from: range.from.max(range.to - 86400),
        to: range.to,
    };
    let query = Aggregate {
        group_by: vec![Dim::Host, Dim::DstIp],
        filter: Filter::parse("kind:firewall")?,
        limit: 200,
        ..Aggregate::default()
    };
    let rows = state.queries.aggregate(range, &query).await?.rows;
    let mut out: HashMap<Option<String>, Home> = HashMap::new();
    // 行は件数の多い順なので、ホストごとに最初に場所の分かったものを使う
    for row in &rows {
        let host = row.keys[0].as_str().map(str::to_owned);
        if out.contains_key(&host) {
            continue;
        }
        let Some(ip) = row.keys[1]
            .as_str()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
        else {
            continue;
        };
        if let Some(place) = state.geo.lookup(ip) {
            out.insert(
                host,
                Home {
                    lat: place.lat,
                    lon: place.lon,
                    label: place.city.or(place.country),
                    source: "dst_ip",
                },
            );
        }
    }
    Ok(out)
}

#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
struct GeoLookupParams {
    /// アドレスをカンマ区切りで。200 個まで
    ips: String,
}

#[derive(Serialize, ToSchema)]
struct GeoLookup {
    /// GeoIP のデータベースを読めているか
    available: bool,
    /// アドレスごとの場所。分からないものは null
    #[schema(value_type = HashMap<String, Place>)]
    places: HashMap<String, Option<Place>>,
    /// ASN のデータベースを読めているか
    networks_available: bool,
    /// アドレスごとの、それを配っている組織。分からないものは null
    #[schema(value_type = HashMap<String, Network>)]
    networks: HashMap<String, Option<Network>>,
}

/// アドレスの場所と組織
///
/// アドレスを GeoIP と ASN のデータベースで引く。内側のアドレスなど、データベースに無いものは null になる。
#[utoipa::path(
    get, path = "/api/v1/geo/lookup", tag = "地図",
    params(GeoLookupParams),
    responses(
        (status = 200, body = GeoLookup),
        (status = 400, body = ErrorBody, description = "指定の誤り"),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn geo_lookup(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<GeoLookup> {
    let mut params = Params(params);
    let ips = params
        .take("ips")
        .ok_or_else(|| ApiError::bad_request("ips にアドレスを書く"))?;
    params.finish()?;
    let ips: Vec<IpAddr> = ips
        .split(',')
        .map(|ip| ip.trim().parse())
        .collect::<Result<_, _>>()
        .map_err(|_| ApiError::bad_request("IP アドレスの形が違う"))?;
    if ips.len() > 200 {
        return Err(ApiError::bad_request("ips は 200 個まで"));
    }
    let names = || ips.iter().map(IpAddr::to_string);
    Ok(Json(GeoLookup {
        available: state.geo.info().is_some(),
        places: names().zip(state.geo.lookup_many(&ips)).collect(),
        networks_available: state.geo.asn_info().is_some(),
        networks: names().zip(state.geo.networks(&ips)).collect(),
    }))
}

#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
struct ReputationParams {
    /// アドレスをカンマ区切りで。200 個まで
    ips: String,
}

#[derive(Serialize, ToSchema)]
struct Reputations {
    /// VirusTotal の API キーがあり、評判を引けるか。false のときはリンクだけが入る
    enabled: bool,
    /// アドレスごとの評判。内側のアドレスなど、VirusTotal に聞かないものは null
    #[schema(value_type = HashMap<String, IpReputation>)]
    reputations: HashMap<String, Option<IpReputation>>,
}

/// アドレスの評判 (覚えているものだけ)
///
/// すでに引いて覚えている評判をまとめて返す。VirusTotal には問い合わせないので、
/// まだ引いていないアドレスは `status` が `pending` になる。1 つのアドレスを引くには
/// `/entities/ip/{ip}/reputation` を使う。
#[utoipa::path(
    get, path = "/api/v1/reputation", tag = "評判",
    params(ReputationParams),
    responses(
        (status = 200, body = Reputations),
        (status = 400, body = ErrorBody, description = "指定の誤り"),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn reputations(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Reputations> {
    let mut params = Params(params);
    let ips = params
        .take("ips")
        .ok_or_else(|| ApiError::bad_request("ips にアドレスを書く"))?;
    params.finish()?;
    let ips: Vec<IpAddr> = ips
        .split(',')
        .map(|ip| ip.trim().parse())
        .collect::<Result<_, _>>()
        .map_err(|_| ApiError::bad_request("IP アドレスの形が違う"))?;
    if ips.len() > 200 {
        return Err(ApiError::bad_request("ips は 200 個まで"));
    }
    let found = state.reputation.cached_many(&ips).await?;
    Ok(Json(Reputations {
        enabled: state.reputation.enabled(),
        reputations: ips.iter().map(IpAddr::to_string).zip(found).collect(),
    }))
}

/// 1 つのアドレスの評判
///
/// 覚えていないか古ければ VirusTotal に問い合わせてから返す (外に送るのはアドレスだけ)。
/// 回数の上限などで引けなければ、覚えている結果か `pending` を返す。内側のアドレスは null。
#[utoipa::path(
    get, path = "/api/v1/entities/ip/{ip}/reputation", tag = "評判",
    params(("ip" = String, Path, description = "IPv4 か IPv6 のアドレス")),
    responses(
        (status = 200, body = Option<IpReputation>),
        (status = 400, body = ErrorBody, description = "指定の誤り"),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn ip_reputation(
    State(state): State<AppState>,
    Path(ip): Path<String>,
) -> ApiResult<Option<IpReputation>> {
    let ip: IpAddr = ip
        .parse()
        .map_err(|_| ApiError::bad_request("IP アドレスの形が違う"))?;
    Ok(Json(state.reputation.get(ip).await?))
}

/// イベントの一覧
///
/// 条件に当てはまるイベントを新しい順に返す。続きは `next_cursor` を `cursor` に渡して読む。
#[utoipa::path(
    get, path = "/api/v1/events", tag = "イベント",
    params(RangeParams, FilterParams, EventsParams),
    responses(
        (status = 200, body = EventPage),
        (status = 400, body = ErrorBody, description = "指定の誤り"),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn events(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<EventPage> {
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

/// 1 件のイベント
#[utoipa::path(
    get, path = "/api/v1/events/{id}", tag = "イベント",
    params(("id" = i64, Path, description = "イベントの id")),
    responses(
        (status = 200, body = EventRow),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
        (status = 404, body = ErrorBody, description = "その id のイベントは無い"),
    ),
    security(("bearer" = []))
)]
async fn event(State(state): State<AppState>, Path(id): Path<i64>) -> ApiResult<EventRow> {
    match state.queries.event(id).await? {
        Some(event) => Ok(Json(event)),
        None => Err(ApiError::not_found("その id のイベントは無い")),
    }
}

/// 送信元の横顔
///
/// 1 つの送信元アドレスについて、初めて見た時刻と最後に見た時刻 (期間に関係なく全体から)、
/// 期間の中の種類と動きごとの件数を返す。
#[utoipa::path(
    get, path = "/api/v1/entities/ip/{ip}", tag = "集計",
    params(("ip" = String, Path, description = "IPv4 か IPv6 のアドレス"), RangeParams),
    responses(
        (status = 200, body = IpProfile),
        (status = 400, body = ErrorBody, description = "指定の誤り"),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn ip_profile(
    State(state): State<AppState>,
    Path(ip): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<IpProfile> {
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

/// `attrs` に入る項目
#[derive(Serialize, ToSchema)]
struct AttrField {
    name: &'static str,
    /// `string` / `number` / `ip` / `port` など
    #[serde(rename = "type")]
    ty: String,
    description: &'static str,
}

#[derive(Serialize, ToSchema)]
struct ParserInfo {
    /// イベントの `kind` に入る名前
    id: &'static str,
    version: &'static str,
    /// 読むログのプログラム名
    #[schema(value_type = Vec<String>)]
    programs: &'static [&'static str],
    /// `attrs` に入る項目。`attr.<name>` で絞り込みと切り口に使える
    fields: Vec<AttrField>,
}

#[derive(Serialize, ToSchema)]
struct ParseErrors {
    /// 読めなかった行の総数
    total: i64,
    /// 新しい順に 20 件まで
    recent: Vec<ParseErrorRow>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct Sources {
    /// どのログにも共通の列。絞り込みの式で使える
    #[schema(value_type = Vec<Column>)]
    columns: &'static [Column],
    /// 読んでいる GeoIP のデータベース。無ければ null で、`country` と `city` は使えない
    geoip: Option<DatabaseInfo>,
    /// 読んでいる ASN のデータベース。無ければ null で、`asn` と `org` は使えない
    asn: Option<DatabaseInfo>,
    parsers: Vec<ParserInfo>,
    pipelines: Vec<PipelineStatus>,
    /// ログを送ってきたホスト。絞り込みの `host` と切り口の `host` に使う
    pub(crate) hosts: Vec<HostInfo>,
    parse_errors: ParseErrors,
}

/// ログを送ってきたホスト
///
/// ホストごとの件数 (すべての期間) と、いちばん古いイベントと新しいイベントの時刻。件数の多い順。
/// ほかの入口の `host` (絞り込み) と `group_by=host` (切り口) に使う名前が分かる。
/// `last_seen` が古いホストは、ログが届かなくなっているかもしれない。
#[utoipa::path(
    get, path = "/api/v1/hosts", tag = "状態",
    responses(
        (status = 200, body = Vec<HostInfo>),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn hosts(State(state): State<AppState>) -> ApiResult<Vec<HostInfo>> {
    Ok(Json(state.queries.hosts().await?))
}

/// ログが届かなくなっていないか
///
/// ホストごとに、いちばん新しいイベントの時刻を見る。`state` が `ok` でなければ、`message` に
/// 知らせる文が入る。設定の `[arrival]` で `max_silent_minutes = 0` にしていれば null。
#[utoipa::path(
    get, path = "/api/v1/arrival", tag = "状態",
    responses(
        (status = 200, body = Option<ArrivalStatus>),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn arrival(State(state): State<AppState>) -> ApiResult<Option<ArrivalStatus>> {
    let Some(watch) = &state.arrival else {
        return Ok(Json(None));
    };
    let hosts = state.queries.hosts().await?;
    Ok(Json(Some(
        watch.status(&hosts, time::OffsetDateTime::now_utc()),
    )))
}

/// 毎日の監査が止まっていないか
///
/// hell-audit の毎日の流れが最後に終わった時刻を見る。`state` が `ok` でなければ、`message` に
/// 知らせる文が入る。設定に `[audit]` が無ければ null。
#[utoipa::path(
    get, path = "/api/v1/audit", tag = "状態",
    responses(
        (status = 200, body = Option<AuditStatus>),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn audit(State(state): State<AppState>) -> Json<Option<AuditStatus>> {
    let now = time::OffsetDateTime::now_utc();
    Json(state.audit.as_ref().map(|a| a.status(now)))
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
struct FindingsParams {
    /// 見る日 (UTC、`2026-12-02`)。省くと、いちばん新しい結果
    date: Option<String>,
}

/// 毎日の監査の結果
///
/// hell-audit が見つけた問題を、サーバーごとに重い順で返す。サーバーの弱い所の一覧でもあるので、
/// 管理者と、設定の `[audit] readers` に書いたユーザーだけが読める (トークンでもよい)。結果のファイルを
/// 読めなければ、`message` に理由が入る。設定に `[audit] out` が無ければ null。`message`、`subject` などの文には、監査される
/// サーバーから来た文字列が入る。
#[utoipa::path(
    get, path = "/api/v1/audit/findings", tag = "状態",
    params(FindingsParams),
    responses(
        (status = 200, body = Option<AuditFindings>),
        (status = 400, body = ErrorBody, description = "日付の形が違う"),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
        (status = 403, body = ErrorBody, description = "読んでよいユーザーでない"),
        (status = 404, body = ErrorBody, description = "その日の結果が無い"),
    ),
    security(("bearer" = []))
)]
async fn audit_findings(
    State(state): State<AppState>,
    who: Option<Extension<Principal>>,
    params: Result<Query<FindingsParams>, QueryRejection>,
) -> ApiResult<Option<AuditFindings>> {
    read_audit(state, who.as_deref(), params, AuditReports::read).await
}

/// 毎日の監査の、AI の見立て
///
/// hell-audit のレポートのうち、AI が書いた見立て (`opinion`) と、ほかの部分 (`rest`) を、見出し、段落、
/// 表などの並びで返す。読める人は `/api/v1/audit/findings` と同じ。見立てが無い日と、ファイルを
/// 読めないときは、`message` に理由が入る。設定に `[audit] out` が無ければ null。文はもとの文字のままで、
/// 監査されるサーバーや外から来た文字列が入る。HTML や Markdown として扱わないこと。
#[utoipa::path(
    get, path = "/api/v1/audit/report", tag = "状態",
    params(FindingsParams),
    responses(
        (status = 200, body = Option<AuditReport>),
        (status = 400, body = ErrorBody, description = "日付の形が違う"),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
        (status = 403, body = ErrorBody, description = "読んでよいユーザーでない"),
        (status = 404, body = ErrorBody, description = "その日の結果が無い"),
    ),
    security(("bearer" = []))
)]
async fn audit_report(
    State(state): State<AppState>,
    who: Option<Extension<Principal>>,
    params: Result<Query<FindingsParams>, QueryRejection>,
) -> ApiResult<Option<AuditReport>> {
    read_audit(state, who.as_deref(), params, AuditReports::report).await
}

/// 監査の結果のファイルを、読んでよい相手にだけ `read` で読んで返す
async fn read_audit<T: Send + 'static>(
    state: AppState,
    who: Option<&Principal>,
    params: Result<Query<FindingsParams>, QueryRejection>,
    read: fn(&AuditReports, Option<&str>) -> Result<T, DateError>,
) -> ApiResult<Option<T>> {
    // 設定に無いことを知らせるのも、管理者にだけ
    let allowed = match &state.findings {
        Some(reports) => reports.may_read(who),
        None => who.is_none_or(Principal::is_admin),
    };
    if !allowed {
        return Err(ApiError::forbidden(
            "監査の結果は、管理者と、設定で決めたユーザーだけが読める",
        ));
    }
    let Query(params) = params.map_err(|_| ApiError::bad_request("引数は date だけ"))?;
    let Some(reports) = state.findings else {
        return Ok(Json(None));
    };
    let found = tokio::task::spawn_blocking(move || read(&reports, params.date.as_deref()))
        .await
        .map_err(anyhow::Error::from)?;
    found.map(|f| Json(Some(f))).map_err(|e| match e {
        DateError::Malformed => ApiError::bad_request(e.to_string()),
        DateError::NotFound => ApiError::not_found(e.to_string()),
    })
}

/// リーダーと取り込みの状態
///
/// 絞り込みに使える列、リーダーとその `attrs` の項目、取り込みの進み具合、読めなかった行。
#[utoipa::path(
    get, path = "/api/v1/sources", tag = "状態",
    responses(
        (status = 200, body = Sources),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn sources(State(state): State<AppState>) -> ApiResult<Sources> {
    Ok(Json(
        describe_sources(&state.queries, &state.parsers).await?,
    ))
}

/// `/sources` の中身。MCP の `list_sources` も同じものを返す
pub(crate) async fn describe_sources(
    queries: &Queries,
    parsers: &ParserSet,
) -> anyhow::Result<Sources> {
    let parsers: Vec<ParserInfo> = parsers
        .iter()
        .map(|p| ParserInfo {
            id: p.id(),
            version: p.version(),
            programs: p.programs(),
            fields: p
                .fields()
                .iter()
                .map(|f| AttrField {
                    name: f.name,
                    ty: format!("{:?}", f.ty).to_lowercase(),
                    description: f.description,
                })
                .collect(),
        })
        .collect();
    let (total, recent) = queries.parse_errors(20).await?;
    Ok(Sources {
        columns: filter::COLUMNS,
        geoip: queries.geo().info(),
        asn: queries.geo().asn_info(),
        parsers,
        pipelines: queries.pipelines().await?,
        hosts: queries.hosts().await?,
        parse_errors: ParseErrors { total, recent },
    })
}

/// 新着のイベント (Server-Sent Events)
///
/// 新しく保存されたイベントを 1 秒に 1 回まで、`batch` という名前のイベントでまとめて流す。
/// データは `{"count": 件数, "last_id": 最後の id, "events": [...]}`。`events` は 1 回に
/// 200 件までで、それより多いときは新しい側だけが入る。
#[utoipa::path(
    get, path = "/api/v1/stream", tag = "イベント",
    responses(
        (status = 200, content_type = "text/event-stream", body = String),
        (status = 401, body = ErrorBody, description = "トークンが無いか、正しくない"),
    ),
    security(("bearer" = []))
)]
async fn stream(
    State(state): State<AppState>,
    who: Option<Extension<Principal>>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    // 取り込みは別のプロセスでもよい。データベースの最後の id を見て、増えた分を送る
    let start = state.queries.last_event_id().await?;
    let who = who.map(|Extension(who)| who);
    let stream = stream::unfold((state, who, start), |(state, who, after)| async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            // ログアウトした後や、止められた後まで流し続けない
            match state.auth.still_valid(who.as_ref()).await {
                Ok(true) => {}
                Ok(false) => return None,
                Err(e) => {
                    tracing::warn!("認証を確かめられない: {e:#}");
                    return None;
                }
            }
            match state.queries.events_after(after, 200).await {
                Ok((events, count, last)) if count > 0 => {
                    let body = json!({ "count": count, "last_id": last, "events": events });
                    let event = Event::default().event("batch").data(body.to_string());
                    return Some((Ok(event), (state, who, last)));
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("新着を読めない: {e:#}"),
            }
        }
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Serialize, ToSchema)]
struct SessionStatus {
    /// ログインが要るか (ユーザーが 1 人でもいれば true)
    auth_required: bool,
    /// この要求が認証を通っているか。`auth_required` が false なら常に true
    authenticated: bool,
    /// ログインしているユーザー (トークンで呼んだときはその持ち主)
    user: Option<SessionUser>,
    /// 毎日の監査の結果と AI の見立て (`/api/v1/audit/findings`、`/api/v1/audit/report`) を読めるか
    audit_findings: bool,
    /// 手動で遮断し、解除できるサーバー。画面にログインした管理者でなければ空
    control_hosts: Vec<String>,
}

#[derive(Serialize, ToSchema)]
struct SessionUser {
    name: String,
    role: Role,
}

#[derive(Deserialize, ToSchema)]
struct LoginBody {
    username: String,
    password: String,
}

/// 認証の状態
///
/// 画面が、ログインを求めるかどうかを決めるのに使う。認証なしで呼べる。
#[utoipa::path(
    get, path = "/api/v1/session", tag = "認証",
    responses((status = 200, body = SessionStatus))
)]
async fn session(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<SessionStatus> {
    let auth_required = state.auth.required().await?;
    let who = if auth_required {
        authenticate(&state.auth, &headers).await?
    } else {
        None
    };
    let authenticated = !auth_required || who.is_some();
    Ok(Json(SessionStatus {
        auth_required,
        authenticated,
        audit_findings: authenticated
            && (state.findings.as_ref()).is_some_and(|f| f.may_read(who.as_ref())),
        control_hosts: match (&state.control, &who) {
            (Some(control), Some(who)) if who.is_admin_on_screen() => {
                control.hosts().map(str::to_owned).collect()
            }
            _ => Vec::new(),
        },
        user: who.map(|w| SessionUser {
            name: w.name,
            role: w.role,
        }),
    }))
}

/// 画面のログイン
///
/// ユーザー名とパスワードが正しければ、セッションのクッキーを返す。セッションは最後に使ってから
/// 30 日、長くてもログインから 90 日で切れ、`serve` を再起動しても残る。ブラウザの画面のための入口で、スクリプトはトークンを
/// `Authorization` ヘッダーで送ればよい。
#[utoipa::path(
    post, path = "/api/v1/session", tag = "認証",
    request_body = LoginBody,
    responses(
        (status = 204, description = "ログインした。クッキーが付く"),
        (status = 400, body = ErrorBody, description = "本文の形が違う"),
        (status = 401, body = ErrorBody, description = "ユーザー名かパスワードが違う"),
        (status = 429, body = ErrorBody, description = "間違えた回数が多すぎる。`Retry-After` の秒だけ待つ"),
        (status = 503, body = ErrorBody, description = "混み合っている"),
    )
)]
async fn login(
    State(state): State<AppState>,
    peer: Peer,
    body: Result<Json<LoginBody>, JsonRejection>,
) -> axum::response::Result<Response> {
    let Json(body) = body.map_err(|_| {
        ApiError::bad_request("本文は {\"username\": \"…\", \"password\": \"…\"} の JSON にする")
    })?;
    if !state.auth.required().await.map_err(ApiError::from)? {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let login = state.auth.login(body.username.trim(), &body.password);
    match guess(&state, peer, login).await? {
        Some(id) => Ok((
            StatusCode::NO_CONTENT,
            [(
                header::SET_COOKIE,
                cookie(&id, SESSION_SECONDS, state.secure),
            )],
        )
            .into_response()),
        None => {
            // 続けて試す相手を少し待たせる
            tokio::time::sleep(Duration::from_millis(300)).await;
            Err(ApiError(
                StatusCode::UNAUTHORIZED,
                "ユーザー名かパスワードが違う".into(),
            )
            .into())
        }
    }
}

/// つないできた相手のアドレス
struct Peer(IpAddr);

impl<S: Send + Sync> FromRequestParts<S> for Peer {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>();
        Ok(Peer(
            peer.map_or(Ipv4Addr::UNSPECIFIED.into(), |p| p.0.ip()),
        ))
    }
}

/// パスワードを確かめる。同じ送信元が間違え続けていれば、確かめずに断る
async fn guess<T>(
    state: &AppState,
    Peer(peer): Peer,
    check: impl Future<Output = anyhow::Result<Option<T>>>,
) -> axum::response::Result<Option<T>> {
    if let Err(wait) = state.auth.attempts.start(peer) {
        let mut res = ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "間違えた回数が多すぎる。しばらく待ってから試す".into(),
        )
        .into_response();
        let wait = HeaderValue::from(wait.as_secs().max(1));
        res.headers_mut().insert(header::RETRY_AFTER, wait);
        return Err(res.into());
    }
    let done = check.await;
    if !matches!(done, Ok(None)) {
        state.auth.attempts.forgive(peer);
    }
    Ok(done.map_err(ApiError::from)?)
}

/// 画面のログアウト
#[utoipa::path(
    delete, path = "/api/v1/session", tag = "認証",
    responses((status = 204, description = "セッションを終えた"))
)]
async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    if let Some(id) = session_cookie(&headers) {
        state.auth.logout(id).await?;
    }
    Ok(clear_cookie(&state))
}

/// クッキーを消して 204 を返す
fn clear_cookie(state: &AppState) -> Response {
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, cookie("", 0, state.secure))],
    )
        .into_response()
}

/// 画面のファイル。知らないパスには index.html を返し、画面側が URL を読んで表示を決める。
async fn asset(method: Method, uri: Uri) -> Response {
    // 送る先のポートを間違えた相手 (受け口に送るつもりのサーバーなど) に、届いたと思わせない
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// つないだまま要求を送らない相手が、ほかの人の分の接続まで使い切れない
    #[tokio::test]
    async fn idle_connections_are_counted_and_closed() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let short = Duration::from_millis(400);
        // 答えの途中のものは、待つ長さを過ぎても切らない
        let slow = move || async move {
            tokio::time::sleep(short * 3).await;
            "done"
        };
        let router = Router::new().route("/", get(|| async { "ok" }));
        tokio::spawn(answer(
            listener,
            None,
            router.route("/slow", get(slow)),
            Slots::new(8, 2),
            (short, short),
            axum_server::Handle::new(),
        ));
        let ask = |text: &'static str| async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(text.as_bytes()).await.ok();
            let mut out = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
                .await
                .expect("切られない")
                .ok();
            String::from_utf8(out).unwrap()
        };
        let idle = [
            tokio::spawn(ask("")),
            tokio::spawn(ask("GET / HTTP/1.1\r\nhost: x\r\n")),
        ];
        tokio::time::sleep(short / 2).await;
        let get = "GET / HTTP/1.1\r\nhost: x\r\n\r\n";
        assert_eq!(ask(get).await, "", "1 つのアドレスから 2 つまで");
        for idle in idle {
            assert!(!idle.await.unwrap().contains("200 OK"));
        }
        // 切られた分の枠は戻り、答えた後に次を送らない接続も切られる
        assert!(ask(get).await.ends_with("ok"));
        let slow = ask("GET /slow HTTP/1.1\r\nhost: x\r\n\r\n").await;
        assert!(slow.ends_with("done"), "{slow}");
    }

    #[test]
    fn reads_host_names() {
        assert_eq!(host_name("localhost:8317"), "localhost");
        assert_eq!(host_name("[::1]:8317"), "::1");
        assert_eq!(host_name("100.64.0.1"), "100.64.0.1");
        assert_eq!(host_name("evil.example"), "evil.example");
    }
}
