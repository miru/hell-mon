//! 手動の遮断と解除 (`/api/v1/blocks/control`)。
//!
//! 画面にログインした管理者だけが使える。トークンでは使えないので、MCP などに渡したトークンからは、
//! 遮断も解除もできない。ほかのページからの要求は [`super::guard`] とクッキーの `SameSite` が防ぐ。

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};

use super::account::{body, AdminUser};
use super::{ApiError, ApiResult, AppState, ErrorBody, Params};
use crate::blocks::{Block, BlockArgs, BlockSearch, Mechanism};
use crate::control::{
    parse_target, show, Control, Order, OrderError, OrderResult, BLOCK_HOURS, DEFAULT_HOURS,
};
use crate::prior_use::PriorUse;
use crate::query::TimeRange;

const WEEK: i64 = 7 * 24 * 3600;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/blocks/control", get(check))
        .route("/blocks/control/block", post(block))
        .route("/blocks/control/unblock", post(unblock))
        .route("/blocks/control/release", post(release))
}

impl From<OrderError> for ApiError {
    fn from(e: OrderError) -> Self {
        match e {
            OrderError::Invalid(message) => ApiError::bad_request(message),
            OrderError::Busy => ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "ほかの遮断か解除が終わるのを待っている。少し待って、もう一度行う".into(),
            ),
            OrderError::Other(e) => ApiError::from(e),
        }
    }
}

fn enabled(state: &AppState) -> Result<Arc<Control>, ApiError> {
    let control = state.control.clone();
    control.ok_or_else(|| ApiError::not_found("手動の遮断は使えない。設定に [manual_block] が無い"))
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

#[derive(IntoParams)]
#[into_params(parameter_in = Query)]
#[allow(dead_code)]
pub(super) struct CheckParams {
    /// 1 つのアドレスか、/24 (IPv6 は /64)
    target: String,
}

/// 遮断する前に確かめること
#[derive(Serialize, ToSchema)]
pub(super) struct ControlCheck {
    /// 読み取った相手
    target: String,
    /// 国と組織 (GeoIP による推定)。範囲では、先頭のアドレスのもの
    country_code: Option<String>,
    country: Option<String>,
    asn: Option<u32>,
    org: Option<String>,
    hosts: Vec<HostCheck>,
    /// 選べる長さの上限と既定 (時間)
    max_hours: u32,
    default_hours: u32,
}

/// 命じられるサーバー 1 つ
#[derive(Serialize, ToSchema)]
pub(super) struct HostCheck {
    host: String,
    /// この 7 日に正常に使えていた記録。あれば、正規の利用者かもしれない
    prior_use: Vec<PriorUse>,
    /// この相手か、それと重なる範囲の、いま効いている遮断
    active: Vec<ActiveBlock>,
}

#[derive(Serialize, ToSchema)]
pub(super) struct ActiveBlock {
    mechanism: Mechanism,
    target: String,
    expires_at: Option<String>,
}

impl From<Block> for ActiveBlock {
    fn from(b: Block) -> Self {
        ActiveBlock {
            mechanism: b.mechanism,
            target: b.target,
            expires_at: b.expires_at,
        }
    }
}

/// 遮断する前に、相手を確かめる
///
/// 国、組織、サーバーごとの「前から正常に使えていたか」と、いま効いている遮断を返す。何も変えない。
#[utoipa::path(
    get, path = "/api/v1/blocks/control", tag = "手動の遮断",
    params(CheckParams),
    responses(
        (status = 200, body = ControlCheck),
        (status = 400, body = ErrorBody, description = "遮断できない相手"),
        (status = 403, body = ErrorBody, description = "画面にログインした管理者ではない"),
        (status = 404, body = ErrorBody, description = "設定に `[manual_block]` が無い"),
    )
)]
pub(super) async fn check(
    State(state): State<AppState>,
    _: AdminUser,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<ControlCheck> {
    let control = enabled(&state)?;
    let mut params = Params(params);
    let target = parse_target(&params.take("target").unwrap_or_default())?;
    params.finish()?;
    let search = BlockSearch::new(BlockArgs {
        ip: Some(target.to_string()),
        mechanism: Some("webscan,portscan,manual".into()),
        status: Some("active".into()),
        ..BlockArgs::default()
    })?;
    let now = now();
    let range = TimeRange {
        from: now - WEEK,
        to: now + 1,
    };
    let page = state.queries.blocks(range, &search, now).await?;
    let mut active: BTreeMap<String, Vec<ActiveBlock>> = BTreeMap::new();
    for mut block in page.blocks {
        if let Some(host) = block.host.take() {
            active.entry(host).or_default().push(block.into());
        }
    }
    let mut hosts = Vec::new();
    for host in control.hosts() {
        let prior_use = state
            .queries
            .prior_use(Some(host), target, now * 1000, false);
        hosts.push(HostCheck {
            prior_use: prior_use.await?,
            active: active.remove(host).unwrap_or_default(),
            host: host.to_owned(),
        });
    }
    let origin = state
        .geo
        .origins(&[target.addr()])
        .pop()
        .unwrap_or_default();
    let (country_code, country) = origin
        .place
        .map(|p| (p.country_code, p.country))
        .unwrap_or_default();
    let (asn, org) = origin.network.map(|n| (n.asn, n.org)).unzip();
    Ok(Json(ControlCheck {
        target: show(&target),
        country_code,
        country,
        asn,
        org: org.flatten(),
        hosts,
        max_hours: *BLOCK_HOURS.end(),
        default_hours: DEFAULT_HOURS,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ManualBlockBody {
    /// 遮断するサーバー (`/session` の `control_hosts`)
    host: String,
    /// 1 つのアドレスか、/24 (IPv6 は /64)
    target: String,
    /// 遮断の長さ (時間)。1 から 168。過ぎるとサーバーが自分で外す
    hours: u32,
    /// なぜ遮断するか (200 文字まで)
    note: String,
    /// 前から正常に使えていた相手だと知ったうえで遮断する
    #[serde(default)]
    confirmed: bool,
}

/// 手動で遮断する
///
/// サーバーに SSH で命じ、効いたかどうかを返す。サーバーが断ったときと、答えが無いときも 200 で、
/// `state` と `message` で分かる。
#[utoipa::path(
    post, path = "/api/v1/blocks/control/block", tag = "手動の遮断",
    request_body = ManualBlockBody,
    responses(
        (status = 200, body = OrderResult),
        (status = 400, body = ErrorBody, description = "遮断できない相手、長さ、サーバー"),
        (status = 403, body = ErrorBody, description = "画面にログインした管理者ではない"),
        (status = 404, body = ErrorBody, description = "設定に `[manual_block]` が無い"),
        (status = 409, body = ErrorBody, description = "前から正常に使えていた相手。`confirmed` を付けると遮断する"),
        (status = 503, body = ErrorBody, description = "混み合っている"),
    )
)]
pub(super) async fn block(
    State(state): State<AppState>,
    AdminUser(who): AdminUser,
    b: Result<Json<ManualBlockBody>, JsonRejection>,
) -> ApiResult<OrderResult> {
    let control = enabled(&state)?;
    let b = body(
        b,
        "{\"host\": \"…\", \"target\": \"…\", \"hours\": 24, \"note\": \"…\", \"confirmed\": false}",
    )?;
    let order = Order::block(&b.host, &b.target, b.hours, &b.note, &who.name)?;
    if !b.confirmed {
        let queries = &state.queries;
        let used = queries.prior_use(Some(order.host()), order.target(), now() * 1000, false);
        if !used.await?.is_empty() {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "前から正常に使えていた相手。正規の利用者でないと確かめてから、もう一度行う".into(),
            ));
        }
    }
    Ok(Json(control.send(order).await?))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct UnblockBody {
    host: String,
    /// 遮断したときと同じ相手
    target: String,
    /// メモ (200 文字まで。省ける)
    #[serde(default)]
    note: String,
}

/// 手動の遮断を外す
///
/// 外したあとも、ほかの仕組みが止めていれば `covered` で分かる。
#[utoipa::path(
    post, path = "/api/v1/blocks/control/unblock", tag = "手動の遮断",
    request_body = UnblockBody,
    responses(
        (status = 200, body = OrderResult),
        (status = 400, body = ErrorBody, description = "相手かサーバーの誤り"),
        (status = 403, body = ErrorBody, description = "画面にログインした管理者ではない"),
        (status = 404, body = ErrorBody, description = "設定に `[manual_block]` が無い"),
        (status = 503, body = ErrorBody, description = "混み合っている"),
    )
)]
pub(super) async fn unblock(
    State(state): State<AppState>,
    AdminUser(who): AdminUser,
    b: Result<Json<UnblockBody>, JsonRejection>,
) -> ApiResult<OrderResult> {
    let control = enabled(&state)?;
    let b = body(b, "{\"host\": \"…\", \"target\": \"…\", \"note\": \"…\"}")?;
    let order = Order::unblock(&b.host, &b.target, &b.note, &who.name)?;
    Ok(Json(control.send(order).await?))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ReleaseBody {
    host: String,
    /// 自動遮断された相手。1 つのアドレスか /24。IPv6 は /64 だけ
    target: String,
    /// 外しておく長さ (時間)。1 から 24。このあいだは、また自動で遮断されてもすぐに外す
    hours: u32,
    /// メモ (200 文字まで。省ける)
    #[serde(default)]
    note: String,
}

/// 自動遮断から外す
///
/// Web の探査 (webscan) とポートの走査 (portscan) の遮断だけ。一覧による遮断 (scanblock、geoblock) は
/// 外せず、`covered` で分かる。ずっと遮断しないようにするには、サーバーの設定に書く。
#[utoipa::path(
    post, path = "/api/v1/blocks/control/release", tag = "手動の遮断",
    request_body = ReleaseBody,
    responses(
        (status = 200, body = OrderResult),
        (status = 400, body = ErrorBody, description = "相手、長さ、サーバーの誤り"),
        (status = 403, body = ErrorBody, description = "画面にログインした管理者ではない"),
        (status = 404, body = ErrorBody, description = "設定に `[manual_block]` が無い"),
        (status = 503, body = ErrorBody, description = "混み合っている"),
    )
)]
pub(super) async fn release(
    State(state): State<AppState>,
    AdminUser(who): AdminUser,
    b: Result<Json<ReleaseBody>, JsonRejection>,
) -> ApiResult<OrderResult> {
    let control = enabled(&state)?;
    let b = body(
        b,
        "{\"host\": \"…\", \"target\": \"…\", \"hours\": 24, \"note\": \"…\"}",
    )?;
    let order = Order::release(&b.host, &b.target, b.hours, &b.note, &who.name)?;
    Ok(Json(control.send(order).await?))
}
