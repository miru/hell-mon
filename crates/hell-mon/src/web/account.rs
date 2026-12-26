//! 自分のアカウント (`/api/v1/account`) と、ユーザーの管理 (`/api/v1/users`)。
//!
//! どちらも画面のログイン (セッションのクッキー) からだけ使える。API のトークンでは使えないので、
//! MCP などに渡したトークンが漏れても、パスワードやほかのトークンは変えられない。

use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, put};
use axum::{Json, Router};
use serde::Deserialize;
use utoipa::ToSchema;

use super::{clear_cookie, guess, ApiError, ApiResult, AppState, ErrorBody, Peer};
use crate::auth::{NewToken, Principal, Role, TokenInfo, UserInfo, Via};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/account", get(me))
        .route("/account/password", put(change_password))
        .route("/account/sessions", delete(end_my_sessions))
        .route("/account/tokens", get(my_tokens).post(add_my_token))
        .route("/account/tokens/{id}", delete(remove_my_token))
        .route("/users", get(users).post(add_user))
        .route("/users/{name}", patch(update_user).delete(remove_user))
        .route("/users/{name}/tokens", get(user_tokens))
        .route("/users/{name}/tokens/{id}", delete(remove_user_token))
        .route("/users/{name}/sessions", delete(end_user_sessions))
}

/// 画面のログインで通った相手
pub(super) struct Me(Principal);

impl<S: Send + Sync> FromRequestParts<S> for Me {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        match parts.extensions.get::<Principal>() {
            Some(who) if matches!(who.via, Via::Session(_)) => Ok(Me(who.clone())),
            Some(_) => Err(ApiError::forbidden(
                "アカウントの操作は画面のログインからだけできる (トークンではできない)",
            )),
            None => Err(ApiError::forbidden(
                "ユーザーがまだいない。サーバーで hell-mon user add <名前> を実行して作る",
            )),
        }
    }
}

/// 画面のログインで通った管理者
pub(super) struct AdminUser(pub(super) Principal);

impl<S: Send + Sync> FromRequestParts<S> for AdminUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let Me(who) = Me::from_request_parts(parts, state).await?;
        if !who.is_admin() {
            return Err(ApiError::forbidden("管理者だけができる"));
        }
        Ok(AdminUser(who))
    }
}

pub(super) fn body<T>(body: Result<Json<T>, JsonRejection>, shape: &str) -> Result<T, ApiError> {
    body.map(|Json(b)| b)
        .map_err(|_| ApiError::bad_request(format!("本文は {shape} の JSON にする")))
}

// ---- 自分のアカウント

/// 自分のアカウント
#[utoipa::path(
    get, path = "/api/v1/account", tag = "アカウント",
    responses(
        (status = 200, body = UserInfo),
        (status = 403, body = ErrorBody, description = "画面のログインではない"),
    )
)]
pub(super) async fn me(State(state): State<AppState>, Me(who): Me) -> ApiResult<UserInfo> {
    Ok(Json(state.auth.user(&who.name).await?))
}

#[derive(Deserialize, ToSchema)]
pub(super) struct PasswordBody {
    /// いまのパスワード
    current: String,
    /// 新しいパスワード (8 文字以上)
    new: String,
}

/// 自分のパスワードを変える
///
/// ほかの端末のセッションは終わり、いま使っているものは残る。
#[utoipa::path(
    put, path = "/api/v1/account/password", tag = "アカウント",
    request_body = PasswordBody,
    responses(
        (status = 204, description = "変えた"),
        (status = 400, body = ErrorBody, description = "いまのパスワードが違う、新しいものが短い"),
        (status = 429, body = ErrorBody, description = "間違えた回数が多すぎる。`Retry-After` の秒だけ待つ"),
    )
)]
pub(super) async fn change_password(
    State(state): State<AppState>,
    Me(who): Me,
    peer: Peer,
    b: Result<Json<PasswordBody>, JsonRejection>,
) -> axum::response::Result<StatusCode> {
    let b = body(b, "{\"current\": \"…\", \"new\": \"…\"}")?;
    let change = async {
        let done = state.auth.change_own_password(&who, &b.current, &b.new);
        Ok(done.await?.then_some(()))
    };
    if guess(&state, peer, change).await?.is_none() {
        return Err(ApiError::bad_request("いまのパスワードが違う").into());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// すべての端末からログアウトする
///
/// いま使っているものも含め、自分のセッションをすべて終える。トークンはそのまま。
#[utoipa::path(
    delete, path = "/api/v1/account/sessions", tag = "アカウント",
    responses((status = 204, description = "すべてのセッションを終えた"))
)]
pub(super) async fn end_my_sessions(
    State(state): State<AppState>,
    Me(who): Me,
) -> Result<Response, ApiError> {
    state.auth.end_sessions(&who.name, None).await?;
    Ok(clear_cookie(&state))
}

/// 自分のトークンの一覧
#[utoipa::path(
    get, path = "/api/v1/account/tokens", tag = "アカウント",
    responses((status = 200, body = [TokenInfo]))
)]
pub(super) async fn my_tokens(
    State(state): State<AppState>,
    Me(who): Me,
) -> ApiResult<Vec<TokenInfo>> {
    Ok(Json(state.auth.tokens(Some(&who.name)).await?))
}

#[derive(Deserialize, ToSchema)]
pub(super) struct TokenBody {
    /// 何に使うトークンか分かる名前 (英小文字、数字、- と _)
    name: String,
}

/// 自分のトークンを作る
///
/// 答えの `token` がトークンそのもの。このときにしか見られない。
#[utoipa::path(
    post, path = "/api/v1/account/tokens", tag = "アカウント",
    request_body = TokenBody,
    responses(
        (status = 201, body = NewToken),
        (status = 400, body = ErrorBody, description = "名前に使えない文字がある"),
        (status = 409, body = ErrorBody, description = "同じ名前のトークンがもうある"),
    )
)]
pub(super) async fn add_my_token(
    State(state): State<AppState>,
    Me(who): Me,
    b: Result<Json<TokenBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    let b = body(b, "{\"name\": \"…\"}")?;
    let made = state.auth.add_token(&who.name, b.name.trim()).await?;
    Ok((StatusCode::CREATED, Json(made)).into_response())
}

/// 自分のトークンを消す
#[utoipa::path(
    delete, path = "/api/v1/account/tokens/{id}", tag = "アカウント",
    params(("id" = i64, Path, description = "トークンの id")),
    responses(
        (status = 204, description = "消した。もう通らない"),
        (status = 404, body = ErrorBody, description = "自分のトークンに無い"),
    )
)]
pub(super) async fn remove_my_token(
    State(state): State<AppState>,
    Me(who): Me,
    Path(id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    state.auth.remove_token(&who.name, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- ユーザーの管理 (管理者だけ)

/// ユーザーの一覧
#[utoipa::path(
    get, path = "/api/v1/users", tag = "ユーザー",
    responses(
        (status = 200, body = [UserInfo]),
        (status = 403, body = ErrorBody, description = "管理者ではない"),
    )
)]
pub(super) async fn users(State(state): State<AppState>, _: AdminUser) -> ApiResult<Vec<UserInfo>> {
    Ok(Json(state.auth.users().await?))
}

#[derive(Deserialize, ToSchema)]
pub(super) struct NewUserBody {
    /// ユーザー名 (英小文字、数字、- と _)
    name: String,
    role: Role,
    /// 最初のパスワード (8 文字以上)
    password: String,
}

/// ユーザーを作る
#[utoipa::path(
    post, path = "/api/v1/users", tag = "ユーザー",
    request_body = NewUserBody,
    responses(
        (status = 201, body = UserInfo),
        (status = 400, body = ErrorBody, description = "名前に使えない文字がある、パスワードが短い"),
        (status = 409, body = ErrorBody, description = "同じ名前のユーザーがもういる"),
    )
)]
pub(super) async fn add_user(
    State(state): State<AppState>,
    _: AdminUser,
    b: Result<Json<NewUserBody>, JsonRejection>,
) -> Result<Response, ApiError> {
    let b = body(
        b,
        "{\"name\": \"…\", \"role\": \"admin|viewer\", \"password\": \"…\"}",
    )?;
    let name = b.name.trim();
    state.auth.add_user(name, b.role, Some(&b.password)).await?;
    Ok((StatusCode::CREATED, Json(state.auth.user(name).await?)).into_response())
}

#[derive(Deserialize, ToSchema)]
pub(super) struct UpdateUserBody {
    /// 役割を変える
    role: Option<Role>,
    /// true で止める (セッションは終わり、トークンは通らなくなる)、false で戻す
    disabled: Option<bool>,
    /// パスワードを決め直す (そのユーザーのセッションはすべて終わる)
    password: Option<String>,
}

/// ユーザーを変える
///
/// 書いた項目だけを変える。止めていない管理者がほかにいなければ、閲覧者にも、止めることもできない。
#[utoipa::path(
    patch, path = "/api/v1/users/{name}", tag = "ユーザー",
    params(("name" = String, Path, description = "ユーザー名")),
    request_body = UpdateUserBody,
    responses(
        (status = 200, body = UserInfo),
        (status = 404, body = ErrorBody, description = "そのユーザーはいない"),
        (status = 409, body = ErrorBody, description = "最後の管理者"),
    )
)]
pub(super) async fn update_user(
    State(state): State<AppState>,
    _: AdminUser,
    Path(name): Path<String>,
    b: Result<Json<UpdateUserBody>, JsonRejection>,
) -> ApiResult<UserInfo> {
    let b = body(
        b,
        "{\"role\": \"admin|viewer\", \"disabled\": true|false, \"password\": \"…\"} (どれも省ける)",
    )?;
    // 先に誤りやすいものを確かめ、途中まで変えて失敗することを減らす
    if let Some(password) = &b.password {
        crate::auth::check_password(password)?;
    }
    state.auth.user(&name).await?;
    if let Some(role) = b.role {
        state.auth.set_role(&name, role).await?;
    }
    if let Some(disabled) = b.disabled {
        state.auth.set_disabled(&name, disabled).await?;
    }
    if let Some(password) = &b.password {
        state.auth.set_password(&name, password).await?;
    }
    Ok(Json(state.auth.user(&name).await?))
}

/// ユーザーを消す
///
/// そのユーザーのトークンとセッションも消える。自分と、最後の管理者は消せない。
#[utoipa::path(
    delete, path = "/api/v1/users/{name}", tag = "ユーザー",
    params(("name" = String, Path, description = "ユーザー名")),
    responses(
        (status = 204, description = "消した"),
        (status = 404, body = ErrorBody, description = "そのユーザーはいない"),
        (status = 409, body = ErrorBody, description = "自分か、最後の管理者"),
    )
)]
pub(super) async fn remove_user(
    State(state): State<AppState>,
    AdminUser(who): AdminUser,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    if name == who.name {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "自分は消せない。ほかの管理者に頼む".into(),
        ));
    }
    state.auth.remove_user(&name).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// そのユーザーのトークンの一覧
#[utoipa::path(
    get, path = "/api/v1/users/{name}/tokens", tag = "ユーザー",
    params(("name" = String, Path, description = "ユーザー名")),
    responses((status = 200, body = [TokenInfo]))
)]
pub(super) async fn user_tokens(
    State(state): State<AppState>,
    _: AdminUser,
    Path(name): Path<String>,
) -> ApiResult<Vec<TokenInfo>> {
    Ok(Json(state.auth.tokens(Some(&name)).await?))
}

/// そのユーザーのトークンを消す
#[utoipa::path(
    delete, path = "/api/v1/users/{name}/tokens/{id}", tag = "ユーザー",
    params(
        ("name" = String, Path, description = "ユーザー名"),
        ("id" = i64, Path, description = "トークンの id"),
    ),
    responses(
        (status = 204, description = "消した"),
        (status = 404, body = ErrorBody, description = "そのユーザーにそのトークンは無い"),
    )
)]
pub(super) async fn remove_user_token(
    State(state): State<AppState>,
    _: AdminUser,
    Path((name, id)): Path<(String, i64)>,
) -> Result<StatusCode, ApiError> {
    state.auth.remove_token(&name, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// そのユーザーをすべての端末からログアウトさせる
#[utoipa::path(
    delete, path = "/api/v1/users/{name}/sessions", tag = "ユーザー",
    params(("name" = String, Path, description = "ユーザー名")),
    responses((status = 204, description = "すべてのセッションを終えた"))
)]
pub(super) async fn end_user_sessions(
    State(state): State<AppState>,
    _: AdminUser,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    state.auth.end_sessions(&name, None).await?;
    Ok(StatusCode::NO_CONTENT)
}
