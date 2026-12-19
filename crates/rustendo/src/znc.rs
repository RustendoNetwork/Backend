//! Nintendo Switch Online app room service (`api-lp1.znc.srv.nintendo.net`, `/v1/NX/...`). Titles
//! with app voice chat (ACNH, Mario Kart 8 Deluxe's friend rooms, ...) ask it for a token before a
//! room opens, and wait for the answer: Mario Kart 8 Deluxe shows no host lobby until it comes, and
//! ACNH asks when its gates open. Neither tolerates a failed connection.
//! Served on the dauth listener (console-facing, same certificate); sni_router routes the host there.
//!
//! shortcut: every player gets "User not found" (9408): the answer ACNH got from the live service in
//! a capture for a player who never linked the app, and carried on after, without voice chat.
//! activateRoom, ping, setVoiceChatChannel, setRoomStatus and deactivateRoom (NintendoClients
//! ZNC-Server) are only asked after a token; build them when Rustendo has app voice chat.

use axum::{Router, http::header, response::IntoResponse, routing::post};

pub fn routes() -> Router {
    Router::new().route("/v1/NX/getToken", post(get_token))
}

async fn get_token() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/json")], r#"{"errorMessage":"User not found.","status":9408}"#)
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::{Request, StatusCode}};
    use tower::ServiceExt;

    #[tokio::test]
    async fn get_token_answers_user_not_found() {
        let req = Request::post("/v1/NX/getToken").body(Body::empty()).unwrap();
        let res = super::routes().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "answered, not refused: the room waits for it");
        let body = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], br#"{"errorMessage":"User not found.","status":9408}"#);
    }
}
