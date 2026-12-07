use serde::Serialize;
use worker::*;

#[derive(Serialize)]
struct ApiMessage<'a> {
    success: bool,
    message: &'a str,
}

fn json<T: Serialize>(value: &T, status: u16) -> Result<Response> {
    let mut response = Response::from_json(value)?;
    response = response.with_status(status);
    response.headers_mut().set("Cache-Control", "no-store")?;
    response
        .headers_mut()
        .set("X-Content-Type-Options", "nosniff")?;
    response.headers_mut().set("X-Frame-Options", "DENY")?;
    response
        .headers_mut()
        .set("Referrer-Policy", "strict-origin-when-cross-origin")?;
    Ok(response)
}

#[event(fetch)]
pub async fn main(request: Request, env: Env, _ctx: Context) -> Result<Response> {
    let path = request.path();
    let method = request.method();

    // This endpoint verifies the Rust runtime and D1 binding without reading
    // or changing user records. It is intended for isolated preview testing.
    if path == "/_rust/health" && method == Method::Get {
        let db = env.d1("DB")?;
        let row = db
            .prepare("SELECT 1 AS ready")
            .first::<serde_json::Value>(None)
            .await?;
        let ready = row.is_some();
        return json(
            &ApiMessage {
                success: ready,
                message: if ready {
                    "Rust Worker and D1 binding are ready."
                } else {
                    "D1 health check failed."
                },
            },
            if ready { 200 } else { 503 },
        );
    }

    // Do not silently accept application traffic until each existing route
    // has been ported and parity-tested against the current preview Worker.
    json(
        &ApiMessage {
            success: false,
            message: "Rust migration is in progress. Existing application routes remain on the current preview Worker.",
        },
        503,
    )
}
