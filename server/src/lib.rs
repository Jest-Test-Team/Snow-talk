//! Snow-talk relay on Cloudflare Workers.
//!
//! * `GET /pow`   (header `x-snow-bucket: <b>`)     → proof-of-work challenge (57 raw bytes)
//! * `GET /match` (subprotocols `snowtalk.v1, b.<b>`) → WebSocket to the Matchmaker shard
//!   (or `snowtalk.v1, b.254, r.<rv>` → the private shard of a passphrase rendezvous;
//!   `/pow` then takes header `x-snow-rv: <rv>` instead of a bucket)
//! * `GET /room`  (subprotocols `snowtalk.v1, t.<ticket>`) → WebSocket to the ChatRoom
//! * `POST /tokens/vip` → exchange an App Store purchase for blind VIP tokens
//! * `GET /config`, `GET /catalog` → the offline-signed remote config and the
//!   sponsor catalog, served verbatim from R2. The relay holds no signing key: it
//!   can withhold a config but not forge one (see `snow-config`).
//!
//! Buckets and tickets travel in headers, never in the URL. URLs end up in edge
//! analytics, and the two tickets of a room share the room ID, so a ticket in the
//! URL would let anyone with log access link the two peers' IPs.
//!
//! Logging policy: never log payloads, IPs, tickets or room IDs. Only lifecycle
//! events (`room_created`, `room_closed`, ...) are logged, and the log line's own
//! timestamp is the only time information.
pub mod iap;
pub mod ticket;

#[cfg(target_arch = "wasm32")]
mod matchmaker;
#[cfg(target_arch = "wasm32")]
mod nullifiers;
#[cfg(target_arch = "wasm32")]
mod room;
#[cfg(target_arch = "wasm32")]
mod util;
#[cfg(target_arch = "wasm32")]
mod vip;

#[cfg(target_arch = "wasm32")]
pub use {matchmaker::Matchmaker, nullifiers::Nullifiers, room::ChatRoom, vip::Redemptions};

/// WebSocket subprotocol both sides must agree on.
pub const PROTOCOL: &str = "snowtalk.v1";

/// Bucket value meaning "random matching, no interest tag".
pub const RANDOM_BUCKET: u8 = 255;
/// Bucket value of a passphrase rendezvous shard (see [`parse_rv`]).
pub const RENDEZVOUS_BUCKET: u8 = 254;

/// A rendezvous ID: 16 bytes, hex. Clients derive it from the shared passphrase
/// with a slow KDF; the relay only ever sees this hash, never the passphrase.
pub fn parse_rv(s: Option<&str>) -> Option<[u8; 16]> {
    let s = s?;
    let mut out = [0u8; 16];
    (s.len() == 32 && hex::decode_to_slice(s, &mut out).is_ok()).then_some(out)
}
/// Bind a PoW challenge to one rendezvous shard: the first 8 bytes of `rand`
/// carry the rendezvous prefix, so a solution can't be replayed in another one.
pub fn bind_rv(rand: &mut [u8; 16], rv: &[u8; 16]) {
    rand[..8].copy_from_slice(&rv[..8]);
    rand[15] = RENDEZVOUS_BUCKET;
}

/// Bucket the PoW challenge is bound to (stored in the last byte of `rand`) so a
/// solution can't be replayed across matchmaker shards.
pub fn bind_bucket(rand: &mut [u8; 16], bucket: u8) {
    rand[15] = bucket;
}
pub fn parse_bucket(q: Option<&str>) -> Option<u8> {
    match q {
        None | Some("") => Some(RANDOM_BUCKET),
        Some(s) => s
            .parse::<u8>()
            .ok()
            .filter(|b| *b < 64 || *b == RANDOM_BUCKET),
    }
}

#[cfg(target_arch = "wasm32")]
mod entry {
    use super::*;
    use crate::util::*;
    use worker::*;

    #[event(fetch)]
    async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
        console_error_panic_hook::set_once();
        let path = req.url()?.path().to_string();
        match (req.method(), path.as_str()) {
            (Method::Get, "/pow") => {
                let mut rand = random_bytes::<16>();
                if let Some(rv) = req.headers().get("x-snow-rv")? {
                    let Some(rv) = parse_rv(Some(&rv)) else {
                        return Response::error("bad rendezvous", 400);
                    };
                    bind_rv(&mut rand, &rv);
                } else {
                    let b = req.headers().get("x-snow-bucket")?;
                    let Some(bucket) = parse_bucket(b.as_deref()) else {
                        return Response::error("bad bucket", 400);
                    };
                    bind_bucket(&mut rand, bucket);
                }
                let difficulty = env
                    .var("POW_DIFFICULTY")
                    .ok()
                    .and_then(|v| v.to_string().parse().ok())
                    .unwrap_or(23);
                let c = snow_pow::Challenge::issue(
                    &secret(&env, "POW_KEY")?,
                    now_secs(),
                    difficulty,
                    rand,
                );
                let headers = Headers::new();
                headers.set("content-type", "application/octet-stream")?;
                headers.set("cache-control", "no-store")?;
                Ok(Response::from_bytes(c.to_bytes().to_vec())?.with_headers(headers))
            }
            (Method::Get, "/match") => {
                require_upgrade(&req)?;
                let ns = env.durable_object("MATCHMAKER")?;
                let headers = upgrade_headers()?;
                let stub = if let Some(rv) = protocol_param(&req, "r.")? {
                    // Passphrase rendezvous: a shard of its own, so only people
                    // who typed the same passphrase can meet there.
                    let Some(rv) = parse_rv(Some(&rv)) else {
                        return Response::error("bad rendezvous", 400);
                    };
                    let rv = hex::encode(rv);
                    headers.set("x-snow-bucket", &RENDEZVOUS_BUCKET.to_string())?;
                    headers.set("x-snow-rv", &rv)?;
                    ns.id_from_name(&format!("mm:rv:{rv}"))?.get_stub()?
                } else {
                    let Some(bucket) = parse_bucket(protocol_param(&req, "b.")?.as_deref())
                    else {
                        return Response::error("bad bucket", 400);
                    };
                    headers.set("x-snow-bucket", &bucket.to_string())?;
                    ns.id_from_name(&format!("mm:tw:{bucket}"))?.get_stub()?
                };
                let fwd = Request::new_with_init(
                    "https://mm/",
                    RequestInit::new().with_headers(headers),
                )?;
                stub.fetch_with_request(fwd).await
            }
            (Method::Get, "/room") => {
                require_upgrade(&req)?;
                let key = secret(&env, "TICKET_KEY")?;
                let raw = protocol_param(&req, "t.")?.unwrap_or_default();
                let Some(t) = ticket::Ticket::verify(&key, &raw, now_ms()) else {
                    return Response::error("bad ticket", 403);
                };
                let ns = env.durable_object("CHATROOM")?;
                let stub = ns.id_from_string(&t.room_hex())?.get_stub()?;
                let headers = upgrade_headers()?;
                headers.set("x-snow-slot", &t.slot.to_string())?;
                headers.set("x-snow-kind", &(t.kind as u8).to_string())?;
                headers.set("x-snow-gen", &t.gen.to_string())?;
                headers.set("x-snow-flags", &t.flags.to_string())?;
                let fwd = Request::new_with_init(
                    "https://room/",
                    RequestInit::new().with_headers(headers),
                )?;
                stub.fetch_with_request(fwd).await
            }
            (Method::Post, "/tokens/vip") => vip::handle(req, &env).await,
            (Method::Get, "/config") => public_object(&env, "config.bin").await,
            (Method::Get, "/catalog") => public_object(&env, "catalog.json").await,
            _ => Response::error("not found", 404),
        }
    }

    /// Same bytes for everyone, so they may be cached anywhere.
    async fn public_object(env: &Env, key: &str) -> Result<Response> {
        let Some(obj) = env.bucket("PUBLIC")?.get(key).execute().await? else {
            return Response::error("not found", 404);
        };
        let Some(body) = obj.body() else {
            return Response::error("not found", 404);
        };
        let headers = Headers::new();
        headers.set("content-type", "application/octet-stream")?;
        headers.set("cache-control", "public, max-age=300")?;
        Ok(Response::from_bytes(body.bytes().await?)?.with_headers(headers))
    }

    /// Read `<prefix><value>` from the offered subprotocols; `snowtalk.v1` must be offered.
    fn protocol_param(req: &Request, prefix: &str) -> Result<Option<String>> {
        let offered = req
            .headers()
            .get("sec-websocket-protocol")?
            .unwrap_or_default();
        let mut parts = offered.split(',').map(str::trim);
        if !parts.clone().any(|p| p == PROTOCOL) {
            return Err(Error::RustError("missing subprotocol".into()));
        }
        Ok(parts
            .find_map(|p| p.strip_prefix(prefix))
            .map(str::to_string))
    }

    fn require_upgrade(req: &Request) -> Result<()> {
        match req.headers().get("upgrade")? {
            Some(v) if v.eq_ignore_ascii_case("websocket") => Ok(()),
            _ => Err(Error::RustError("expected websocket".into())),
        }
    }

    /// Only the upgrade header is forwarded to the DOs; client headers (and with
    /// them any IP or UA information) never reach DO code.
    fn upgrade_headers() -> Result<Headers> {
        let h = Headers::new();
        h.set("upgrade", "websocket")?;
        Ok(h)
    }
}
