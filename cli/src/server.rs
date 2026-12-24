use crate::Result;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use pqrkit::Keyring;
use serde::Deserialize;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

const MAX_BODY: usize = 64 << 20;
const MIN_TOKEN_LEN: usize = 32;

struct Service {
    keyring: Keyring,
    seal_token: String,
    open_token: String,
    opens_per_second: u32,
    window: Mutex<(Instant, u32)>,
}

#[derive(Deserialize)]
struct Params {
    #[serde(default)]
    context: String,
}

type Reply = std::result::Result<Vec<u8>, StatusCode>;

#[tokio::main]
pub async fn run(keyring: Keyring, port: u16) -> Result<()> {
    let opens_per_second =
        std::env::var("PQRKIT_OPENS_PER_SECOND").map_or(Ok(1000), |value| value.parse())?;
    let service = Arc::new(Service {
        keyring,
        seal_token: token("PQRKIT_SEAL_TOKEN")?,
        open_token: token("PQRKIT_OPEN_TOKEN")?,
        opens_per_second,
        window: Mutex::new((Instant::now(), 0)),
    });
    let app = Router::new()
        .route("/public-key", get(public_key))
        .route("/seal", post(seal))
        .route("/open", post(open))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(service);
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    eprintln!("listening on http://{}", listener.local_addr()?);
    Ok(axum::serve(listener, app).await?)
}

fn token(name: &str) -> Result<String> {
    std::env::var(name)
        .ok()
        .filter(|token| token.len() >= MIN_TOKEN_LEN)
        .ok_or_else(|| format!("set {name} to at least {MIN_TOKEN_LEN} random characters").into())
}

async fn public_key(State(service): State<Arc<Service>>, headers: HeaderMap) -> Reply {
    authorize(&headers, &service.seal_token)?;
    Ok(service.keyring.public_key().to_vec())
}

async fn seal(
    State(service): State<Arc<Service>>,
    query: Query<Params>,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let result = authorize(&headers, &service.seal_token)
        .map(|()| service.keyring.seal(&body, query.context.as_bytes()));
    audit("seal", &query.context, result)
}

async fn open(
    State(service): State<Arc<Service>>,
    query: Query<Params>,
    headers: HeaderMap,
    body: Bytes,
) -> Reply {
    let result = authorize(&headers, &service.open_token)
        .and_then(|()| service.limit())
        .and_then(|()| {
            service
                .keyring
                .open(&body, query.context.as_bytes())
                .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
        });
    audit("open", &query.context, result)
}

fn authorize(headers: &HeaderMap, token: &str) -> std::result::Result<(), StatusCode> {
    let given = headers
        .get("authorization")
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "));
    match given {
        Some(given) if given.ct_eq(token.as_bytes()).into() => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

fn audit(operation: &str, context: &str, result: Reply) -> Reply {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let status = result
        .as_ref()
        .map_or_else(|status| *status, |_| StatusCode::OK)
        .as_u16();
    eprintln!("time={time} operation={operation} status={status} context={context:?}");
    result
}

impl Service {
    fn limit(&self) -> std::result::Result<(), StatusCode> {
        let mut window = self
            .window
            .lock()
            .expect("no thread panics while holding the lock");
        if window.0.elapsed() >= Duration::from_secs(1) {
            *window = (Instant::now(), 0);
        }
        window.1 += 1;
        if window.1 > self.opens_per_second {
            Err(StatusCode::TOO_MANY_REQUESTS)
        } else {
            Ok(())
        }
    }
}
