//! Local web UI + JSON API.

use crate::config::{FlagMatcher, ScanConfig};
use crate::engine::{Job, ScanResult};
use crate::update::{self, UpdateInfo};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path as AxPath, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Component, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::AsyncWriteExt;

const INDEX: &str = include_str!("../ui/index.html");
const MAX_JOBS: usize = 16;

struct JobEntry {
    job: Arc<Job>,
    _artifacts: tempfile::TempDir,
    _uploads: Option<tempfile::TempDir>,
    created: Instant,
}

pub struct AppState {
    jobs: Mutex<HashMap<String, JobEntry>>,
    busts: Mutex<HashMap<u64, Arc<crate::bust::Job>>>,
    next_bust: std::sync::atomic::AtomicU64,
    config: Mutex<ScanConfig>,
    /// Last update check and when it ran.
    update: Mutex<Option<(Instant, UpdateInfo)>>,
    update_check: bool,
    allowed_hosts: Vec<String>,
}

type S = State<Arc<AppState>>;

/// How often a running server asks GitHub again on its own.
const UPDATE_RECHECK: std::time::Duration = std::time::Duration::from_secs(3 * 3600);
/// A cached answer older than this is refreshed when the page asks.
const UPDATE_STALE: std::time::Duration = std::time::Duration::from_secs(10 * 60);

pub struct ServeOpts {
    pub bind: String,
    pub port: u16,
    pub open: bool,
    pub update_check: bool,
}

pub async fn serve(opts: ServeOpts) -> anyhow::Result<()> {
    let addr: SocketAddr = format!("{}:{}", opts.bind, opts.port).parse()?;
    let loopback = addr.ip().is_loopback();
    let mut allowed_hosts = vec![];
    if loopback {
        for h in ["127.0.0.1", "localhost", "[::1]"] {
            allowed_hosts.push(format!("{h}:{}", opts.port));
        }
    }
    let state = Arc::new(AppState {
        jobs: Mutex::new(HashMap::new()),
        busts: Mutex::new(HashMap::new()),
        next_bust: std::sync::atomic::AtomicU64::new(1),
        config: Mutex::new(ScanConfig::load()),
        update: Mutex::new(None),
        update_check: opts.update_check,
        allowed_hosts,
    });

    if opts.update_check {
        // Check at startup and then every few hours, so a copy left running still notices a
        // release published after it started.
        let st = state.clone();
        tokio::spawn(async move {
            let mut announced = None;
            loop {
                let info = tokio::task::spawn_blocking(update::check).await.ok();
                if let Some(info) = info {
                    if info.available && announced != info.latest {
                        eprintln!("update available: v{} -> v{} (open the web UI or run `flagscan update`)", info.current, info.latest.clone().unwrap_or_default());
                        announced = info.latest.clone();
                    } else if let Some(e) = &info.error {
                        eprintln!("update check failed: {e}");
                    }
                    *st.update.lock().unwrap() = Some((Instant::now(), info));
                }
                tokio::time::sleep(UPDATE_RECHECK).await;
            }
        });
    }

    let app = Router::new()
        .route("/", get(|| async { ([(header::CACHE_CONTROL, "no-store")], Html(INDEX)) }))
        .route("/api/config", get(get_config).put(put_config))
        .route("/api/scan", post(scan_paths))
        .route("/api/upload", post(upload).layer(DefaultBodyLimit::disable()))
        .route("/api/bust", post(bust_start))
        .route("/api/bust/wordlists", get(bust_wordlists))
        .route("/api/bust/{id}", get(bust_status))
        .route("/api/bust/{id}/stop", post(bust_stop))
        .route("/api/jobs/{id}", get(job_status))
        .route("/api/jobs/{id}/cancel", post(job_cancel))
        .route("/api/jobs/{id}/artifacts/{aid}", get(artifact))
        .route("/api/jobs/{id}/artifacts/{aid}/planes", get(artifact_planes))
        .route("/api/jobs/{id}/artifacts/{aid}/spectrogram", get(artifact_spectrogram))
        .route("/api/jobs/{id}/report", get(report))
        .route("/api/examples", get(examples_list))
        .route("/api/examples/scan", post(examples_scan))
        .route("/api/examples/view", get(examples_view))
        .route("/api/tools/planes", post(tool_planes).layer(DefaultBodyLimit::disable()))
        .route("/api/tools/repair", post(tool_repair).layer(DefaultBodyLimit::disable()))
        .route("/api/tools/deobf", post(tool_deobf).layer(DefaultBodyLimit::max(8 << 20)))
        .route("/api/tools/spectrogram", post(tool_spectrogram).layer(DefaultBodyLimit::disable()))
        .route("/api/update", get(update_status).post(update_apply))
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state);

    // Retry binding for a few seconds: after a self-update restart the old socket may linger.
    let mut tries = 0;
    let listener = loop {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => break l,
            Err(e) if tries < 25 => {
                tries += 1;
                if tries == 1 {
                    eprintln!("waiting for {addr}: {e}");
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            Err(e) => return Err(e.into()),
        }
    };
    let shown = if loopback { format!("http://127.0.0.1:{}", opts.port) } else { format!("http://{addr}") };
    println!("flagscan v{} listening on {shown}", update::VERSION);
    if !loopback {
        eprintln!("warning: bound to a non-loopback address; anyone who can reach it can read files on this machine through the scan API");
    }
    if opts.open {
        let _ = webbrowser::open(&shown);
    }
    axum::serve(listener, app).await?;
    Ok(())
}

/// Blocks DNS-rebinding (Host check) and cross-site form posts (custom header forces a CORS
/// preflight, which we never answer), since this API can read any local path.
async fn guard(State(st): S, req: Request, next: Next) -> Response {
    if !st.allowed_hosts.is_empty() {
        let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
        if !st.allowed_hosts.iter().any(|a| a == host) {
            return (StatusCode::FORBIDDEN, "bad host").into_response();
        }
    }
    if req.method() != Method::GET && req.headers().get("x-flagscan").is_none() {
        return (StatusCode::FORBIDDEN, "missing x-flagscan header").into_response();
    }
    next.run(req).await
}

fn err(code: StatusCode, msg: impl ToString) -> Response {
    (code, Json(serde_json::json!({ "error": msg.to_string() }))).into_response()
}

async fn get_config(State(st): S) -> Json<serde_json::Value> {
    let cfg = st.config.lock().unwrap().clone();
    Json(serde_json::json!({ "config": cfg, "defaults": ScanConfig::default(), "version": update::VERSION }))
}

async fn put_config(State(st): S, Json(cfg): Json<ScanConfig>) -> Response {
    if let Err(e) = FlagMatcher::new(&cfg) {
        return err(StatusCode::BAD_REQUEST, format!("{e:#}"));
    }
    let _ = cfg.save();
    *st.config.lock().unwrap() = cfg;
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
struct ScanReq {
    paths: Vec<String>,
    config: Option<ScanConfig>,
}

fn new_job(st: &AppState, cfg: ScanConfig, paths: Vec<PathBuf>, uploads: Option<tempfile::TempDir>) -> Result<String, Response> {
    let matcher = FlagMatcher::new(&cfg).map_err(|e| err(StatusCode::BAD_REQUEST, format!("{e:#}")))?;
    let artifacts = tempfile::Builder::new().prefix("flagscan-art-").tempdir().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let job = Job::with_passwords(Some(artifacts.path().to_path_buf()), cfg.all_passwords());
    let id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
    let root = uploads.as_ref().map(|u| u.path().to_path_buf());
    {
        let mut jobs = st.jobs.lock().unwrap();
        while jobs.len() >= MAX_JOBS {
            let oldest = jobs.iter().min_by_key(|(_, j)| j.created).map(|(k, _)| k.clone()).unwrap();
            if let Some(j) = jobs.remove(&oldest) {
                j.job.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        jobs.insert(id.clone(), JobEntry { job: job.clone(), _artifacts: artifacts, _uploads: uploads, created: Instant::now() });
    }
    tokio::task::spawn_blocking(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::engine::run(&cfg, &matcher, &job, &paths, root.as_deref());
        }));
        if r.is_err() {
            let mut res = job.result.lock().unwrap();
            res.stats.state = "error".into();
            res.stats.error = Some("internal error while scanning (see terminal)".into());
        }
    });
    Ok(id)
}

async fn scan_paths(State(st): S, Json(req): Json<ScanReq>) -> Response {
    let cfg = req.config.unwrap_or_else(|| st.config.lock().unwrap().clone());
    let mut paths = vec![];
    for p in req.paths.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
        let p = expand_tilde(p);
        if !p.exists() {
            return err(StatusCode::BAD_REQUEST, format!("path not found: {}", p.display()));
        }
        paths.push(p);
    }
    if paths.is_empty() {
        return err(StatusCode::BAD_REQUEST, "no path given");
    }
    match new_job(&st, cfg, paths, None) {
        Ok(id) => Json(serde_json::json!({ "job": id })).into_response(),
        Err(r) => r,
    }
}

fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\"))
        && let Some(h) = dirs::home_dir() {
            return h.join(rest);
        }
    PathBuf::from(p.trim_matches('"'))
}

/// Keep only normal components so uploaded names cannot escape the upload dir.
fn safe_rel(name: &str) -> Option<PathBuf> {
    let p: PathBuf = PathBuf::from(name.replace('\\', "/"))
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_owned()),
            _ => None,
        })
        .collect();
    (!p.as_os_str().is_empty()).then_some(p)
}

async fn upload(State(st): S, mut mp: Multipart) -> Response {
    let dir = match tempfile::Builder::new().prefix("flagscan-up-").tempdir() {
        Ok(d) => d,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let mut cfg = st.config.lock().unwrap().clone();
    let mut n = 0;
    loop {
        let mut field = match mp.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => return err(StatusCode::BAD_REQUEST, e),
        };
        if field.name() == Some("config") {
            match field.text().await.ok().and_then(|t| serde_json::from_str(&t).ok()) {
                Some(c) => cfg = c,
                None => return err(StatusCode::BAD_REQUEST, "bad config json"),
            }
            continue;
        }
        let name = field.file_name().map(str::to_string).unwrap_or_else(|| format!("upload{n}"));
        let Some(rel) = safe_rel(&name) else { continue };
        let path = dir.path().join(rel);
        if let Some(parent) = path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let Ok(mut f) = tokio::fs::File::create(&path).await else { continue };
        loop {
            match field.chunk().await {
                Ok(Some(c)) => {
                    if f.write_all(&c).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => return err(StatusCode::BAD_REQUEST, e),
            }
        }
        n += 1;
    }
    if n == 0 {
        return err(StatusCode::BAD_REQUEST, "no files received");
    }
    let root = dir.path().to_path_buf();
    match new_job(&st, cfg, vec![root], Some(dir)) {
        Ok(id) => Json(serde_json::json!({ "job": id, "files": n })).into_response(),
        Err(r) => r,
    }
}

async fn job_status(State(st): S, AxPath(id): AxPath<String>) -> Response {
    let job = st.jobs.lock().unwrap().get(&id).map(|j| j.job.clone());
    match job {
        Some(j) => {
            let snap: ScanResult = j.snapshot();
            Json(snap).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "unknown job"),
    }
}

async fn job_cancel(State(st): S, AxPath(id): AxPath<String>) -> Response {
    if let Some(j) = st.jobs.lock().unwrap().get(&id) {
        j.job.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn artifact(State(st): S, AxPath((id, aid)): AxPath<(String, usize)>) -> Response {
    let job = st.jobs.lock().unwrap().get(&id).map(|j| j.job.clone());
    let Some(job) = job else { return err(StatusCode::NOT_FOUND, "unknown job") };
    let info = job.result.lock().unwrap().artifacts.get(aid).cloned();
    let Some(info) = info else { return err(StatusCode::NOT_FOUND, "unknown artifact") };
    match tokio::fs::read(&info.path).await {
        Ok(bytes) => {
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
            if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", info.name)) {
                h.insert(header::CONTENT_DISPOSITION, v);
            }
            (h, Body::from(bytes)).into_response()
        }
        Err(e) => err(StatusCode::NOT_FOUND, e),
    }
}

fn artifact_bytes(st: &AppState, id: &str, aid: usize) -> Option<Vec<u8>> {
    let job = st.jobs.lock().unwrap().get(id).map(|j| j.job.clone())?;
    let path = job.result.lock().unwrap().artifacts.get(aid).map(|a| a.path.clone())?;
    std::fs::read(path).ok()
}

fn planes_json(data: &[u8]) -> Response {
    match crate::engine::tools::bit_planes(data) {
        Ok(planes) => {
            use base64::Engine;
            let items: Vec<_> = planes.into_iter().map(|p| {
                serde_json::json!({ "label": p.label, "src": format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(&p.png)) })
            }).collect();
            Json(serde_json::json!({ "planes": items })).into_response()
        }
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

fn png_response(bytes: Vec<u8>) -> Response {
    let mut h = HeaderMap::new();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    (h, Body::from(bytes)).into_response()
}

async fn artifact_planes(State(st): S, AxPath((id, aid)): AxPath<(String, usize)>) -> Response {
    match artifact_bytes(&st, &id, aid) {
        Some(d) => planes_json(&d),
        None => err(StatusCode::NOT_FOUND, "unknown artifact"),
    }
}

async fn artifact_spectrogram(State(st): S, AxPath((id, aid)): AxPath<(String, usize)>) -> Response {
    let Some(d) = artifact_bytes(&st, &id, aid) else { return err(StatusCode::NOT_FOUND, "unknown artifact") };
    match crate::engine::tools::spectrogram(&d) {
        Ok(png) => png_response(png),
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

async fn examples_list() -> Json<crate::engine::examples::Manifest> {
    Json(crate::engine::examples::manifest())
}

/// Unpack the built-in examples into a temp folder owned by the new job, and scan them with
/// fixed settings so the outcome is the same on every machine.
async fn examples_scan(State(st): S) -> Response {
    use crate::engine::examples;
    let dir = match tempfile::Builder::new().prefix("flagscan-examples-").tempdir() {
        Ok(d) => d,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if let Err(e) = examples::extract(dir.path()) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"));
    }
    let cfg = examples::config(dir.path());
    let root = dir.path().to_path_buf();
    match new_job(&st, cfg, vec![root], Some(dir)) {
        Ok(id) => Json(serde_json::json!({ "job": id })).into_response(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct ViewQuery {
    file: String,
    mode: String,
}

/// Render a visual example (bit planes or spectrogram) straight from the embedded bundle.
async fn examples_view(axum::extract::Query(q): axum::extract::Query<ViewQuery>) -> Response {
    let known = crate::engine::examples::manifest().examples.iter().any(|e| e.file == q.file);
    let Some(data) = known.then(|| crate::engine::examples::read(&q.file)).flatten() else {
        return err(StatusCode::NOT_FOUND, "unknown example");
    };
    match q.mode.as_str() {
        "planes" => planes_json(&data),
        "spectrogram" => match crate::engine::tools::spectrogram(&data) {
            Ok(png) => png_response(png),
            Err(e) => err(StatusCode::BAD_REQUEST, e),
        },
        _ => png_or_raw(data),
    }
}

fn png_or_raw(data: Vec<u8>) -> Response {
    let mut h = HeaderMap::new();
    let ct = if data.starts_with(b"\x89PNG") { "image/png" } else { "application/octet-stream" };
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    (h, Body::from(data)).into_response()
}

/// Rebuild a damaged file: multipart fields `broken` (file), `template` (optional file),
/// `mode` (auto / replace / insert) and `header_bytes` (optional number).
async fn tool_repair(mut mp: Multipart) -> Response {
    use crate::engine::{repair, util};
    let (mut broken, mut template, mut name) = (None, None, String::from("file"));
    let (mut mode, mut header_bytes) = (repair::Mode::Auto, None);
    while let Ok(Some(field)) = mp.next_field().await {
        match field.name().unwrap_or("") {
            "broken" => {
                if let Some(n) = field.file_name() {
                    name = n.to_string();
                }
                broken = field.bytes().await.ok().map(|b| b.to_vec());
            }
            "template" => template = field.bytes().await.ok().map(|b| b.to_vec()).filter(|b| !b.is_empty()),
            "mode" => match field.text().await.unwrap_or_default().parse() {
                Ok(m) => mode = m,
                Err(e) => return err(StatusCode::BAD_REQUEST, e),
            },
            "header_bytes" => header_bytes = field.text().await.ok().and_then(|t| t.trim().parse().ok()),
            _ => {}
        }
    }
    let Some(broken) = broken else { return err(StatusCode::BAD_REQUEST, "no broken file uploaded") };
    let result = tokio::task::spawn_blocking(move || repair::repair(&broken, template.as_deref(), mode, header_bytes)).await;
    match result {
        Ok(Ok(r)) => {
            use base64::Engine;
            let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(&name);
            let out = format!("{}.repaired.{}", util::sanitize_name(stem, b"").trim_end_matches(".bin"), util::ext_for(&r.kind));
            Json(serde_json::json!({
                "steps": r.steps,
                "kind": r.kind,
                "name": out,
                "size": r.data.len(),
                "data": base64::engine::general_purpose::STANDARD.encode(&r.data),
            }))
            .into_response()
        }
        Ok(Err(e)) => err(StatusCode::BAD_REQUEST, e),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(serde::Deserialize)]
struct DeobfReq {
    code: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    rename_all: bool,
}

/// Clean obfuscated Python/C: JSON `{code, name?, lang? ("python"|"c"|"auto"), rename_all?}`.
async fn tool_deobf(State(st): S, Json(req): Json<DeobfReq>) -> Response {
    use crate::engine::deobf;
    let lang = match req.lang.as_deref().filter(|l| !l.is_empty() && *l != "auto") {
        Some(l) => match deobf::Lang::parse(l) {
            Some(l) => l,
            None => return err(StatusCode::BAD_REQUEST, format!("unknown language {l:?}")),
        },
        None => deobf::detect(req.name.as_deref(), &req.code),
    };
    let cfg = st.config.lock().unwrap().clone();
    let code = req.code;
    let result = tokio::task::spawn_blocking(move || {
        let r = deobf::deobfuscate(&code, lang, req.rename_all)?;
        let mut flags: Vec<String> = match FlagMatcher::new(&cfg) {
            Ok(m) => [code.as_bytes(), r.code.as_bytes(), r.behaviour.join("\n").as_bytes()].iter().flat_map(|b| m.find_all(b)).map(|x| x.1).collect(),
            Err(_) => vec![],
        };
        flags.sort();
        flags.dedup();
        Ok::<_, String>((r, flags))
    })
    .await;
    match result {
        Ok(Ok((r, flags))) => {
            let mut v = serde_json::to_value(&r).unwrap_or_default();
            v["flags"] = serde_json::json!(flags);
            Json(v).into_response()
        }
        Ok(Err(e)) => err(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// Start a content-discovery run (gobuster-style). Body: bust::Opts as JSON.
async fn bust_start(State(st): S, Json(opts): Json<crate::bust::Opts>) -> Response {
    if let Err(e) = crate::bust::normalize_target(&opts).and_then(|_| crate::bust::parse_codes(&opts.status_include)).and_then(|_| crate::bust::parse_codes(&opts.status_exclude)) {
        return err(StatusCode::BAD_REQUEST, e);
    }
    let cfg = st.config.lock().unwrap().clone();
    let id = st.next_bust.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let job = crate::bust::start(opts, cfg);
    let mut busts = st.busts.lock().unwrap();
    // Keep the last few runs only.
    if busts.len() >= 20
        && let Some(old) = busts.keys().min().copied()
        && let Some(j) = busts.remove(&old)
    {
        j.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    busts.insert(id, job);
    Json(serde_json::json!({ "id": id })).into_response()
}

#[derive(serde::Deserialize)]
struct FromQ {
    #[serde(default)]
    from: usize,
}

async fn bust_status(State(st): S, AxPath(id): AxPath<u64>, axum::extract::Query(q): axum::extract::Query<FromQ>) -> Response {
    match st.busts.lock().unwrap().get(&id) {
        Some(j) => Json(j.progress(q.from)).into_response(),
        None => err(StatusCode::NOT_FOUND, "no such run"),
    }
}

async fn bust_stop(State(st): S, AxPath(id): AxPath<u64>) -> Response {
    match st.busts.lock().unwrap().get(&id) {
        Some(j) => {
            j.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "no such run"),
    }
}

async fn bust_wordlists() -> Response {
    let count = |s: &str| s.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).count();
    Json(serde_json::json!({
        "builtin": [
            { "id": "builtin:common", "name": "Built-in: common web paths", "words": count(crate::bust::COMMON) },
            { "id": "builtin:subdomains", "name": "Built-in: subdomains", "words": count(crate::bust::SUBDOMAINS) },
        ],
        "local": crate::bust::local_wordlists().into_iter().map(|(p, size)| serde_json::json!({ "id": p, "name": p, "bytes": size })).collect::<Vec<_>>(),
    }))
    .into_response()
}

async fn first_upload(mp: &mut Multipart) -> Option<Vec<u8>> {
    while let Ok(Some(field)) = mp.next_field().await {
        if field.file_name().is_some() || field.name() == Some("file") {
            return field.bytes().await.ok().map(|b| b.to_vec());
        }
    }
    None
}

async fn tool_planes(State(_st): S, mut mp: Multipart) -> Response {
    match first_upload(&mut mp).await {
        Some(d) => planes_json(&d),
        None => err(StatusCode::BAD_REQUEST, "no image uploaded"),
    }
}

async fn tool_spectrogram(State(_st): S, mut mp: Multipart) -> Response {
    let Some(d) = first_upload(&mut mp).await else { return err(StatusCode::BAD_REQUEST, "no audio uploaded") };
    match crate::engine::tools::spectrogram(&d) {
        Ok(png) => png_response(png),
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

async fn report(State(st): S, AxPath(id): AxPath<String>, req: Request) -> Response {
    let job = st.jobs.lock().unwrap().get(&id).map(|j| j.job.clone());
    let Some(job) = job else { return err(StatusCode::NOT_FOUND, "unknown job") };
    let res = job.snapshot();
    let json = req.uri().query().is_some_and(|q| q.contains("json"));
    let (body, ctype, fname) = if json {
        (serde_json::to_string_pretty(&res).unwrap_or_default(), "application/json", "flagscan-report.json")
    } else {
        (crate::engine::report::markdown_result(&res), "text/markdown; charset=utf-8", "flagscan-report.md")
    };
    let mut h = HeaderMap::new();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{fname}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    (h, body).into_response()
}

async fn update_status(State(st): S, req: Request) -> Response {
    let refresh = req.uri().query().is_some_and(|q| q.contains("refresh"));
    let cached = st.update.lock().unwrap().clone();
    match cached {
        Some((at, info)) if !refresh && at.elapsed() < UPDATE_STALE => return Json(info).into_response(),
        // Startup check still running and nothing cached: let the page poll again.
        None if !refresh && st.update_check => {
            return Json(UpdateInfo { current: update::VERSION.into(), latest: None, available: false, url: None, error: None }).into_response();
        }
        _ => {}
    }
    let info = tokio::task::spawn_blocking(update::check).await.unwrap_or_else(|_| UpdateInfo {
        current: update::VERSION.into(),
        latest: None,
        available: false,
        url: None,
        error: Some("update check failed".into()),
    });
    *st.update.lock().unwrap() = Some((Instant::now(), info.clone()));
    Json(info).into_response()
}

async fn update_apply(State(_st): S) -> Response {
    match tokio::task::spawn_blocking(update::apply).await {
        Ok(Ok(Some(v))) => {
            tokio::spawn(async {
                tokio::time::sleep(std::time::Duration::from_millis(800)).await;
                update::restart();
            });
            Json(serde_json::json!({ "updated": true, "version": v })).into_response()
        }
        Ok(Ok(None)) => Json(serde_json::json!({ "updated": false })).into_response(),
        Ok(Err(e)) => err(StatusCode::BAD_GATEWAY, format!("{e:#}")),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}
