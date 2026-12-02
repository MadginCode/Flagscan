//! Content discovery in the style of gobuster: directory/file brute forcing, URL fuzzing,
//! virtual-host and subdomain enumeration. Every hit's body and headers go through the flag
//! scanner, so a flag in an HTML comment, a base64 cookie or a downloaded backup is reported.

use crate::config::{FlagMatcher, ScanConfig};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const COMMON: &str = include_str!("common.txt");
pub const SUBDOMAINS: &str = include_str!("subdomains.txt");

/// Where wordlists usually live on Kali/Parrot and friends.
pub const KNOWN_WORDLISTS: &[&str] = &[
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirb/big.txt",
    "/usr/share/dirb/wordlists/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt",
    "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt",
    "/usr/share/seclists/Discovery/Web-Content/quickhits.txt",
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt",
    "/usr/share/seclists/Discovery/DNS/namelist.txt",
    "/usr/share/wordlists/amass/subdomains-top1mil-5000.txt",
    "/opt/homebrew/share/seclists/Discovery/Web-Content/common.txt",
];

#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Dir,
    Fuzz,
    Vhost,
    Dns,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(default)]
pub struct Opts {
    pub mode: Mode,
    /// Base URL (dir, vhost), URL with FUZZ (fuzz), or domain (dns).
    pub target: String,
    /// "builtin:common", "builtin:subdomains", or a file path.
    pub wordlist: String,
    /// Words given directly (uploaded file contents); used instead of `wordlist` when not empty.
    pub words: String,
    pub extensions: Vec<String>,
    pub threads: usize,
    /// Status codes to show, e.g. "200-299,301,302,307,401,403,405,500". Empty: all but excluded.
    pub status_include: String,
    /// Status codes to hide, e.g. "404".
    pub status_exclude: String,
    pub exclude_lengths: Vec<u64>,
    pub follow_redirects: bool,
    pub add_slash: bool,
    /// Descend into found directories this many levels (dir mode).
    pub recursion: u32,
    pub method: String,
    pub user_agent: String,
    /// "Name: value" lines.
    pub headers: Vec<String>,
    pub cookies: String,
    /// "user:password"
    pub basic_auth: String,
    pub insecure: bool,
    pub timeout_secs: u64,
    pub delay_ms: u64,
    /// vhost mode: append the target's domain to each word (word.example.com).
    pub append_domain: bool,
    /// Run the flag scanner over every hit's body and headers.
    pub scan_bodies: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            mode: Mode::Dir,
            target: String::new(),
            wordlist: "builtin:common".into(),
            words: String::new(),
            extensions: vec![],
            threads: 20,
            status_include: String::new(),
            status_exclude: "404".into(),
            exclude_lengths: vec![],
            follow_redirects: false,
            add_slash: false,
            recursion: 0,
            method: "GET".into(),
            user_agent: format!("flagscan/{}", crate::update::VERSION),
            headers: vec![],
            cookies: String::new(),
            basic_auth: String::new(),
            insecure: false,
            timeout_secs: 10,
            delay_ms: 0,
            append_domain: true,
            scan_bodies: true,
        }
    }
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Hit {
    /// The word / path as tried (e.g. "/admin.php", "dev.example.com").
    pub path: String,
    pub url: String,
    pub status: u16,
    pub size: u64,
    pub words: usize,
    pub lines: usize,
    pub redirect: Option<String>,
    pub title: Option<String>,
    pub content_type: Option<String>,
    /// dns mode: resolved addresses.
    pub addrs: Vec<String>,
    pub flags: Vec<String>,
}

#[derive(Default)]
pub struct Job {
    pub opts: Opts,
    pub hits: Mutex<Vec<Hit>>,
    pub notes: Mutex<Vec<String>>,
    pub flags: Mutex<Vec<(String, String)>>,
    pub done: AtomicUsize,
    pub total: AtomicUsize,
    pub errors: AtomicUsize,
    pub last_error: Mutex<Option<String>>,
    pub finished: AtomicBool,
    pub stop: AtomicBool,
    pub fatal: Mutex<Option<String>>,
    started: Mutex<Option<Instant>>,
    elapsed_ms: AtomicU64,
}

#[derive(Serialize)]
pub struct Progress {
    pub hits: Vec<Hit>,
    pub next: usize,
    pub done: usize,
    pub total: usize,
    pub errors: usize,
    pub last_error: Option<String>,
    pub finished: bool,
    pub fatal: Option<String>,
    pub notes: Vec<String>,
    pub flags: Vec<(String, String)>,
    pub rate: f64,
    pub elapsed_ms: u64,
}

impl Job {
    pub fn progress(&self, from: usize) -> Progress {
        let hits = self.hits.lock().unwrap();
        let elapsed_ms = match *self.started.lock().unwrap() {
            Some(s) if !self.finished.load(Ordering::Relaxed) => s.elapsed().as_millis() as u64,
            _ => self.elapsed_ms.load(Ordering::Relaxed),
        };
        let done = self.done.load(Ordering::Relaxed);
        Progress {
            hits: hits.get(from..).unwrap_or_default().to_vec(),
            next: hits.len(),
            done,
            total: self.total.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            last_error: self.last_error.lock().unwrap().clone(),
            finished: self.finished.load(Ordering::Relaxed),
            fatal: self.fatal.lock().unwrap().clone(),
            notes: self.notes.lock().unwrap().clone(),
            flags: self.flags.lock().unwrap().clone(),
            rate: if elapsed_ms > 0 { done as f64 * 1000.0 / elapsed_ms as f64 } else { 0.0 },
            elapsed_ms,
        }
    }

    fn note(&self, s: impl Into<String>) {
        self.notes.lock().unwrap().push(s.into());
    }

    fn error(&self, e: impl std::fmt::Display) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        *self.last_error.lock().unwrap() = Some(e.to_string());
    }
}

// ------------------------------------------------------------------------------------ options

/// Parse "200-299,301,404" into a predicate set. Empty input: None (no restriction).
pub fn parse_codes(s: &str) -> Result<Option<Vec<(u16, u16)>>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let mut v = Vec::new();
    for part in s.split([',', ' ']).map(str::trim).filter(|p| !p.is_empty()) {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let a: u16 = a.trim().parse().map_err(|_| format!("bad status code {part:?}"))?;
        let b: u16 = b.trim().parse().map_err(|_| format!("bad status code {part:?}"))?;
        v.push((a.min(b), a.max(b)));
    }
    Ok(Some(v))
}

fn in_codes(codes: &Option<Vec<(u16, u16)>>, c: u16) -> bool {
    codes.as_ref().is_some_and(|v| v.iter().any(|(a, b)| (*a..=*b).contains(&c)))
}

pub fn load_words(o: &Opts) -> Result<Vec<String>, String> {
    let text = if !o.words.trim().is_empty() {
        o.words.clone()
    } else {
        match o.wordlist.as_str() {
            "" | "builtin:common" => COMMON.to_string(),
            "builtin:subdomains" => SUBDOMAINS.to_string(),
            path => {
                let b = std::fs::read(path).map_err(|e| format!("can't read wordlist {path}: {e}"))?;
                String::from_utf8_lossy(&b).into_owned()
            }
        }
    };
    let mut seen = HashSet::new();
    let words: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| seen.insert(l.to_string()))
        .take(5_000_000)
        .map(str::to_string)
        .collect();
    if words.is_empty() {
        return Err("the wordlist is empty".into());
    }
    Ok(words)
}

fn agent(o: &Opts) -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .disable_verification(o.insecure)
        .build();
    let cfg = ureq::Agent::config_builder()
        .tls_config(tls)
        .proxy(ureq::Proxy::try_from_env())
        .http_status_as_error(false)
        .max_redirects(if o.follow_redirects { 10 } else { 0 })
        .max_redirects_will_error(false)
        .timeout_global(Some(Duration::from_secs(o.timeout_secs.clamp(1, 300))))
        .user_agent(if o.user_agent.is_empty() { format!("flagscan/{}", crate::update::VERSION) } else { o.user_agent.clone() })
        .max_idle_connections_per_host(o.threads.max(4))
        .allow_non_standard_methods(true)
        .build();
    ureq::Agent::new_with_config(cfg)
}

struct Resp {
    status: u16,
    size: u64,
    body: Vec<u8>,
    headers: String,
    location: Option<String>,
    content_type: Option<String>,
}

const MAX_BODY: u64 = 8 << 20;

fn request(agent: &ureq::Agent, o: &Opts, url: &str, host: Option<&str>) -> Result<Resp, String> {
    use base64::Engine;
    let method = if o.method.is_empty() { "GET" } else { o.method.as_str() };
    let mut b = ureq::http::Request::builder().method(method).uri(url);
    for h in &o.headers {
        if let Some((k, v)) = h.split_once(':') {
            b = b.header(k.trim(), v.trim());
        }
    }
    if !o.cookies.is_empty() {
        b = b.header("Cookie", o.cookies.as_str());
    }
    if !o.basic_auth.is_empty() {
        b = b.header("Authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(&o.basic_auth)));
    }
    if let Some(h) = host {
        b = b.header("Host", h);
    }
    let req = b.body(()).map_err(|e| format!("bad request for {url}: {e}"))?;
    let mut resp = agent.run(req).map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let hv = |n: &str| resp.headers().get(n).and_then(|v| v.to_str().ok()).map(str::to_string);
    let location = hv("location");
    let content_type = hv("content-type");
    let declared = hv("content-length").and_then(|v| v.parse::<u64>().ok());
    let headers: String = resp.headers().iter().map(|(k, v)| format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes()))).collect();
    let body = if method.eq_ignore_ascii_case("HEAD") { vec![] } else { resp.body_mut().with_config().limit(MAX_BODY).read_to_vec().unwrap_or_default() };
    let size = if body.is_empty() { declared.unwrap_or(0) } else { body.len() as u64 };
    Ok(Resp { status, size, body, headers, location, content_type })
}

fn title(body: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]);
    let lower = s.to_ascii_lowercase();
    let a = lower.find("<title")?;
    let a = a + lower[a..].find('>')? + 1;
    let b = a + lower[a..].find("</title")?;
    let t: String = s[a..b].split_whitespace().collect::<Vec<_>>().join(" ");
    (!t.is_empty()).then(|| t.chars().take(120).collect())
}

fn random_word() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let mut x = (t as u64) ^ 0x9E37_79B9_7F4A_7C15 ^ (std::process::id() as u64) << 17;
    (0..20)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (b'a' + (x % 26) as u8) as char
        })
        .collect()
}

// ------------------------------------------------------------------------------------ running

struct Ctx<'a> {
    job: &'a Job,
    agent: ureq::Agent,
    include: Option<Vec<(u16, u16)>>,
    exclude: Option<Vec<(u16, u16)>>,
    /// (status, size) of responses to random paths: treated as "not found".
    wildcard: Mutex<HashSet<(u16, u64)>>,
    matcher: Option<FlagMatcher>,
    cfg: ScanConfig,
}

impl Ctx<'_> {
    fn shown(&self, status: u16, size: u64) -> bool {
        let o = &self.job.opts;
        if self.include.is_some() && !in_codes(&self.include, status) {
            return false;
        }
        if in_codes(&self.exclude, status) || o.exclude_lengths.contains(&size) {
            return false;
        }
        !self.wildcard.lock().unwrap().contains(&(status, size))
    }

    /// Scan body and headers for flags with the full engine (decoders, archives, etc.).
    fn flags_in(&self, url: &str, r: &Resp) -> Vec<String> {
        if !self.job.opts.scan_bodies {
            return vec![];
        }
        let mut flags: Vec<String> = Vec::new();
        if let Some(m) = &self.matcher {
            flags.extend(m.find_all(r.headers.as_bytes()).into_iter().map(|x| x.1));
        }
        // Header values on their own lines, so base64/hex/etc. in a cookie or X- header decode.
        let values: String = r.headers.lines().filter_map(|l| l.split_once(':')).map(|(_, v)| format!("{}\n", v.trim())).collect();
        flags.extend(crate::engine::scan_bytes(&self.cfg, "headers", values.into_bytes()).findings.into_iter().map(|f| f.flag));
        if !r.body.is_empty() {
            let name = url.rsplit('/').find(|s| !s.is_empty()).unwrap_or("index").to_string();
            let res = crate::engine::scan_bytes(&self.cfg, &name, r.body.clone());
            flags.extend(res.findings.into_iter().map(|f| f.flag));
        }
        flags.sort();
        flags.dedup();
        if !flags.is_empty() {
            let mut all = self.job.flags.lock().unwrap();
            for f in &flags {
                if !all.iter().any(|(g, _)| g == f) {
                    all.push((f.clone(), url.to_string()));
                }
            }
        }
        flags
    }

    fn record(&self, path: String, url: String, r: &Resp, flags: Vec<String>) {
        let text = String::from_utf8_lossy(&r.body);
        let hit = Hit {
            path,
            url,
            status: r.status,
            size: r.size,
            words: text.split_whitespace().count(),
            lines: if r.body.is_empty() { 0 } else { text.lines().count() },
            redirect: r.location.clone(),
            title: title(&r.body),
            content_type: r.content_type.clone(),
            addrs: vec![],
            flags,
        };
        self.job.hits.lock().unwrap().push(hit);
    }
}

/// One unit of work: a URL (dir/fuzz), a Host header value (vhost) or a hostname (dns).
#[derive(Clone)]
struct Item {
    label: String,
    url: String,
    host: Option<String>,
    depth: u32,
}

fn join(base: &str, word: &str) -> String {
    let w = word.trim_start_matches('/');
    let w: String = w.chars().map(|c| if c == ' ' { "%20".to_string() } else { c.to_string() }).collect();
    format!("{}/{w}", base.trim_end_matches('/'))
}

fn dir_items(base: &str, prefix: &str, words: &[String], o: &Opts, depth: u32) -> Vec<Item> {
    let mut out = Vec::with_capacity(words.len() * (1 + o.extensions.len() + usize::from(o.add_slash)));
    // "config" + ".php" and "config.php" are the same request: only send it once.
    let mut seen = HashSet::new();
    for w in words {
        let mut push = |p: String| {
            let url = join(base, &p);
            if seen.insert(url.clone()) {
                out.push(Item { label: format!("{prefix}/{}", p.trim_start_matches('/')), url, host: None, depth });
            }
        };
        push(w.clone());
        if o.add_slash && !w.ends_with('/') {
            push(format!("{w}/"));
        }
        for e in &o.extensions {
            let e = e.trim().trim_start_matches('.');
            if !e.is_empty() && !w.ends_with('/') {
                push(format!("{w}.{e}"));
            }
        }
    }
    out
}

pub fn normalize_target(o: &Opts) -> Result<String, String> {
    let t = o.target.trim();
    if t.is_empty() {
        return Err("enter a target".into());
    }
    if o.mode == Mode::Dns {
        let d = t.trim_start_matches("http://").trim_start_matches("https://").trim_end_matches('/');
        let d = d.split('/').next().unwrap_or(d).split(':').next().unwrap_or(d);
        return Ok(d.to_string());
    }
    let t = if t.contains("://") { t.to_string() } else { format!("http://{t}") };
    if o.mode == Mode::Fuzz && !t.contains("FUZZ") {
        return Err("fuzz mode needs the word FUZZ in the URL, e.g. http://host/page.php?file=FUZZ".into());
    }
    Ok(t)
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let hostport = hostport.rsplit_once('@').map(|x| x.1).unwrap_or(hostport);
    hostport.split(':').next().unwrap_or(hostport).to_string()
}

/// Run a job to completion (or until stopped). Blocking; call from a thread.
pub fn run(job: &Job, cfg: &ScanConfig) {
    *job.started.lock().unwrap() = Some(Instant::now());
    let started = Instant::now();
    if let Err(e) = run_inner(job, cfg) {
        *job.fatal.lock().unwrap() = Some(e);
    }
    job.elapsed_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
    job.finished.store(true, Ordering::Relaxed);
}

fn run_inner(job: &Job, cfg: &ScanConfig) -> Result<(), String> {
    let o = &job.opts;
    let target = normalize_target(o)?;
    let words = load_words(o)?;
    let include = parse_codes(&o.status_include)?;
    let exclude = parse_codes(&o.status_exclude)?;
    let ctx = Ctx {
        job,
        agent: agent(o),
        include,
        exclude,
        wildcard: Mutex::new(HashSet::new()),
        matcher: FlagMatcher::new(cfg).ok(),
        cfg: cfg.clone(),
    };
    job.note(format!("{} words loaded", words.len()));

    let mut queue: VecDeque<Item> = VecDeque::new();
    let dns_wild: Mutex<HashSet<String>> = Mutex::new(HashSet::new());
    match o.mode {
        Mode::Dir => {
            // Scan the base page too: flags are often right there.
            match request(&ctx.agent, o, &target, None) {
                Ok(r) => {
                    let flags = ctx.flags_in(&target, &r);
                    if !flags.is_empty() || ctx.shown(r.status, r.size) {
                        ctx.record("/".into(), target.clone(), &r, flags);
                    }
                }
                Err(e) => {
                    let hint = if e.contains("certificate") || e.contains("Certificate") {
                        " (self-signed certificate? turn on \"Ignore TLS certificate errors\", or -k)"
                    } else if e.contains("refused") {
                        " (nothing is listening there: check the port and http vs https)"
                    } else {
                        ""
                    };
                    return Err(format!("can't reach {target}: {e}{hint}"));
                }
            }
            // Wildcard detection: what does a path that can't exist return?
            for probe in [random_word(), format!("{}/", random_word()), format!("{}.php", random_word()), format!("{}.html", random_word())] {
                if let Ok(r) = request(&ctx.agent, o, &join(&target, &probe), None)
                    && ctx.shown(r.status, r.size)
                {
                    ctx.wildcard.lock().unwrap().insert((r.status, r.size));
                }
            }
            let wc = ctx.wildcard.lock().unwrap().clone();
            if !wc.is_empty() {
                let list: Vec<String> = wc.iter().map(|(s, l)| format!("status {s} with {l} bytes")).collect();
                job.note(format!("Non-existent paths answer with {}: those responses are hidden (exclude more lengths if the site varies them)", list.join(", ")));
            }
            queue.extend(dir_items(&target, "", &words, o, 0));
        }
        Mode::Fuzz => {
            for w in &words {
                queue.push_back(Item { label: w.clone(), url: target.replace("FUZZ", w), host: None, depth: 0 });
            }
            if let Ok(r) = request(&ctx.agent, o, &target.replace("FUZZ", &random_word()), None)
                && ctx.shown(r.status, r.size)
            {
                ctx.wildcard.lock().unwrap().insert((r.status, r.size));
                job.note(format!("A random value answers {} with {} bytes: those responses are hidden", r.status, r.size));
            }
        }
        Mode::Vhost => {
            let domain = host_of(&target);
            let is_ip = domain.parse::<std::net::IpAddr>().is_ok();
            let mk = |w: &str| if o.append_domain && !is_ip { format!("{w}.{domain}") } else { w.to_string() };
            // Baseline: the default site and an unknown host.
            for h in [domain.clone(), format!("{}.{domain}", random_word())] {
                if let Ok(r) = request(&ctx.agent, o, &target, Some(&h)) {
                    ctx.wildcard.lock().unwrap().insert((r.status, r.size));
                }
            }
            job.note("Hosts that answer like the default site are hidden; the rest are different virtual hosts");
            for w in &words {
                let h = mk(w);
                queue.push_back(Item { label: h.clone(), url: target.clone(), host: Some(h), depth: 0 });
            }
        }
        Mode::Dns => {
            let wild = format!("{}.{target}", random_word());
            if let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(wild.as_str(), 80)) {
                let ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
                if !ips.is_empty() {
                    job.note(format!("Wildcard DNS: any name resolves (to {}); only names with other addresses are shown", ips.join(", ")));
                    dns_wild.lock().unwrap().extend(ips);
                }
            }
            for w in &words {
                let h = format!("{w}.{target}");
                queue.push_back(Item { label: h.clone(), url: h, host: None, depth: 0 });
            }
        }
    }
    job.total.store(queue.len(), Ordering::Relaxed);

    let queue = Mutex::new(queue);
    let inflight = AtomicUsize::new(0);
    let seen_dirs = Mutex::new(HashSet::new());
    let threads = o.threads.clamp(1, 200);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    if job.stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let item = {
                        let mut q = queue.lock().unwrap();
                        let it = q.pop_front();
                        if it.is_some() {
                            inflight.fetch_add(1, Ordering::SeqCst);
                        }
                        it
                    };
                    let Some(item) = item else {
                        if inflight.load(Ordering::SeqCst) == 0 {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                        continue;
                    };
                    work(&ctx, &item, &target, &words, &queue, &seen_dirs, &dns_wild);
                    job.done.fetch_add(1, Ordering::Relaxed);
                    inflight.fetch_sub(1, Ordering::SeqCst);
                    if o.delay_ms > 0 {
                        std::thread::sleep(Duration::from_millis(o.delay_ms));
                    }
                }
            });
        }
    });
    if job.stop.load(Ordering::Relaxed) {
        job.note("Stopped");
    }
    Ok(())
}

fn work(ctx: &Ctx, item: &Item, target: &str, words: &[String], queue: &Mutex<VecDeque<Item>>, seen_dirs: &Mutex<HashSet<String>>, dns_wild: &Mutex<HashSet<String>>) {
    let job = ctx.job;
    let o = &job.opts;
    if o.mode == Mode::Dns {
        // A failed lookup (NXDOMAIN) is the normal "not found".
        if let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(item.url.as_str(), 80)) {
            let mut ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
            ips.sort();
            ips.dedup();
            let wild = dns_wild.lock().unwrap();
            if !ips.is_empty() && !ips.iter().all(|ip| wild.contains(ip)) {
                job.hits.lock().unwrap().push(Hit { path: item.label.clone(), url: item.url.clone(), addrs: ips, ..Default::default() });
            }
        }
        return;
    }
    let r = match request(&ctx.agent, o, &item.url, item.host.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            job.error(format!("{}: {e}", item.label));
            return;
        }
    };
    if !ctx.shown(r.status, r.size) {
        return;
    }
    let flags = ctx.flags_in(&item.url, &r);
    ctx.record(item.label.clone(), item.url.clone(), &r, flags);
    // Recurse into directories.
    if o.mode == Mode::Dir && item.depth < o.recursion {
        let is_dir = item.url.ends_with('/')
            || (matches!(r.status, 301 | 302 | 307 | 308) && r.location.as_deref().is_some_and(|l| l.trim_end_matches('/').ends_with(item.url.rsplit('/').next().unwrap_or("")) && l.ends_with('/')))
            || (r.status == 403 && !item.label.contains('.'));
        if is_dir {
            let base = item.url.trim_end_matches('/').to_string();
            if seen_dirs.lock().unwrap().insert(base.clone()) && base.starts_with(target.trim_end_matches('/')) {
                let prefix = item.label.trim_end_matches('/').to_string();
                let more = dir_items(&base, &prefix, words, o, item.depth + 1);
                job.total.fetch_add(more.len(), Ordering::Relaxed);
                queue.lock().unwrap().extend(more);
            }
        }
    }
}

/// Start a job on a background thread.
pub fn start(opts: Opts, cfg: ScanConfig) -> Arc<Job> {
    let job = Arc::new(Job { opts, ..Default::default() });
    let j = job.clone();
    std::thread::spawn(move || run(&j, &cfg));
    job
}

/// Wordlists found on this machine (for the UI's picker).
pub fn local_wordlists() -> Vec<(String, usize)> {
    KNOWN_WORDLISTS
        .iter()
        .filter_map(|p| {
            let meta = std::fs::metadata(p).ok()?;
            meta.is_file().then(|| (p.to_string(), meta.len() as usize))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        let c = parse_codes("200-299, 301,404").unwrap();
        assert!(in_codes(&c, 204) && in_codes(&c, 301) && in_codes(&c, 404) && !in_codes(&c, 403));
        assert!(parse_codes("").unwrap().is_none());
        assert!(parse_codes("abc").is_err());
    }

    #[test]
    fn items() {
        let o = Opts { extensions: vec!["php".into(), ".txt".into()], add_slash: true, ..Default::default() };
        let v = dir_items("http://x/", "", &["admin".into(), "admin.php".into()], &o, 0);
        let urls: Vec<_> = v.iter().map(|i| i.url.as_str()).collect();
        assert_eq!(&urls[..4], ["http://x/admin", "http://x/admin/", "http://x/admin.php", "http://x/admin.txt"]);
        // "admin.php" as a word is the same request as "admin" + ".php": sent once.
        assert_eq!(urls.iter().filter(|u| **u == "http://x/admin.php").count(), 1);
        assert_eq!(host_of("https://user@dev.example.com:8443/a"), "dev.example.com");
        assert_eq!(title(b"<html><TITLE> Hi  there</title>"), Some("Hi there".into()));
    }
}
