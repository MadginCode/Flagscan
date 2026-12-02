use clap::{Parser, Subcommand};
use flagscan::config::ScanConfig;
use flagscan::{engine, server, update};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "flagscan", version, about = "Scan files and folders for CTF flags through chained decoders")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start the web UI (default when no command is given)
    Serve {
        #[arg(long, default_value_t = 7878)]
        port: u16,
        /// Address to bind. Keep the default unless you know why: the API reads local files.
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// Do not open a browser tab
        #[arg(long)]
        no_open: bool,
        /// Do not check GitHub for a newer release on startup
        #[arg(long)]
        no_update_check: bool,
    },
    /// Scan from the terminal
    Scan {
        /// Files or folders
        #[arg(required_unless_present = "text")]
        paths: Vec<PathBuf>,
        /// Scan this string instead of (or as well as) files, e.g. a bit string or base64 blob ("-" reads stdin)
        #[arg(short, long)]
        text: Option<String>,
        /// Flag format, repeatable: -f flag -f 'picoCTF{}' (defaults to your saved web UI settings)
        #[arg(short, long = "format")]
        formats: Vec<String>,
        /// Extra regex to match
        #[arg(long)]
        regex: Option<String>,
        /// Also report anything shaped like word{...}
        #[arg(long)]
        generic: bool,
        /// Case-sensitive prefix matching
        #[arg(long)]
        case_sensitive: bool,
        /// Maximum chain depth
        #[arg(long)]
        depth: Option<usize>,
        /// Extra archive password to try, repeatable
        #[arg(short, long = "password")]
        passwords: Vec<String>,
        /// Wordlist file for cracking encrypted archives (e.g. rockyou.txt)
        #[arg(long)]
        wordlist: Option<PathBuf>,
        /// Abandon a single file after this many milliseconds (0 = no limit)
        #[arg(long)]
        timeout: Option<u64>,
        /// Worker threads for folder scans (0 = number of CPUs)
        #[arg(long)]
        threads: Option<usize>,
        /// Save extracted artifacts (archive members, carved files, repaired images) here
        #[arg(long)]
        extract: Option<PathBuf>,
        /// Write a report of all findings to this file (.md or .json by extension)
        #[arg(long)]
        report: Option<PathBuf>,
        /// Print notes (hints) as well as flags
        #[arg(short, long)]
        verbose: bool,
        /// JSON output to stdout
        #[arg(long)]
        json: bool,
    },
    /// Rebuild a file with a missing or damaged header, cloning it from a good file of the same type
    Repair {
        /// The damaged file
        broken: PathBuf,
        /// A good file of the same type to copy the header from (optional for PDFs)
        #[arg(short, long)]
        template: Option<PathBuf>,
        /// Where to write the result (default: next to the input, named *.repaired.<ext>)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// For non-PDF files: auto, replace (header bytes are damaged) or insert (header bytes were removed)
        #[arg(long, default_value = "auto")]
        mode: String,
        /// For non-PDF files: number of header bytes to copy from the template (normally detected)
        #[arg(long)]
        header_bytes: Option<usize>,
        /// Scan the rebuilt file for flags afterwards
        #[arg(long)]
        scan: bool,
    },
    /// Brute-force web paths, URL parameters, virtual hosts or subdomains (like gobuster), scanning every hit for flags
    Bust {
        /// Base URL (dir, vhost), URL containing FUZZ (fuzz), or domain (dns)
        target: String,
        /// dir, fuzz, vhost or dns (default: fuzz if the URL contains FUZZ, else dir)
        #[arg(short, long)]
        mode: Option<String>,
        /// Wordlist file, or builtin:common / builtin:subdomains
        #[arg(short, long)]
        wordlist: Option<String>,
        /// Extensions to append in dir mode, e.g. php,txt,bak
        #[arg(short = 'x', long, value_delimiter = ',')]
        extensions: Vec<String>,
        #[arg(short, long, default_value_t = 20)]
        threads: usize,
        /// Only show these status codes, e.g. 200-299,301,302,403
        #[arg(short = 's', long, default_value = "")]
        status_codes: String,
        /// Hide these status codes
        #[arg(short = 'b', long, default_value = "404")]
        blacklist: String,
        /// Hide responses of these sizes
        #[arg(long, value_delimiter = ',')]
        exclude_length: Vec<u64>,
        /// Follow redirects
        #[arg(short = 'r', long)]
        follow: bool,
        /// Also try each word with a trailing slash
        #[arg(short = 'f', long)]
        add_slash: bool,
        /// Recurse into found directories this many levels
        #[arg(long, default_value_t = 0)]
        depth: u32,
        /// Extra header, "Name: value" (repeatable)
        #[arg(short = 'H', long)]
        header: Vec<String>,
        #[arg(short = 'c', long, default_value = "")]
        cookies: String,
        /// Basic auth, user:password
        #[arg(short = 'U', long, default_value = "")]
        auth: String,
        #[arg(short = 'a', long, default_value = "")]
        user_agent: String,
        #[arg(long, default_value = "GET")]
        method: String,
        /// Skip TLS certificate checks
        #[arg(short = 'k', long)]
        insecure: bool,
        #[arg(long, default_value_t = 10)]
        timeout: u64,
        /// Pause per thread between requests, in milliseconds
        #[arg(long, default_value_t = 0)]
        delay: u64,
        /// vhost mode: use words as-is instead of word.<domain>
        #[arg(long)]
        no_append_domain: bool,
        /// Don't scan responses for flags
        #[arg(long)]
        no_scan: bool,
        /// Flag format(s) to look for in responses (default: your saved settings)
        #[arg(long = "format")]
        formats: Vec<String>,
        /// Print results as JSON when done
        #[arg(long)]
        json: bool,
    },
    /// Turn obfuscated Python or C (scrambled names, exec layers, macros, inverted ifs) into readable code
    Deobf {
        /// The obfuscated source file ("-" reads stdin)
        file: PathBuf,
        /// Write the cleaned code here instead of stdout
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// python or c (default: guessed from the extension and content)
        #[arg(long)]
        lang: Option<String>,
        /// Also rename short meaningless names (a, b, x1), not only scrambled ones
        #[arg(long)]
        rename_all: bool,
        /// Scan the original and the cleaned code for flags
        #[arg(long)]
        scan: bool,
        /// Print the full result (code, notes, renames) as JSON
        #[arg(long)]
        json: bool,
    },
    /// Unpack the built-in example challenges, or scan them as a self-test (--scan)
    Examples {
        /// Folder to write the examples into
        #[arg(long, default_value = "flagscan-examples")]
        out: PathBuf,
        /// Scan the examples and report which ones were solved (works as a self-test)
        #[arg(long)]
        scan: bool,
    },
    /// Watch a folder and scan each new or changed file as it appears
    Watch {
        /// Folder to watch
        dir: PathBuf,
        /// Flag format, repeatable
        #[arg(short, long = "format")]
        formats: Vec<String>,
        /// Poll interval in seconds
        #[arg(long, default_value_t = 2)]
        interval: u64,
    },
    /// Download and install the latest release from GitHub
    Update,
    /// Print where settings are stored
    ConfigPath,
}

fn main() {
    // Print errors as one readable line (no debug backtrace), and exit non-zero.
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd.unwrap_or(Cmd::Serve { port: 7878, bind: "127.0.0.1".into(), no_open: false, no_update_check: false }) {
        Cmd::Serve { port, bind, no_open, no_update_check } => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(server::serve(server::ServeOpts { bind, port, open: !no_open, update_check: !no_update_check }))
        }
        Cmd::Scan { mut paths, text, formats, regex, generic, case_sensitive, depth, passwords, wordlist, timeout, threads, extract, report, verbose, json } => {
            let mut cfg = ScanConfig::load();
            if !formats.is_empty() {
                cfg.formats = formats;
            }
            if let Some(r) = regex {
                cfg.regex = r;
            }
            cfg.generic |= generic;
            if case_sensitive {
                cfg.case_insensitive = false;
            }
            if let Some(d) = depth {
                cfg.max_depth = d;
            }
            cfg.passwords.extend(passwords);
            if let Some(w) = wordlist {
                cfg.wordlist = w.to_string_lossy().into_owned();
            }
            if let Some(t) = timeout {
                cfg.file_timeout_ms = t;
            }
            if let Some(t) = threads {
                cfg.threads = t;
            }
            if let Some(dir) = &extract {
                std::fs::create_dir_all(dir)?;
            }
            let _tmp = match text {
                Some(t) => {
                    let t = if t == "-" {
                        let mut s = String::new();
                        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
                        s
                    } else {
                        t
                    };
                    let dir = std::env::temp_dir().join(format!("flagscan-text-{}", std::process::id()));
                    std::fs::create_dir_all(&dir)?;
                    let f = dir.join("text.txt");
                    std::fs::write(&f, t)?;
                    paths.push(f);
                    Some(TempDir(dir))
                }
                None => None,
            };
            let res = engine::scan_blocking(&cfg, &paths, extract)?;
            if let Some(path) = &report {
                let is_json = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("json"));
                let body = if is_json { serde_json::to_string_pretty(&res)? } else { engine::report::markdown(&cfg, &paths, &res) };
                std::fs::write(path, body)?;
                eprintln!("report written to {}", path.display());
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
                return Ok(());
            }
            if res.findings.is_empty() {
                println!("no flags found ({} blobs examined)", res.stats.nodes);
            }
            for f in &res.findings {
                println!("{}", f.flag);
                for c in &f.chains {
                    println!("    via {}", c.join(" -> "));
                }
            }
            if verbose {
                for n in &res.notes {
                    println!("note: [{}] {}", n.chain.join(" -> "), n.message);
                }
                for a in &res.artifacts {
                    println!("artifact: {} ({} bytes) {}", a.name, a.size, a.chain.join(" -> "));
                }
            } else if !res.notes.is_empty() {
                println!("({} notes, run with -v to see them)", res.notes.len());
            }
            Ok(())
        }
        Cmd::Repair { broken, template, out, mode, header_bytes, scan } => {
            use flagscan::engine::{repair, util};
            let data = std::fs::read(&broken).map_err(|e| anyhow::anyhow!("{}: {e}", broken.display()))?;
            let tdata = match &template {
                Some(t) => Some(std::fs::read(t).map_err(|e| anyhow::anyhow!("{}: {e}", t.display()))?),
                None => None,
            };
            let mode: repair::Mode = mode.parse().map_err(anyhow::Error::msg)?;
            let r = repair::repair(&data, tdata.as_deref(), mode, header_bytes).map_err(anyhow::Error::msg)?;
            for s in &r.steps {
                println!("- {s}");
            }
            let out = out.unwrap_or_else(|| {
                let stem = broken.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
                broken.with_file_name(format!("{stem}.repaired.{}", util::ext_for(&r.kind)))
            });
            std::fs::write(&out, &r.data)?;
            println!("\nWrote {} ({}, {} bytes)", out.display(), r.kind, r.data.len());
            if scan {
                let res = engine::scan_blocking(&ScanConfig::load(), std::slice::from_ref(&out), None)?;
                if res.findings.is_empty() {
                    println!("no flags found in the rebuilt file");
                }
                for f in &res.findings {
                    println!("{}  [{}]", f.flag, f.chains[0].join(" -> "));
                }
            }
            Ok(())
        }
        Cmd::Bust {
            target,
            mode,
            wordlist,
            extensions,
            threads,
            status_codes,
            blacklist,
            exclude_length,
            follow,
            add_slash,
            depth,
            header,
            cookies,
            auth,
            user_agent,
            method,
            insecure,
            timeout,
            delay,
            no_append_domain,
            no_scan,
            formats,
            json,
        } => {
            use flagscan::bust;
            let mode = match mode.as_deref() {
                None => {
                    if target.contains("FUZZ") {
                        bust::Mode::Fuzz
                    } else {
                        bust::Mode::Dir
                    }
                }
                Some("dir") => bust::Mode::Dir,
                Some("fuzz") => bust::Mode::Fuzz,
                Some("vhost") => bust::Mode::Vhost,
                Some("dns") => bust::Mode::Dns,
                Some(m) => anyhow::bail!("unknown mode {m:?} (dir, fuzz, vhost or dns)"),
            };
            let default_list = if matches!(mode, bust::Mode::Vhost | bust::Mode::Dns) { "builtin:subdomains" } else { "builtin:common" };
            let opts = bust::Opts {
                mode,
                target,
                wordlist: wordlist.unwrap_or_else(|| default_list.into()),
                extensions,
                threads,
                status_include: status_codes,
                status_exclude: blacklist,
                exclude_lengths: exclude_length,
                follow_redirects: follow,
                add_slash,
                recursion: depth,
                method,
                user_agent: if user_agent.is_empty() { bust::Opts::default().user_agent } else { user_agent },
                headers: header,
                cookies,
                basic_auth: auth,
                insecure,
                timeout_secs: timeout,
                delay_ms: delay,
                append_domain: !no_append_domain,
                scan_bodies: !no_scan,
                ..Default::default()
            };
            let mut cfg = ScanConfig::load();
            if !formats.is_empty() {
                cfg.formats = formats;
            }
            let job = bust::start(opts, cfg);
            let mut next = 0;
            let mut notes_shown = 0;
            let mut flags_shown = 0;
            let tty = std::io::IsTerminal::is_terminal(&std::io::stderr());
            loop {
                let fin = job.finished.load(std::sync::atomic::Ordering::Relaxed);
                let p = job.progress(next);
                next = p.next;
                if tty {
                    eprint!("\r\x1b[2K");
                }
                for n in &p.notes[notes_shown..] {
                    eprintln!("[+] {n}");
                }
                notes_shown = p.notes.len();
                if !json {
                    for h in &p.hits {
                        if !h.addrs.is_empty() || mode == bust::Mode::Dns {
                            println!("{:<40} {}", h.path, h.addrs.join(", "));
                            continue;
                        }
                        let mut line = format!("{:<40} (Status: {}) [Size: {}]", h.path, h.status, h.size);
                        if let Some(r) = &h.redirect {
                            line += &format!(" [--> {r}]");
                        }
                        if let Some(t) = &h.title {
                            line += &format!(" \"{t}\"");
                        }
                        println!("{line}");
                    }
                }
                for (f, url) in &p.flags[flags_shown..] {
                    eprintln!("[FLAG] {f}  ({url})");
                }
                flags_shown = p.flags.len();
                if fin {
                    if let Some(e) = p.fatal {
                        anyhow::bail!(e);
                    }
                    if json {
                        let all = job.progress(0);
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "hits": all.hits, "flags": all.flags, "notes": all.notes, "errors": all.errors }))?);
                    }
                    eprintln!(
                        "[+] {} requests in {:.1}s ({:.0}/s), {} hits, {} errors{}",
                        p.done,
                        p.elapsed_ms as f64 / 1000.0,
                        p.rate,
                        p.next,
                        p.errors,
                        p.last_error.map(|e| format!(" (last: {e})")).unwrap_or_default()
                    );
                    break;
                }
                if tty {
                    eprint!("Progress: {} / {} ({:.0}/s, {} errors)", p.done, p.total, p.rate, p.errors);
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Ok(())
        }
        Cmd::Deobf { file, out, lang, rename_all, scan, json } => {
            use flagscan::engine::deobf;
            let (name, src) = if file.as_os_str() == "-" {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
                (None, s)
            } else {
                let b = std::fs::read(&file).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
                (Some(file.to_string_lossy().into_owned()), String::from_utf8_lossy(&b).into_owned())
            };
            let lang = match lang {
                Some(l) => deobf::Lang::parse(&l).ok_or_else(|| anyhow::anyhow!("unknown language {l:?} (use python or c)"))?,
                None => deobf::detect(name.as_deref(), &src),
            };
            let r = deobf::deobfuscate(&src, lang, rename_all).map_err(anyhow::Error::msg)?;
            let flags: Vec<String> = if scan {
                let m = flagscan::config::FlagMatcher::new(&ScanConfig::load())?;
                let mut v: Vec<String> = m.find_all(src.as_bytes()).into_iter().chain(m.find_all(r.code.as_bytes())).chain(m.find_all(r.behaviour.join("\n").as_bytes())).map(|x| x.1).collect();
                v.sort();
                v.dedup();
                v
            } else {
                vec![]
            };
            if json {
                let mut val = serde_json::to_value(&r)?;
                val["flags"] = serde_json::json!(flags);
                println!("{}", serde_json::to_string_pretty(&val)?);
                return Ok(());
            }
            match &out {
                Some(o) => std::fs::write(o, &r.code)?,
                None => print!("{}", r.code),
            }
            let mut notes = String::new();
            for s in &r.summary {
                notes += &format!("  - {s}\n");
            }
            if !r.behaviour.is_empty() {
                notes += "What it does:\n";
                for s in &r.behaviour {
                    notes += &format!("  - {s}\n");
                }
            }
            for w in &r.warnings {
                notes += &format!("  ! {w}\n");
            }
            for f in &flags {
                notes += &format!("Flag: {f}\n");
            }
            if let Some(o) = &out {
                notes += &format!("Wrote {} ({} renames)\n", o.display(), r.renames.len());
            }
            if !notes.is_empty() {
                eprint!("\n[flagscan deobf, {}]\n{notes}", r.language);
            }
            Ok(())
        }
        Cmd::Examples { out, scan } => {
            use flagscan::engine::examples;
            let m = examples::manifest();
            if !scan {
                examples::extract(&out)?;
                println!("Wrote {} example challenges to {}\n", m.examples.len(), out.display());
                for e in &m.examples {
                    println!("  {:<38} {}", e.file, e.technique);
                }
                println!("\nTry them:");
                println!("  flagscan scan {0} --wordlist {0}/{1}", out.display(), m.wordlist);
                println!("or start the web UI (flagscan) and click \"Try the built-in examples\".");
                return Ok(());
            }
            // Self-test: scan into a temp folder unless --out was given explicitly.
            let tmp = tempfile::tempdir()?;
            let dir = if out.as_os_str() == "flagscan-examples" { tmp.path().to_path_buf() } else { out.clone() };
            examples::extract(&dir)?;
            let res = engine::scan_blocking(&examples::config(&dir), std::slice::from_ref(&dir), None)?;
            let results = examples::check(&res);
            let found = results.iter().filter(|(_, ok)| *ok).count();
            for (e, ok) in &results {
                println!("{}  {:<38} {}", if *ok { "found " } else { "MISSED" }, e.file, e.technique);
            }
            for e in m.examples.iter().filter(|e| e.visual) {
                println!("view    {:<38} {}", e.file, e.technique);
            }
            println!("\n{found} of {} examples solved in {:.1}s", results.len(), res.stats.elapsed_ms as f64 / 1000.0);
            if found < results.len() {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::Watch { dir, formats, interval } => {
            let mut cfg = ScanConfig::load();
            if !formats.is_empty() {
                cfg.formats = formats;
            }
            if !dir.is_dir() {
                anyhow::bail!("{} is not a folder", dir.display());
            }
            println!("watching {} (Ctrl-C to stop)", dir.display());
            let mut seen: std::collections::HashMap<PathBuf, (u64, std::time::SystemTime)> = std::collections::HashMap::new();
            let mut flags_shown: std::collections::HashSet<String> = std::collections::HashSet::new();
            loop {
                let mut fresh = Vec::new();
                for e in walkdir::WalkDir::new(&dir).into_iter().flatten() {
                    if !e.file_type().is_file() {
                        continue;
                    }
                    if let Ok(m) = e.metadata() {
                        let key = (m.len(), m.modified().unwrap_or(std::time::UNIX_EPOCH));
                        if seen.get(e.path()) != Some(&key) {
                            seen.insert(e.path().to_path_buf(), key);
                            fresh.push(e.path().to_path_buf());
                        }
                    }
                }
                if !fresh.is_empty()
                    && let Ok(res) = engine::scan_blocking(&cfg, &fresh, None) {
                        for f in &res.findings {
                            if flags_shown.insert(f.flag.clone()) {
                                println!("{}  [{}]", f.flag, f.chains[0].join(" -> "));
                            }
                        }
                    }
                std::thread::sleep(std::time::Duration::from_secs(interval.max(1)));
            }
        }
        Cmd::Update => {
            let info = update::check();
            if let Some(e) = info.error {
                anyhow::bail!("update check failed: {e}");
            }
            if !info.available {
                println!("flagscan v{} is up to date", info.current);
                return Ok(());
            }
            match update::apply()? {
                Some(v) => println!("updated to v{v}"),
                None => println!("already up to date"),
            }
            Ok(())
        }
        Cmd::ConfigPath => {
            println!("{}", ScanConfig::path().map(|p| p.display().to_string()).unwrap_or_else(|| "(none)".into()));
            Ok(())
        }
    }
}

/// Removes a temporary folder when dropped.
struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
