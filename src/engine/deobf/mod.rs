//! Make obfuscated CTF source readable. Python goes through an AST-based cleaner (run with the
//! system python3, never executing the input); C/C++ through a token-based cleaner in Rust.

pub mod c;

use serde::Serialize;
use std::io::{Read, Write};
use std::process::{Child, Command, Output as ProcOutput, Stdio};
use std::time::{Duration, Instant};

const DEOBF_PY: &str = include_str!("deobf.py");

#[derive(Serialize, Debug, Clone, Default)]
pub struct Output {
    pub language: String,
    pub code: String,
    /// What was changed.
    pub summary: Vec<String>,
    /// What the program does (hashing, encryption, compares, ...).
    pub behaviour: Vec<String>,
    /// (old name, new name, kind)
    pub renames: Vec<(String, String, String)>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Python,
    C,
}

impl Lang {
    pub fn parse(s: &str) -> Option<Lang> {
        match s.to_ascii_lowercase().as_str() {
            "py" | "python" | "python3" => Some(Lang::Python),
            "c" | "cpp" | "c++" | "h" | "cc" => Some(Lang::C),
            _ => None,
        }
    }
}

/// Guess the language from the file name, then from the content.
pub fn detect(name: Option<&str>, src: &str) -> Lang {
    if let Some(ext) = name.and_then(|n| n.rsplit_once('.')).map(|(_, e)| e.to_ascii_lowercase()) {
        match ext.as_str() {
            "py" | "pyw" => return Lang::Python,
            "c" | "h" | "cpp" | "cc" | "cxx" | "hpp" => return Lang::C,
            _ => {}
        }
    }
    let mut c = 0i32;
    let mut py = 0i32;
    for line in src.lines().take(400) {
        let t = line.trim_start();
        if t.starts_with("#include") || t.starts_with("#define") {
            c += 3;
        }
        if t.ends_with(';') || t.ends_with('{') || t == "}" {
            c += 1;
        }
        if t.starts_with("import ") || t.starts_with("from ") || t.starts_with("def ") || t.starts_with("class ") && t.ends_with(':') {
            py += 3;
        }
        if t.ends_with(':') || t.starts_with("print(") || t.contains("lambda ") || t.contains("exec(") {
            py += 1;
        }
    }
    if c > py { Lang::C } else { Lang::Python }
}

pub fn deobfuscate(src: &str, lang: Lang, rename_all: bool) -> Result<Output, String> {
    match lang {
        Lang::C => Ok(c::deobfuscate(src, rename_all)),
        Lang::Python => python(src, rename_all),
    }
}

pub(crate) fn wait_with_timeout(mut child: Child, limit: Duration) -> Option<ProcOutput> {
    // Drain pipes on threads so a chatty child can't block on a full pipe.
    let mut so = child.stdout.take();
    let mut se = child.stderr.take();
    let t1 = std::thread::spawn(move || {
        let mut v = Vec::new();
        if let Some(s) = so.as_mut() {
            let _ = s.read_to_end(&mut v);
        }
        v
    });
    let t2 = std::thread::spawn(move || {
        let mut v = Vec::new();
        if let Some(s) = se.as_mut() {
            let _ = s.read_to_end(&mut v);
        }
        v
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    Some(ProcOutput { status, stdout: t1.join().unwrap_or_default(), stderr: t2.join().unwrap_or_default() })
}

fn find_python() -> Option<String> {
    let mut candidates = vec!["python3".to_string(), "python".to_string()];
    if cfg!(windows) {
        candidates.push("py".to_string());
    }
    if let Ok(p) = std::env::var("FLAGSCAN_PYTHON") {
        candidates.insert(0, p);
    }
    for c in candidates {
        let ok = Command::new(&c)
            .args(["-c", "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Some(c);
        }
    }
    None
}

#[derive(serde::Deserialize)]
struct PyResult {
    ok: bool,
    #[serde(default)]
    error: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    summary: Vec<String>,
    #[serde(default)]
    behaviour: Vec<String>,
    #[serde(default)]
    renames: Vec<(String, String, String)>,
    #[serde(default)]
    warnings: Vec<String>,
}

fn python(src: &str, rename_all: bool) -> Result<Output, String> {
    let py = find_python().ok_or("Python 3.9+ is needed to clean Python code (install python3, or set FLAGSCAN_PYTHON)")?;
    let dir = std::env::temp_dir().join(format!("flagscan-deobf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let script = dir.join("deobf.py");
    std::fs::write(&script, DEOBF_PY).map_err(|e| e.to_string())?;
    let mut cmd = Command::new(&py);
    cmd.arg("-I").arg(&script);
    if rename_all {
        cmd.arg("--rename-all");
    }
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("could not start {py}: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let input = src.to_string();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let out = wait_with_timeout(child, Duration::from_secs(60)).ok_or("the Python cleaner took longer than 60 s and was stopped")?;
    let _ = writer.join();
    let _ = std::fs::remove_dir_all(&dir);
    let res: PyResult = serde_json::from_slice(&out.stdout).map_err(|_| {
        let err = String::from_utf8_lossy(&out.stderr);
        format!("the Python cleaner failed: {}", err.lines().last().unwrap_or("no output"))
    })?;
    if !res.ok {
        return Err(res.error);
    }
    Ok(Output { language: "python".into(), code: res.code, summary: res.summary, behaviour: res.behaviour, renames: res.renames, warnings: res.warnings })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects() {
        assert_eq!(detect(None, "#include <stdio.h>\nint main(){return 0;}"), Lang::C);
        assert_eq!(detect(None, "import os\ndef f():\n    pass\n"), Lang::Python);
        assert_eq!(detect(Some("x.py"), "int x;"), Lang::Python);
    }
}
