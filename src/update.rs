//! Self-update from GitHub Releases (prebuilt binaries produced by .github/workflows/release.yml).
//!
//! The GitHub API is tried first. It allows only 60 unauthenticated requests per hour per IP,
//! which a shared office or campus network uses up quickly, so when it fails the latest version
//! is read from the github.com release redirect instead and the archive is downloaded from the
//! release's public URL, verified against the published SHA256SUMS.

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use std::time::Duration;

pub const REPO_OWNER: &str = "MadginCode";
pub const REPO_NAME: &str = "Flagscan";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Serialize, Clone, Debug)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: Option<String>,
    pub available: bool,
    pub url: Option<String>,
    pub error: Option<String>,
}

fn token() -> Option<String> {
    std::env::var("GITHUB_TOKEN").or_else(|_| std::env::var("GH_TOKEN")).ok().filter(|t| !t.is_empty())
}

fn updater() -> Result<self_update::backends::github::Update> {
    if std::env::var_os("FLAGSCAN_UPDATE_NO_API").is_some() {
        bail!("GitHub API skipped (FLAGSCAN_UPDATE_NO_API)");
    }
    let mut b = self_update::backends::github::Update::configure();
    b.repo_owner(REPO_OWNER)
        .repo_name(REPO_NAME)
        .bin_name("flagscan")
        .current_version(VERSION)
        .show_download_progress(false)
        .show_output(false)
        .no_confirm(true);
    // Private repo or rate limits: honour a token if the user has one exported.
    if let Some(t) = token() {
        b.auth_token(&t);
    }
    Ok(b.build()?)
}

// ------------------------------------------------------------------ fallback through github.com

fn agent() -> self_update::ureq::Agent {
    use self_update::ureq;
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        // The OS certificate store, so TLS-inspecting corporate proxies work.
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let config = ureq::Agent::config_builder()
        .tls_config(tls)
        .proxy(ureq::Proxy::try_from_env())
        .timeout_global(Some(Duration::from_secs(120)))
        .user_agent(format!("flagscan/{VERSION}"))
        .build();
    ureq::Agent::new_with_config(config)
}

/// github.com/<repo>/releases/latest redirects to .../releases/tag/vX.Y.Z (no API, no rate limit).
fn latest_via_redirect() -> Result<String> {
    use self_update::ureq::ResponseExt;
    let url = format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/releases/latest");
    let resp = agent().get(&url).call().with_context(|| format!("could not reach {url}"))?;
    let final_url = resp.get_uri().to_string();
    let tag = final_url.rsplit_once("/tag/").map(|(_, t)| t.trim_end_matches('/').to_string()).ok_or_else(|| anyhow!("no release found at {url}"))?;
    Ok(tag.trim_start_matches('v').to_string())
}

fn newer(latest: &str, current: &str) -> bool {
    self_update::version::bump_is_greater(current, latest).unwrap_or(false)
}

fn asset_name(version: &str) -> String {
    let target = self_update::get_target();
    if cfg!(windows) { format!("flagscan-v{version}-{target}.zip") } else { format!("flagscan-v{version}-{target}.tar.gz") }
}

fn download(url: &str) -> Result<Vec<u8>> {
    let mut resp = agent().get(url).call().with_context(|| format!("download failed: {url}"))?;
    let body = resp.body_mut().with_config().limit(200 << 20).read_to_vec().with_context(|| format!("download failed: {url}"))?;
    Ok(body)
}

fn apply_via_github_com() -> Result<Option<String>> {
    use sha2::{Digest, Sha256};
    let latest = latest_via_redirect()?;
    if !newer(&latest, VERSION) {
        return Ok(None);
    }
    let base = format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/releases/download/v{latest}");
    let name = asset_name(&latest);
    let archive = download(&format!("{base}/{name}")).with_context(|| format!("no build for this platform ({}) in v{latest}", self_update::get_target()))?;
    let sums = String::from_utf8_lossy(&download(&format!("{base}/SHA256SUMS"))?).into_owned();
    let want = sums
        .lines()
        .find_map(|l| {
            let mut it = l.split_whitespace();
            let (h, n) = (it.next()?, it.next()?);
            (n.trim_start_matches('*') == name).then(|| h.to_ascii_lowercase())
        })
        .ok_or_else(|| anyhow!("{name} is not listed in SHA256SUMS"))?;
    let got: String = Sha256::digest(&archive).iter().map(|b| format!("{b:02x}")).collect();
    if got != want {
        bail!("checksum mismatch for {name}: refusing to install it");
    }
    let dir = std::env::temp_dir().join(format!("flagscan-update-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let result = (|| {
        let archive_path = dir.join(&name);
        std::fs::write(&archive_path, &archive)?;
        let bin = if cfg!(windows) { "flagscan.exe" } else { "flagscan" };
        self_update::Extract::from_source(&archive_path).extract_file(&dir, bin)?;
        let new_exe = dir.join(bin);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&new_exe, std::fs::Permissions::from_mode(0o755))?;
        }
        self_replace::self_replace(&new_exe).context("could not replace the running program (is its folder writable?)")?;
        Ok::<_, anyhow::Error>(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result?;
    Ok(Some(latest))
}

/// Blocking: query GitHub for a newer release.
pub fn check() -> UpdateInfo {
    let mut info = UpdateInfo { current: VERSION.into(), latest: None, available: false, url: None, error: None };
    match updater().and_then(|u| Ok(u.is_update_available()?)) {
        Ok(Some(rel)) => {
            info.latest = Some(rel.version().to_string());
            info.url = rel.release_notes_url().map(str::to_string);
            info.available = true;
        }
        Ok(None) => info.latest = Some(VERSION.into()),
        Err(api_err) => match latest_via_redirect() {
            Ok(latest) => {
                info.available = newer(&latest, VERSION);
                info.url = Some(format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/releases/tag/v{latest}"));
                info.latest = Some(latest);
            }
            Err(e) => info.error = Some(explain(&format!("{api_err}; fallback: {e:#}"))),
        },
    }
    info
}

/// Blocking: download, verify and replace the running binary. Returns the new version if an
/// update was installed.
pub fn apply() -> Result<Option<String>> {
    let api = updater().and_then(|u| Ok(u.update()?));
    match api {
        Ok(status) => Ok(status.is_updated().then(|| status.version().to_string())),
        Err(api_err) => apply_via_github_com().map_err(|e| anyhow!(explain(&format!("{api_err:#}; fallback: {e:#}")))),
    }
}

/// Turn transport errors into something actionable.
fn explain(err: &str) -> String {
    let lower = err.to_ascii_lowercase();
    let hint = if lower.contains("rate limit") || lower.contains("403") {
        " GitHub is rate-limiting this network; set GITHUB_TOKEN to a personal access token, or download the new version from the releases page."
    } else if lower.contains("dns") || lower.contains("connect") || lower.contains("timed out") || lower.contains("resolve") {
        " flagscan could not reach github.com. Behind a proxy, set HTTPS_PROXY (for example HTTPS_PROXY=http://proxy.example:8080) before starting flagscan."
    } else if lower.contains("certificate") || lower.contains("tls") {
        " The TLS certificate was not trusted; if your network inspects HTTPS, its CA must be in the system certificate store."
    } else if lower.contains("permission") || lower.contains("access is denied") || lower.contains("writable") {
        " flagscan could not overwrite its own file; move it to a folder you can write to, or run the update from an account that can."
    } else {
        ""
    };
    format!("{err}.{hint}")
}

/// Replace the current process with the freshly installed binary.
pub fn restart() -> ! {
    let _ = self_update::restart::restart();
    // If re-exec failed, exit so a supervisor (or the user) can start the new binary.
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_compare() {
        assert!(super::newer("0.5.1", "0.5.0"));
        assert!(!super::newer("0.5.0", "0.5.0"));
        assert!(!super::newer("0.4.0", "0.5.0"));
    }
}
