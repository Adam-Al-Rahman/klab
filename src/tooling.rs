//! Verified local tool management for the operator workstation.
//!
//! Managed binaries live under `~/.local/share/klab/tools`. Existing binaries on
//! PATH are respected; missing tools are downloaded from their upstream source
//! and checked against an upstream SHA-256 digest before installation.

use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use reqwest::blocking::{Client, RequestBuilder, Response};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const K0SCTL_DEFAULT_VERSION: &str = "v0.35.0";
/// SHA-256 of the default release, so that a replaced upstream file is refused.
const K0SCTL_DEFAULT_SHA256: &[(&str, &str)] = &[
    (
        "k0sctl-linux-amd64",
        "ae004109ef3e6af43ab15a88d755d593951101849fee018a64b6401c647561ff",
    ),
    (
        "k0sctl-linux-arm64",
        "9b2a4613a68b19d2a5ebc608f8e43f3abbe9c7372d84e0e2041e492ab08742fd",
    ),
];
const RESTIC_VERSION: &str = "0.20.0";
const RESTIC_SHA256_AMD64: &str =
    "0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7";
const RESTIC_SHA256_ARM64: &str =
    "1188daded239bccb5952a01d2ad33e77a0d3dc34f9d9fc1e7fdda618d44938ef";
const K0SCTL_DOWNLOAD: &str = "https://github.com/k0sproject/k0sctl/releases/download";
const K0SCTL_RELEASE_API: &str = "https://api.github.com/repos/k0sproject/k0sctl/releases/tags";

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

/// Resolve OpenSSH without installing anything. Used by inspect and dry-run
/// paths so a read-only command never changes the operator workstation.
pub fn require_ssh_client() -> Result<PathBuf> {
    find_in_path("ssh").context(
        "OpenSSH client is missing. Read-only inspection/dry-run will not install local packages; run a mutating klab operation to allow klab to provision its local dependency, or make ssh available on PATH",
    )
}

/// Ensure the local OpenSSH client exists. This may install the package on the
/// operator workstation through its detected package manager.
pub fn ensure_ssh_client() -> Result<PathBuf> {
    if let Some(path) = find_in_path("ssh") {
        return Ok(path);
    }

    if env::consts::OS != "linux" {
        bail!("OpenSSH client is missing. Install the platform OpenSSH client or set PATH so `ssh` is available");
    }

    let os_release = fs::read_to_string("/etc/os-release").context(
        "OpenSSH client is missing and /etc/os-release cannot be read to select a package manager",
    )?;
    let distro = parse_os_release_id(&os_release)?;
    let package_manager = local_package_manager(&distro)?;
    tracing::info!(distro = %distro, package_manager, "installing the local OpenSSH client dependency");

    let commands: &[(&str, &[&str])] = match package_manager {
        "apt" => &[
            ("apt-get", &["update"]),
            (
                "apt-get",
                &[
                    "-o",
                    "DPkg::Lock::Timeout=300",
                    "install",
                    "-y",
                    "openssh-client",
                ],
            ),
        ],
        "dnf" => &[("dnf", &["-y", "install", "openssh-clients"])],
        "zypper" => &[(
            "zypper",
            &[
                "--non-interactive",
                "install",
                "--auto-agree-with-licenses",
                "openssh-clients",
            ],
        )],
        "pacman" => &[("pacman", &["-Syu", "--needed", "--noconfirm", "openssh"])],
        _ => unreachable!("local_package_manager returns a supported manager"),
    };
    for &(program, arguments) in commands {
        run_local_package_command(program, arguments)
            .with_context(|| format!("installing OpenSSH client with {program}"))?;
    }
    find_in_path("ssh").context(
        "package installation completed but the `ssh` executable is still not available on PATH",
    )
}

fn parse_os_release_id(contents: &str) -> Result<String> {
    contents
        .lines()
        .find_map(|line| line.strip_prefix("ID="))
        .map(|value| value.trim().trim_matches('"').to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .context("/etc/os-release does not contain a valid ID field")
}

fn local_package_manager(distro: &str) -> Result<&'static str> {
    match distro {
        "ubuntu" | "debian" | "linuxmint" | "pop" | "elementary" => Ok("apt"),
        "fedora" | "rhel" | "rocky" | "almalinux" | "ol" | "centos" => Ok("dnf"),
        "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" | "sles" | "sled" => Ok("zypper"),
        "arch" | "manjaro" | "endeavouros" => Ok("pacman"),
        other => bail!("cannot automatically install OpenSSH on operator distribution {other:?}; install the OpenSSH client using its package manager, then retry"),
    }
}

fn run_local_package_command(program: &str, arguments: &[&str]) -> Result<()> {
    let output = if is_effective_root() {
        Command::new(program).args(arguments).output()
    } else {
        if !Command::new("sudo").args(["-n", "true"]).status().map(|status| status.success()).unwrap_or(false) {
            bail!("installing local OpenSSH client requires root or passwordless sudo; SSH provisioning credentials are separate from local operator privileges");
        }
        let mut command = Command::new("sudo");
        command.arg("-n").arg(program).args(arguments).output()
    }.with_context(|| format!("running {program} {arguments:?}"))?;
    if !output.status.success() {
        bail!(
            "{program} {arguments:?} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn is_effective_root() -> bool {
    #[cfg(unix)]
    {
        // POSIX getuid is not exposed in std; a short `id -u` is portable here.
        Command::new("id")
            .arg("-u")
            .output()
            .map(|output| {
                output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "0"
            })
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub fn ensure_k0sctl() -> Result<PathBuf> {
    let required_version =
        env::var("KLAB_K0SCTL_VERSION").unwrap_or_else(|_| K0SCTL_DEFAULT_VERSION.to_owned());
    if let Some(path) = env::var_os("KLAB_K0SCTL_PATH").map(PathBuf::from) {
        verify_expected_version(&path, "k0sctl", &required_version)?;
        return Ok(path);
    }
    if let Some(path) = find_in_path("k0sctl") {
        if executable_version(&path, "k0sctl").as_deref() == Some(required_version.as_str()) {
            return Ok(path);
        }
        tracing::warn!(path = %path.display(), required = %required_version, "PATH k0sctl version differs from klab's pinned version; using a verified managed binary");
    }
    install_k0sctl(&required_version)
}

/// restic, which stores the backups. Always klab's own tested version.
pub fn ensure_restic() -> Result<PathBuf> {
    let (architecture, expected) = match env::consts::ARCH {
        "x86_64" => ("amd64", RESTIC_SHA256_AMD64),
        "aarch64" => ("arm64", RESTIC_SHA256_ARM64),
        other => bail!("backups are not possible from a computer with the processor {other}"),
    };
    let directory = tool_dir()?.join("restic").join(RESTIC_VERSION);
    let binary = directory.join("restic");
    if is_executable(&binary) {
        return Ok(binary);
    }
    let name = format!("restic_{RESTIC_VERSION}_linux_{architecture}.bz2");
    let bytes = http_client()?
        .get(format!(
            "https://github.com/restic/restic/releases/download/v{RESTIC_VERSION}/{name}"
        ))
        .send_with_retries()
        .context("downloading restic")?
        .error_for_status()
        .context("restic download failed")?
        .bytes()
        .context("reading downloaded restic")?;
    verify_sha256(&bytes, expected, &name)?;
    let mut program = Vec::new();
    std::io::Read::read_to_end(&mut bzip2::read::BzDecoder::new(&bytes[..]), &mut program)
        .context("unpacking restic")?;
    install_binary(&directory, "restic", &program)?;
    Ok(binary)
}

pub fn ensure_kubectl(kubernetes_version: &str) -> Result<PathBuf> {
    let requested = kubectl_semver(kubernetes_version)?;
    if let Some(path) = env::var_os("KLAB_KUBECTL_PATH").map(PathBuf::from) {
        verify_expected_version(&path, "kubectl", &requested)?;
        return Ok(path);
    }
    if let Some(path) = find_in_path("kubectl") {
        if executable_version(&path, "kubectl").as_deref() == Some(requested.as_str()) {
            return Ok(path);
        }
        tracing::debug!(path = %path.display(), required = %requested, "PATH kubectl version differs from the cluster; using a version-matched managed binary");
    }
    install_kubectl(kubernetes_version)
}

fn install_k0sctl(version: &str) -> Result<PathBuf> {
    if env::consts::OS != "linux" {
        bail!("automatic k0sctl installation currently supports Linux operator workstations only");
    }
    let cache_path = tool_dir()?.join("k0sctl").join(version).join("k0sctl");
    if cache_path.is_file() {
        if verify_expected_version(&cache_path, "k0sctl", version).is_ok() {
            return Ok(cache_path);
        }
        fs::remove_file(&cache_path).with_context(|| {
            format!(
                "removing invalid cached k0sctl binary {}",
                cache_path.display()
            )
        })?;
    }
    let client = http_client()?;
    let asset_name = asset_for_arch(env::consts::ARCH)
        .with_context(|| format!("automatic k0sctl installation is unsupported on operator architecture {}; install a verified binary and set KLAB_K0SCTL_PATH", env::consts::ARCH))?;
    let (url, expected) = match pinned_k0sctl_sha256(version, asset_name) {
        // GitHub limits its API per address, which shared networks use up quickly.
        // The checksum is known, so the API is not needed.
        Some(expected) => (
            format!("{K0SCTL_DOWNLOAD}/{version}/{asset_name}"),
            expected,
        ),
        None => k0sctl_release_asset(&client, version, asset_name)?,
    };

    let bytes = client
        .get(&url)
        .send_with_retries()
        .context("downloading k0sctl release asset")?
        .error_for_status()
        .context("k0sctl asset download failed")?
        .bytes()
        .context("reading downloaded k0sctl binary")?;
    verify_sha256(&bytes, &expected, asset_name)?;

    let version_dir = tool_dir()?.join("k0sctl").join(version);
    install_binary(&version_dir, "k0sctl", &bytes)?;
    let installed = version_dir.join("k0sctl");
    verify_expected_version(&installed, "k0sctl", version)?;
    tracing::info!(version, path = %installed.display(), "installed verified managed k0sctl");
    Ok(installed)
}

/// The download address and checksum of a version klab has no checksum for.
fn k0sctl_release_asset(
    client: &Client,
    version: &str,
    asset_name: &str,
) -> Result<(String, String)> {
    let release: GithubRelease = client
        .get(format!("{K0SCTL_RELEASE_API}/{version}"))
        .header("Accept", "application/vnd.github+json")
        .send_with_retries()
        .context("requesting the latest stable k0sctl release metadata")?
        .error_for_status()
        .context("GitHub returned an error for the k0sctl release metadata")?
        .json()
        .context("decoding the k0sctl release metadata")?;

    if release.tag_name != version {
        bail!("GitHub returned k0sctl release {:?} when {:?} was requested; refusing a mismatched tool", release.tag_name, version);
    }

    let asset = release
        .assets
        .iter()
        .find(|asset| asset.name == asset_name)
        .with_context(|| {
            format!(
                "k0sctl release {} does not publish {asset_name}",
                release.tag_name
            )
        })?;

    let expected = asset
        .digest
        .as_deref()
        .and_then(parse_sha256_digest)
        .or_else(|| {
            release
                .body
                .as_deref()
                .and_then(|body| checksum_from_text(body, asset_name))
        })
        .or_else(|| checksum_asset(client, &release, asset_name).ok().flatten())
        .context("the k0sctl release does not expose a SHA-256 checksum; refusing to install an unverifiable binary")?;
    Ok((asset.browser_download_url.clone(), expected))
}

fn pinned_k0sctl_sha256(version: &str, asset_name: &str) -> Option<String> {
    K0SCTL_DEFAULT_SHA256
        .iter()
        .find(|(name, _)| version == K0SCTL_DEFAULT_VERSION && *name == asset_name)
        .map(|(_, digest)| (*digest).to_owned())
}

fn checksum_asset(
    client: &Client,
    release: &GithubRelease,
    binary_name: &str,
) -> Result<Option<String>> {
    let Some(asset) = release.assets.iter().find(|asset| {
        let lower = asset.name.to_ascii_lowercase();
        lower.contains("sha256") || lower.contains("checksum")
    }) else {
        return Ok(None);
    };
    let text = client
        .get(&asset.browser_download_url)
        .send_with_retries()
        .context("downloading k0sctl checksum asset")?
        .error_for_status()
        .context("k0sctl checksum asset download failed")?
        .text()
        .context("reading k0sctl checksum asset")?;
    Ok(checksum_from_text(&text, binary_name))
}

fn checksum_from_text(text: &str, asset_name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        if !line.contains(asset_name) {
            return None;
        }
        line.split(|character: char| !character.is_ascii_hexdigit())
            .find(|token| token.len() == 64 && token.chars().all(|ch| ch.is_ascii_hexdigit()))
            .map(str::to_ascii_lowercase)
    })
}

fn parse_sha256_digest(digest: &str) -> Option<String> {
    let value = digest.strip_prefix("sha256:").unwrap_or(digest);
    (value.len() == 64 && value.chars().all(|ch| ch.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase())
}

fn install_kubectl(kubernetes_version: &str) -> Result<PathBuf> {
    let version = kubectl_semver(kubernetes_version)?;
    let architecture = match env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        architecture => bail!(
            "automatic kubectl installation is unsupported on operator architecture {architecture}"
        ),
    };
    if env::consts::OS != "linux" {
        bail!("automatic kubectl installation currently supports Linux operator workstations only");
    }
    let version_dir = tool_dir()?.join("kubectl").join(&version);
    let cached = version_dir.join("kubectl");
    if cached.is_file() {
        if verify_expected_version(&cached, "kubectl", &version).is_ok() {
            return Ok(cached);
        }
        fs::remove_file(&cached).with_context(|| {
            format!(
                "removing invalid cached kubectl binary {}",
                cached.display()
            )
        })?;
    }
    let base = kubectl_download_url(&version, architecture);
    let client = http_client()?;
    let checksum = client
        .get(format!("{base}.sha256"))
        .send_with_retries()
        .context("downloading the official kubectl SHA-256 file")?
        .error_for_status()
        .context("kubectl checksum endpoint returned an error")?
        .text()
        .context("reading kubectl SHA-256")?
        .trim()
        .to_ascii_lowercase();
    if checksum.len() != 64 || !checksum.chars().all(|ch| ch.is_ascii_hexdigit()) {
        bail!("official kubectl checksum response is malformed; refusing to install kubectl");
    }
    let bytes = client
        .get(&base)
        .send_with_retries()
        .context("downloading kubectl")?
        .error_for_status()
        .context("kubectl download failed")?
        .bytes()
        .context("reading downloaded kubectl")?;
    verify_sha256(&bytes, &checksum, "kubectl")?;

    install_binary(&version_dir, "kubectl", &bytes)?;
    let installed = version_dir.join("kubectl");
    verify_expected_version(&installed, "kubectl", &version)?;
    tracing::info!(version = %version, path = %installed.display(), "installed verified managed kubectl");
    Ok(installed)
}

/// `version` is the output of `kubectl_semver` and already carries its `v`.
fn kubectl_download_url(version: &str, architecture: &str) -> String {
    format!("https://dl.k8s.io/release/{version}/bin/linux/{architecture}/kubectl")
}

fn kubectl_semver(kubernetes_version: &str) -> Result<String> {
    let version = kubernetes_version
        .strip_prefix('v')
        .unwrap_or(kubernetes_version)
        .split('+')
        .next()
        .unwrap_or(kubernetes_version);
    if version.split('.').count() != 3
        || version
            .chars()
            .any(|ch| !(ch.is_ascii_digit() || ch == '.'))
    {
        bail!("cannot derive a valid kubectl version from k0s version {kubernetes_version:?}");
    }
    Ok(format!("v{version}"))
}

fn executable_version(path: &Path, name: &str) -> Option<String> {
    let output = if name == "kubectl" {
        Command::new(path)
            .args(["version", "--client", "-o", "json"])
            .output()
            .ok()?
    } else {
        Command::new(path).arg("version").output().ok()?
    };
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if name == "kubectl" {
        let value: serde_json::Value = serde_json::from_str(&text).ok()?;
        return value
            .pointer("/clientVersion/gitVersion")?
            .as_str()
            .map(str::to_owned);
    }
    text.lines().find_map(|line| {
        line.strip_prefix("version:")
            .map(|value| value.trim().to_owned())
    })
}

/// Download servers sometimes refuse or drop a request for a moment.
trait SendWithRetries {
    fn send_with_retries(self) -> reqwest::Result<Response>;
}

impl SendWithRetries for RequestBuilder {
    fn send_with_retries(self) -> reqwest::Result<Response> {
        for seconds in [2, 5, 10, 20] {
            let Some(attempt) = self.try_clone() else {
                break;
            };
            match attempt.send() {
                Ok(response)
                    if response.status().is_server_error() || response.status().as_u16() == 429 => {
                }
                Err(_) => {}
                answered => return answered,
            }
            std::thread::sleep(Duration::from_secs(seconds));
        }
        self.send()
    }
}

fn http_client() -> Result<Client> {
    Client::builder()
        .user_agent(concat!("klab/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(180))
        .build()
        .context("building HTTPS client for verified tool downloads")
}

fn tool_dir() -> Result<PathBuf> {
    if let Some(path) = env::var_os("KLAB_DATA_DIR") {
        return Ok(PathBuf::from(path).join("tools"));
    }
    let home = env::var_os("HOME")
        .context("HOME is not set; set KLAB_DATA_DIR to choose klab's managed tool directory")?;
    Ok(PathBuf::from(home).join(".local/share/klab/tools"))
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .map(|directory| directory.join(binary))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|metadata| metadata.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn verify_expected_version(path: &Path, name: &str, expected: &str) -> Result<()> {
    verify_executable(path, name)?;
    let actual = executable_version(path, name)
        .with_context(|| format!("could not read the {name} version from {}", path.display()))?;
    if actual != expected {
        bail!(
            "{name} at {} reports version {actual}, but klab requires {expected}",
            path.display()
        );
    }
    Ok(())
}

fn verify_executable(path: &Path, name: &str) -> Result<()> {
    if !is_executable(path) {
        bail!(
            "{name} binary {} is missing or not executable",
            path.display()
        );
    }
    let mut command = Command::new(path);
    if name == "kubectl" {
        command.args(["version", "--client", "-o", "json"]);
    } else {
        command.arg("version");
    }
    let output = command
        .output()
        .with_context(|| format!("executing {} to verify {name}", path.display()))?;
    if !output.status.success() {
        bail!(
            "{name} verification failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn verify_sha256(bytes: &[u8], expected: &str, name: &str) -> Result<()> {
    let actual = format!("{:x}", Sha256::digest(bytes));
    if actual != expected.to_ascii_lowercase() {
        bail!("SHA-256 mismatch for {name}: expected {expected}, received {actual}; refusing to install");
    }
    Ok(())
}

fn install_binary(directory: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    fs::create_dir_all(directory)
        .with_context(|| format!("creating managed tool directory {}", directory.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    }
    let destination = directory.join(name);
    let temporary = directory.join(format!(".{name}.{}.tmp", std::process::id()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .with_context(|| format!("creating temporary binary {}", temporary.display()))?;
        file.write_all(bytes)
            .context("writing verified tool binary")?;
        file.sync_all().context("syncing verified tool binary")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))?;
        }
        fs::rename(&temporary, &destination)
            .with_context(|| format!("atomically installing {}", destination.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn asset_for_arch(architecture: &str) -> Option<&'static str> {
    match architecture {
        "x86_64" => Some("k0sctl-linux-amd64"),
        "aarch64" => Some("k0sctl-linux-arm64"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_download_is_repeated_after_a_temporary_refusal() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for status in ["429 Too Many Requests", "200 OK"] {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 2048]).unwrap();
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                )
                .unwrap();
            }
        });
        let response = http_client()
            .unwrap()
            .get(format!("http://{address}/"))
            .send_with_retries()
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        server.join().unwrap();
    }

    #[test]
    fn parses_github_sha256_digest() {
        let digest = format!("sha256:{}", "a".repeat(64));
        assert_eq!(parse_sha256_digest(&digest), Some("a".repeat(64)));
        assert!(parse_sha256_digest("sha256:bad").is_none());
    }

    #[test]
    fn extracts_asset_checksum_from_release_body() {
        let expected = "ae004109ef3e6af43ab15a88d755d593951101849fee018a64b6401c647561ff";
        let body = format!("### SHA256 Checksums\n`{expected} *k0sctl-linux-amd64\n` ");
        assert_eq!(
            checksum_from_text(&body, "k0sctl-linux-amd64"),
            Some(expected.to_owned())
        );
    }

    #[test]
    fn kubectl_download_url_has_a_single_version_prefix() {
        let version = kubectl_semver("v1.36.8+k0s.0").unwrap();
        assert_eq!(version, "v1.36.8");
        assert_eq!(
            kubectl_download_url(&version, "amd64"),
            "https://dl.k8s.io/release/v1.36.8/bin/linux/amd64/kubectl"
        );
    }

    #[test]
    fn default_k0sctl_is_pinned_for_every_supported_architecture() {
        for architecture in ["x86_64", "aarch64"] {
            let asset = asset_for_arch(architecture).unwrap();
            let digest = pinned_k0sctl_sha256(K0SCTL_DEFAULT_VERSION, asset).unwrap();
            assert_eq!(parse_sha256_digest(&digest), Some(digest));
            assert!(pinned_k0sctl_sha256("v0.0.0", asset).is_none());
        }
    }

    #[test]
    fn verifies_sha256_content() {
        let bytes = b"klab";
        let expected = format!("{:x}", Sha256::digest(bytes));
        assert!(verify_sha256(bytes, &expected, "fixture").is_ok());
        assert!(verify_sha256(bytes, &"0".repeat(64), "fixture").is_err());
    }

    #[test]
    fn parses_os_release_id() {
        assert_eq!(
            parse_os_release_id("NAME=Ubuntu\nID=Ubuntu\nVERSION_ID=26.04\n").unwrap(),
            "ubuntu"
        );
    }

    #[test]
    fn maps_operator_package_managers() {
        assert_eq!(local_package_manager("ubuntu").unwrap(), "apt");
        assert_eq!(local_package_manager("arch").unwrap(), "pacman");
        assert_eq!(local_package_manager("fedora").unwrap(), "dnf");
        assert_eq!(
            local_package_manager("opensuse-tumbleweed").unwrap(),
            "zypper"
        );
        assert!(local_package_manager("unknown").is_err());
    }

    #[test]
    fn maps_supported_linux_architectures() {
        assert_eq!(asset_for_arch("x86_64"), Some("k0sctl-linux-amd64"));
        assert_eq!(asset_for_arch("aarch64"), Some("k0sctl-linux-arm64"));
        assert_eq!(asset_for_arch("riscv64"), None);
    }
}
