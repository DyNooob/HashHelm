//! Foren DEV updates: HTTPS metadata, explicit downloads, no installation or execution.
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const SERVICE: &str = "https://foren.dev/updates/v1";
const MAX_METADATA: u64 = 1024 * 1024;
const MAX_PACKAGE: u64 = 2 * 1024 * 1024 * 1024;
type Result<T> = std::result::Result<T, String>;

pub fn build_number() -> u32 {
    env!("HASHHELM_BUILD_NUMBER").parse().unwrap()
}
pub fn architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "x86",
        other => other,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Options {
    pub channel: String,
    pub lang: String,
}
impl Options {
    pub fn new(channel: &str, lang: &str) -> Result<Self> {
        if !matches!(channel, "stable" | "beta") || !matches!(lang, "zh" | "en") {
            return Err("invalid_options".into());
        }
        Ok(Self {
            channel: channel.into(),
            lang: lang.into(),
        })
    }
    fn url(&self) -> String {
        format!(
            "{SERVICE}/check/?app_id=hashhelm&version={}&build={}&platform={}&arch={}&channel={}&lang={}",
            env!("CARGO_PKG_VERSION").replace('+', "%2B"),
            build_number(),
            std::env::consts::OS,
            architecture(),
            self.channel,
            self.lang
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub platform: String,
    pub arch: String,
    pub package_type: String,
    pub url: String,
    pub sha256: String,
    pub size_bytes: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Release {
    pub release_id: u64,
    pub version: String,
    pub build: u32,
    pub release_notes: String,
    pub published_at: String,
    pub minimum_version: Option<String>,
    pub artifact: Artifact,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Current {
    pub version: String,
    pub build: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct App {
    pub app_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub ok: bool,
    pub schema_version: u32,
    pub app: App,
    pub channel: String,
    pub platform: String,
    pub arch: String,
    pub current: Current,
    pub available: bool,
    pub update_available: bool,
    pub update_required: bool,
    pub status: String,
    pub latest: Option<Release>,
}

fn https_url(raw: &str) -> bool {
    if raw.len() > 8192 || raw.contains(['#', '\\']) || raw.chars().any(char::is_control) {
        return false;
    }
    raw.parse::<ureq::http::Uri>().is_ok_and(|u| {
        u.scheme_str() == Some("https")
            && u.authority().is_some_and(|a| !a.as_str().contains('@'))
            && u.host().is_some_and(|h| !h.is_empty())
    })
}
pub fn validate(report: &Report, options: &Options) -> Result<()> {
    let invalid = || "metadata".to_owned();
    if !report.ok
        || report.schema_version != 1
        || report.app.app_id != "hashhelm"
        || report.channel != options.channel
        || report.platform != std::env::consts::OS
        || report.arch != architecture()
        || report.current.version != env!("CARGO_PKG_VERSION")
        || report.current.build != build_number()
        || report.available != report.latest.is_some()
        || report.update_required && !report.update_available
    {
        return Err(invalid());
    }
    let Some(release) = &report.latest else {
        return if report.status == "no_release"
            && !report.update_available
            && !report.update_required
        {
            Ok(())
        } else {
            Err(invalid())
        };
    };
    let remote = Version::parse(&release.version).map_err(|_| invalid())?;
    let current = Version::parse(env!("CARGO_PKG_VERSION")).map_err(|_| invalid())?;
    let a = &release.artifact;
    if release.release_id == 0
        || release.version.len() > 128
        || !(1..=i32::MAX as u32).contains(&release.build)
        || options.channel == "stable" && !remote.pre.is_empty()
        || release.release_notes.len() > 32768
        || release.published_at.len() > 64
        || a.platform != report.platform
        || (a.arch != report.arch && a.arch != "any")
        || !matches!(a.package_type.as_str(), "portable" | "installer")
        || !https_url(&a.url)
        || a.sha256.len() != 64
        || !a.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        || a.size_bytes.is_some_and(|n| n == 0 || n > MAX_PACKAGE)
    {
        return Err(invalid());
    }
    let order = remote
        .cmp_precedence(&current)
        .then(release.build.cmp(&build_number()));
    let status = if order.is_gt() {
        if remote.cmp_precedence(&current).is_eq() {
            "new_build_available"
        } else {
            "update_available"
        }
    } else if order.is_lt() {
        "current_is_newer"
    } else {
        "up_to_date"
    };
    let required = if let Some(minimum) = &release.minimum_version {
        current
            .cmp_precedence(&Version::parse(minimum).map_err(|_| invalid())?)
            .is_lt()
            && order.is_gt()
    } else {
        false
    };
    if report.status != status
        || report.update_available != order.is_gt()
        || report.update_required != required
    {
        return Err(invalid());
    }
    Ok(())
}

fn agent(download: bool) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .http_status_as_error(false)
        .max_redirects(5)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_per_read(Some(Duration::from_secs(5)))
        .timeout_global(Some(Duration::from_secs(if download { 1800 } else { 10 })))
        .user_agent(concat!(
            "HashHelm/",
            env!("CARGO_PKG_VERSION"),
            " Foren.Dev-Updater/1"
        ))
        .build()
        .into()
}
#[derive(Serialize, Deserialize)]
struct Cache {
    etag: Option<String>,
    report: Report,
}
fn cache_path(data: &Path, options: &Options) -> PathBuf {
    data.join("cache")
        .join(format!("updates-{}-{}.json", options.channel, options.lang))
}
fn cached(data: &Path, options: &Options) -> Option<Cache> {
    let path = cache_path(data, options);
    if fs::metadata(&path).ok()?.len() > MAX_METADATA {
        return None;
    }
    let cache: Cache = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    validate(&cache.report, options).ok()?;
    Some(cache)
}
pub fn check(data: &Path, options: &Options) -> Result<Report> {
    Options::new(&options.channel, &options.lang)?;
    let cache = cached(data, options);
    let client = agent(false);
    let mut request = client
        .get(options.url())
        .header("Accept", "application/json");
    if let Some(etag) = cache
        .as_ref()
        .and_then(|c| c.etag.as_ref())
        .filter(|e| e.len() <= 512)
    {
        request = request.header("If-None-Match", etag);
    }
    let mut response = request.call().map_err(|_| "network")?;
    let report = match response.status().as_u16() {
        304 => cache.ok_or("metadata")?.report,
        200 => {
            let etag = response
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .filter(|s| s.len() <= 512)
                .map(str::to_owned);
            let mut bytes = Vec::new();
            response
                .body_mut()
                .as_reader()
                .take(MAX_METADATA + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| "network")?;
            if bytes.len() as u64 > MAX_METADATA {
                return Err("metadata".into());
            }
            let report: Report = serde_json::from_slice(&bytes).map_err(|_| "metadata")?;
            validate(&report, options)?;
            let _ = fs::create_dir_all(data.join("cache"));
            let _ = crate::settings::write_json(
                &cache_path(data, options),
                &json!(Cache {
                    etag,
                    report: report.clone()
                }),
            );
            report
        }
        code => return Err(format!("http_{code}")),
    };
    validate(&report, options)?;
    Ok(report)
}

// The output is committed only after the entire archive passes both checks.
// A same-directory temporary file gives cancellation and errors automatic cleanup.
fn save_stream(
    mut input: impl Read,
    artifact: &Artifact,
    destination: &Path,
    cancel: &AtomicBool,
    mut progress: impl FnMut(u64),
) -> Result<()> {
    if destination.exists() {
        return Err("exists".into());
    }
    let parent = destination.parent().filter(|p| p.is_dir()).ok_or("io")?;
    let mut temp = tempfile::Builder::new()
        .prefix(".hashhelm-update-")
        .suffix(".partial")
        .tempfile_in(parent)
        .map_err(|_| "io")?;
    let mut hash = Sha256::new();
    let mut received = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    let mut last = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err("cancelled".into());
        }
        let n = input.read(&mut buffer).map_err(|_| "network")?;
        if n == 0 {
            break;
        }
        received = received.checked_add(n as u64).ok_or("size")?;
        if received > MAX_PACKAGE || artifact.size_bytes.is_some_and(|total| received > total) {
            return Err("size".into());
        }
        temp.write_all(&buffer[..n]).map_err(|_| "io")?;
        hash.update(&buffer[..n]);
        if last.elapsed() >= Duration::from_millis(150) {
            progress(received);
            last = Instant::now();
        }
    }
    if cancel.load(Ordering::SeqCst) {
        return Err("cancelled".into());
    }
    if artifact.size_bytes.is_some_and(|n| n != received) || received == 0 {
        return Err("size".into());
    }
    if !format!("{:x}", hash.finalize()).eq_ignore_ascii_case(&artifact.sha256) {
        return Err("checksum".into());
    }
    temp.as_file().sync_all().map_err(|_| "io")?;
    if cancel.load(Ordering::SeqCst) {
        return Err("cancelled".into());
    }
    temp.persist_noclobber(destination).map_err(|e| {
        if e.error.kind() == std::io::ErrorKind::AlreadyExists {
            "exists"
        } else {
            "io"
        }
    })?;
    progress(received);
    Ok(())
}

const MAX_UNPACKED: u64 = 4 * 1024 * 1024 * 1024;
const MAX_FILES: usize = 50_000;
const SEVEN_Z_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

/// Path of the running executable relative to the installation base.
pub fn executable_relative() -> &'static str {
    if cfg!(windows) {
        "HashHelm.exe"
    } else if cfg!(target_os = "macos") {
        "HashHelm.app/Contents/MacOS/HashHelm"
    } else {
        "HashHelm"
    }
}

/// Directory that contains the installed program tree (parent of `HashHelm.app` on macOS).
pub fn install_root(root: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        for ancestor in root.ancestors() {
            if ancestor.extension().is_some_and(|e| e == "app") {
                if let Some(parent) = ancestor.parent() {
                    return parent.to_owned();
                }
            }
        }
    }
    root.to_owned()
}

/// Only relative paths without drive letters, root prefixes or parent segments are accepted.
fn safe_relative(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(char::is_control) {
        return None;
    }
    let normalized = trimmed.replace('\\', "/");
    if normalized.starts_with('/') {
        return None;
    }
    let mut relative = PathBuf::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.contains(':') {
            return None;
        }
        relative.push(part);
    }
    if relative.as_os_str().is_empty() {
        None
    } else {
        Some(relative)
    }
}

struct Extractor<'a> {
    destination: &'a Path,
    cancel: &'a AtomicBool,
    total: u64,
    files: usize,
    progress: &'a mut dyn FnMut(u64, usize),
    last: Instant,
}

impl Extractor<'_> {
    fn entry(
        &mut self,
        name: &str,
        directory: bool,
        mode: Option<u32>,
        reader: &mut dyn Read,
    ) -> Result<()> {
        if self.cancel.load(Ordering::SeqCst) {
            return Err("cancelled".into());
        }
        let relative = safe_relative(name).ok_or("package")?;
        let target = self.destination.join(&relative);
        if directory {
            fs::create_dir_all(&target).map_err(|_| "io")?;
            return Ok(());
        }
        self.files = self.files.checked_add(1).ok_or("package")?;
        if self.files > MAX_FILES {
            return Err("package".into());
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|_| "io")?;
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|_| "package")?;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let count = reader.read(&mut buffer).map_err(|_| "package")?;
            if count == 0 {
                break;
            }
            self.total = self.total.checked_add(count as u64).ok_or("package")?;
            if self.total > MAX_UNPACKED {
                return Err("package".into());
            }
            file.write_all(&buffer[..count]).map_err(|_| "io")?;
            if self.last.elapsed() >= Duration::from_millis(120) {
                (self.progress)(self.total, self.files);
                self.last = Instant::now();
            }
        }
        file.sync_all().map_err(|_| "io")?;
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode & 0o777));
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(())
    }
}

fn extract_archive(
    archive: &Path,
    destination: &Path,
    cancel: &AtomicBool,
    mut progress: impl FnMut(u64, usize),
) -> Result<()> {
    let mut file = fs::File::open(archive).map_err(|_| "io")?;
    let mut magic = [0u8; 6];
    file.read_exact(&mut magic).map_err(|_| "package")?;
    drop(file);
    let mut extractor = Extractor {
        destination,
        cancel,
        total: 0,
        files: 0,
        progress: &mut progress,
        last: Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap(),
    };
    if magic == SEVEN_Z_MAGIC {
        let mut reader = sevenz_rust2::ArchiveReader::new_with_memory_limit(
            fs::File::open(archive).map_err(|_| "io")?,
            sevenz_rust2::Password::empty(),
            128 * 1024,
        )
        .map_err(|_| "package")?;
        let mut failure: Option<String> = None;
        let iteration = reader.for_each_entries(|entry, stream| {
            let directory = entry.is_directory() || entry.name().ends_with(['/', '\\']);
            match extractor.entry(entry.name(), directory, None, stream) {
                Ok(()) => Ok(true),
                Err(error) => {
                    failure = Some(error);
                    Err(sevenz_rust2::Error::Other("extract aborted".into()))
                }
            }
        });
        if let Some(error) = failure {
            return Err(error);
        }
        iteration.map_err(|_| "package")?;
        return Ok(());
    }
    if magic.starts_with(b"PK") {
        let mut archive =
            zip::ZipArchive::new(fs::File::open(archive).map_err(|_| "io")?).map_err(|_| "package")?;
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).map_err(|_| "package")?;
            if entry.is_symlink() {
                return Err("package".into());
            }
            let directory = entry.is_dir() || entry.name().ends_with(['/', '\\']);
            let name = entry.name().to_owned();
            let mode = entry.unix_mode();
            extractor.entry(&name, directory, mode, &mut entry)?;
        }
        return Ok(());
    }
    Err("unsupported".into())
}

fn find_package_root(staging: &Path) -> Option<PathBuf> {
    let binary = executable_relative();
    let mut candidates = Vec::new();
    let mut consider = |directory: &Path| {
        if directory.join(binary).is_file() && !candidates.iter().any(|c| c == directory) {
            candidates.push(directory.to_owned());
        }
    };
    consider(staging);
    if let Ok(entries) = fs::read_dir(staging) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            consider(&path);
            if let Ok(inner) = fs::read_dir(&path) {
                for child in inner.flatten() {
                    let child = child.path();
                    if child.is_dir() {
                        consider(&child);
                    }
                }
            }
        }
    }
    if candidates.len() == 1 {
        candidates.pop()
    } else {
        None
    }
}

fn package_info_matches(info: &Value, release: &Release) -> bool {
    info["version"].as_str() == Some(release.version.as_str())
        && info["build"].as_u64() == Some(release.build as u64)
        && info["platform"].as_str() == Some(std::env::consts::OS)
}

fn verify_package(package_root: &Path, release: &Release, cancel: &AtomicBool) -> Result<()> {
    let binary = package_root.join(executable_relative());
    if !binary.is_file() {
        return Err("package".into());
    }
    let mut command = Command::new(&binary);
    command
        .arg("--hashhelm-platform-info")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command.spawn().map_err(|_| "package")?;
    let stdout = child.stdout.take();
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if cancel.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("cancelled".into());
        }
        match child.try_wait().map_err(|_| "package")? {
            Some(status) => break status,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("package".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    if !status.success() {
        return Err("package".into());
    }
    let mut bytes = Vec::new();
    if let Some(mut output) = stdout {
        output.read_to_end(&mut bytes).map_err(|_| "package")?;
    }
    let info: Value = serde_json::from_slice(&bytes).map_err(|_| "package")?;
    if package_info_matches(&info, release) {
        Ok(())
    } else {
        Err("version".into())
    }
}

fn collect_files(
    directory: &Path,
    prefix: &Path,
    files: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<()> {
    let mut entries = fs::read_dir(directory)
        .map_err(|_| "io")?
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|_| "io")?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        let name_text = name.to_string_lossy();
        if prefix.as_os_str().is_empty()
            && (name_text == "workspace" || name_text.ends_with(".WebView2"))
        {
            continue;
        }
        let relative = prefix.join(&name);
        let path = entry.path();
        let kind = entry.file_type().map_err(|_| "io")?;
        if kind.is_dir() {
            collect_files(&path, &relative, files)?;
        } else if kind.is_file() || (kind.is_symlink() && path.is_file()) {
            if files.len() >= MAX_FILES {
                return Err("package".into());
            }
            files.push((relative, path));
        } else {
            return Err("package".into());
        }
    }
    Ok(())
}

fn same_file(left: &Path, right: &Path) -> bool {
    let Ok(left_meta) = fs::metadata(left) else {
        return false;
    };
    let Ok(right_meta) = fs::metadata(right) else {
        return false;
    };
    if !left_meta.is_file() || !right_meta.is_file() || left_meta.len() != right_meta.len() {
        return false;
    }
    let (Ok(mut a), Ok(mut b)) = (fs::File::open(left), fs::File::open(right)) else {
        return false;
    };
    let mut left_buffer = [0u8; 64 * 1024];
    let mut right_buffer = [0u8; 64 * 1024];
    loop {
        let Ok(n) = a.read(&mut left_buffer) else {
            return false;
        };
        if n == 0 {
            return true;
        }
        if b.read_exact(&mut right_buffer[..n]).is_err() || left_buffer[..n] != right_buffer[..n] {
            return false;
        }
    }
}

fn move_into_backup(target: &Path, backup: &Path) -> bool {
    if let Some(parent) = backup.parent()
        && fs::create_dir_all(parent).is_err()
    {
        return false;
    }
    fs::rename(target, backup).is_ok()
}

/// Replace only files contained in the package; everything else (runtime, workspace, user files)
/// stays untouched. Existing files are moved to a same-volume backup first so failures roll back.
fn install_files(
    package_root: &Path,
    install: &Path,
    cancel: &AtomicBool,
    mut progress: impl FnMut(usize, usize),
) -> Result<usize> {
    if !install.is_dir() {
        return Err("io".into());
    }
    let probe = install.join(format!(".hashhelm-update-probe-{}", std::process::id()));
    fs::write(&probe, b"probe").map_err(|_| "locked")?;
    let _ = fs::remove_file(&probe);
    let binary_rel = PathBuf::from(executable_relative());
    let mut sources = Vec::new();
    collect_files(package_root, Path::new(""), &mut sources)?;
    if !sources.iter().any(|(rel, _)| rel == &binary_rel) {
        return Err("package".into());
    }
    // Skip files that already match the installed copy; always replace the executable.
    let pending: Vec<(PathBuf, PathBuf)> = sources
        .into_iter()
        .filter(|(rel, source)| rel == &binary_rel || !same_file(source, &install.join(rel)))
        .collect();
    if pending.is_empty() {
        return Ok(0);
    }
    let temp_root = install.join(".hashhelm-update-tmp");
    let backup_root = install.join(".hashhelm-update-old");
    let _ = fs::remove_dir_all(&temp_root);
    let _ = fs::remove_dir_all(&backup_root);
    fs::create_dir_all(&temp_root).map_err(|_| "locked")?;
    for (index, (rel, source)) in pending.iter().enumerate() {
        if cancel.load(Ordering::SeqCst) {
            let _ = fs::remove_dir_all(&temp_root);
            return Err("cancelled".into());
        }
        let target = temp_root.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|_| "io")?;
        }
        fs::copy(source, &target).map_err(|_| "io")?;
        progress(index + 1, pending.len());
    }
    let mut applied: Vec<PathBuf> = Vec::new();
    let mut backed_up: Vec<PathBuf> = Vec::new();
    let mut failure: Option<&'static str> = None;
    // Executable last: if anything else fails, the running program is still intact.
    let ordered = pending
        .iter()
        .filter(|(rel, _)| rel != &binary_rel)
        .chain(pending.iter().filter(|(rel, _)| rel == &binary_rel));
    for (rel, _) in ordered {
        let target = install.join(rel);
        if let Some(parent) = target.parent()
            && let Err(_) = fs::create_dir_all(parent)
        {
            failure = Some("io");
            break;
        }
        if target.exists() {
            if target.is_dir() {
                failure = Some("io");
                break;
            }
            let backup = backup_root.join(rel);
            if !move_into_backup(&target, &backup) {
                failure = Some("locked");
                break;
            }
            backed_up.push(rel.clone());
        }
        if fs::rename(temp_root.join(rel), &target).is_err() {
            failure = Some("io");
            break;
        }
        applied.push(rel.clone());
    }
    if let Some(code) = failure {
        for rel in applied.iter().rev() {
            let target = install.join(rel);
            let _ = fs::remove_file(&target);
            let backup = backup_root.join(rel);
            if backup.exists() {
                let _ = fs::rename(&backup, &target);
            }
        }
        for rel in backed_up.iter().rev() {
            if applied.contains(rel) {
                continue;
            }
            let backup = backup_root.join(rel);
            if backup.exists() {
                let _ = fs::rename(&backup, install.join(rel));
            }
        }
        let _ = fs::remove_dir_all(&temp_root);
        let _ = fs::remove_dir_all(&backup_root);
        return Err(code.into());
    }
    let _ = fs::remove_dir_all(&temp_root);
    // The previous executable may still be mapped by this process on Windows; next start cleans up.
    let _ = fs::remove_dir_all(&backup_root);
    Ok(applied.len())
}

#[derive(Default)]
struct State {
    selection: Option<(Options, Report)>,
    saved: Option<PathBuf>,
}
#[derive(Clone)]
pub struct Controller {
    data: PathBuf,
    state: Arc<Mutex<State>>,
    busy: Arc<AtomicBool>,
    downloading: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
}
impl Controller {
    pub fn new(data: PathBuf) -> Self {
        Self {
            data,
            state: Arc::new(Mutex::new(State::default())),
            busy: Arc::new(AtomicBool::new(false)),
            downloading: Arc::new(AtomicBool::new(false)),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
    pub fn downloading(&self) -> bool {
        self.downloading.load(Ordering::SeqCst)
    }
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
    pub fn saved_folder(&self) -> Option<PathBuf> {
        self.state
            .lock()
            .unwrap()
            .saved
            .as_ref()
            .filter(|p| p.is_file())
            .and_then(|p| p.parent().map(Path::to_path_buf))
    }
    pub fn filename(&self) -> Option<String> {
        let state = self.state.lock().unwrap();
        let (_, report) = state.selection.as_ref()?;
        if !report.update_available {
            return None;
        }
        let r = report.latest.as_ref()?;
        let extension = [
            ".tar.gz",
            ".tar.xz",
            ".7z",
            ".zip",
            ".dmg",
            ".pkg",
            ".exe",
            ".msi",
            ".AppImage",
            ".deb",
            ".rpm",
        ]
        .into_iter()
        .find(|s| r.artifact.url.split('?').next().unwrap_or("").ends_with(s))
        .unwrap_or(".bin");
        Some(format!(
            "HashHelm-{}-build{}-{}-{}{extension}",
            r.version, r.build, report.platform, report.arch
        ))
    }
    pub fn check(&self, options: Options, id: u64, emit: impl Fn(Value) + Send + 'static) {
        if self.busy.swap(true, Ordering::SeqCst) {
            emit(json!({"type":"update_error","id":id,"code":"busy"}));
            return;
        }
        self.state.lock().unwrap().selection = None;
        let this = self.clone();
        std::thread::spawn(move || {
            let result = check(&this.data, &options);
            if let Ok(report) = &result {
                this.state.lock().unwrap().selection = Some((options, report.clone()));
            }
            this.busy.store(false, Ordering::SeqCst);
            emit(match result {
                Ok(report) => json!({"type":"update_checked","id":id,"report":report}),
                Err(code) => json!({"type":"update_error","id":id,"code":code}),
            });
        });
    }
    pub fn download(&self, destination: PathBuf, id: u64, emit: impl Fn(Value) + Send + 'static) {
        if self.busy.swap(true, Ordering::SeqCst) {
            emit(json!({"type":"update_error","id":id,"code":"busy"}));
            return;
        }
        let selected = self.state.lock().unwrap().selection.clone();
        self.cancel.store(false, Ordering::SeqCst);
        self.downloading.store(true, Ordering::SeqCst);
        let this = self.clone();
        std::thread::spawn(move || {
            let result = (|| -> Result<()> {
                let (options, old) = selected.ok_or("not_available")?;
                if !old.update_available {
                    return Err("not_available".into());
                }
                // Withdrawn or replaced metadata cannot authorize a new download.
                let fresh = check(&this.data, &options)?;
                let r = fresh
                    .latest
                    .as_ref()
                    .filter(|_| fresh.update_available)
                    .ok_or("withdrawn")?;
                let previous = old.latest.as_ref().ok_or("not_available")?;
                if r.release_id != previous.release_id
                    || r.version != previous.version
                    || r.build != previous.build
                    || r.artifact != previous.artifact
                {
                    return Err("withdrawn".into());
                }
                if this.cancel.load(Ordering::SeqCst) {
                    return Err("cancelled".into());
                }
                emit(
                    json!({"type":"update_progress","id":id,"received":0,"total":r.artifact.size_bytes}),
                );
                let mut response = agent(true)
                    .get(&r.artifact.url)
                    .header("Accept", "application/octet-stream")
                    .call()
                    .map_err(|_| "network")?;
                if response.status().as_u16() != 200 {
                    return Err(format!("http_{}", response.status().as_u16()));
                }
                if let Some(length) = response
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    && (length > MAX_PACKAGE || r.artifact.size_bytes.is_some_and(|n| n != length))
                {
                    return Err("size".into());
                }
                save_stream(
                    response.body_mut().as_reader(),
                    &r.artifact,
                    &destination,
                    &this.cancel,
                    |received| {
                        emit(
                            json!({"type":"update_progress","id":id,"received":received,"total":r.artifact.size_bytes}),
                        )
                    },
                )
            })();
            if result.is_ok() {
                this.state.lock().unwrap().saved = Some(destination.clone());
            }
            this.downloading.store(false, Ordering::SeqCst);
            this.busy.store(false, Ordering::SeqCst);
            emit(match result {
                Ok(()) => json!({"type":"update_downloaded","id":id,"path":destination}),
                Err(code) => json!({"type":"update_error","id":id,"code":code}),
            });
        });
    }
    /// One-click update: download into the data directory, verify, extract, replace program files
    /// and signal the caller to restart. Workspace and runtime directories not present in the
    /// package are preserved.
    pub fn install(&self, root: PathBuf, id: u64, emit: impl Fn(Value) + Send + 'static) {
        if self.busy.swap(true, Ordering::SeqCst) {
            emit(json!({"type":"update_error","id":id,"code":"busy"}));
            return;
        }
        let selected = self.state.lock().unwrap().selection.clone();
        self.cancel.store(false, Ordering::SeqCst);
        self.downloading.store(true, Ordering::SeqCst);
        let this = self.clone();
        std::thread::spawn(move || {
            let result = (|| -> Result<u32> {
                let (options, old) = selected.ok_or("not_available")?;
                if !old.update_available {
                    return Err("not_available".into());
                }
                // Withdrawn or replaced metadata cannot authorize an install.
                let fresh = check(&this.data, &options)?;
                let release = fresh
                    .latest
                    .as_ref()
                    .filter(|_| fresh.update_available)
                    .ok_or("withdrawn")?;
                let previous = old.latest.as_ref().ok_or("not_available")?;
                if release.release_id != previous.release_id
                    || release.version != previous.version
                    || release.build != previous.build
                    || release.artifact != previous.artifact
                {
                    return Err("withdrawn".into());
                }
                let updates = this.data.join("updates");
                fs::create_dir_all(&updates).map_err(|_| "io")?;
                if let Ok(entries) = fs::read_dir(&updates) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_string();
                        if name.starts_with("staging-") || name.starts_with("package-") {
                            let path = entry.path();
                            if path.is_dir() {
                                let _ = fs::remove_dir_all(&path);
                            } else {
                                let _ = fs::remove_file(&path);
                            }
                        }
                    }
                }
                let package = updates.join(format!(
                    "package-{}-{}.bin",
                    release.release_id, release.build
                ));
                emit(json!({"type":"update_stage","id":id,"stage":"downloading"}));
                emit(json!({"type":"update_progress","id":id,"received":0,"total":release.artifact.size_bytes}));
                let mut response = agent(true)
                    .get(&release.artifact.url)
                    .header("Accept", "application/octet-stream")
                    .call()
                    .map_err(|_| "network")?;
                if response.status().as_u16() != 200 {
                    return Err(format!("http_{}", response.status().as_u16()));
                }
                if let Some(length) = response
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    && (length > MAX_PACKAGE
                        || release.artifact.size_bytes.is_some_and(|n| n != length))
                {
                    return Err("size".into());
                }
                save_stream(
                    response.body_mut().as_reader(),
                    &release.artifact,
                    &package,
                    &this.cancel,
                    |received| {
                        emit(json!({"type":"update_progress","id":id,"received":received,"total":release.artifact.size_bytes}));
                    },
                )?;
                if this.cancel.load(Ordering::SeqCst) {
                    return Err("cancelled".into());
                }
                emit(json!({"type":"update_stage","id":id,"stage":"extracting"}));
                let staging = updates.join(format!(
                    "staging-{}-{}",
                    release.release_id, release.build
                ));
                let _ = fs::remove_dir_all(&staging);
                fs::create_dir_all(&staging).map_err(|_| "io")?;
                extract_archive(&package, &staging, &this.cancel, |_, _| {})?;
                emit(json!({"type":"update_stage","id":id,"stage":"verifying"}));
                let package_root = find_package_root(&staging).ok_or("package")?;
                verify_package(&package_root, release, &this.cancel)?;
                emit(json!({"type":"update_stage","id":id,"stage":"installing"}));
                let mut last_done = 0usize;
                install_files(
                    &package_root,
                    &install_root(&root),
                    &this.cancel,
                    |done, total| {
                        if done == total || done >= last_done + 8 {
                            last_done = done;
                            emit(json!({"type":"update_stage","id":id,"stage":"installing","done":done,"total":total}));
                        }
                    },
                )?;
                let _ = fs::remove_file(&package);
                let _ = fs::remove_dir_all(&staging);
                Ok(release.build)
            })();
            this.downloading.store(false, Ordering::SeqCst);
            this.busy.store(false, Ordering::SeqCst);
            match result {
                Ok(build) => emit(json!({"type":"update_installed","id":id,"build":build})),
                Err(code) => emit(json!({"type":"update_error","id":id,"code":code})),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn options() -> Options {
        Options::new("stable", "zh").unwrap()
    }
    fn report() -> Report {
        serde_json::from_value(json!({"ok":true,"schema_version":1,"app":{"app_id":"hashhelm"},"channel":"stable",
            "platform":std::env::consts::OS,"arch":architecture(),"current":{"version":env!("CARGO_PKG_VERSION"),"build":build_number()},
            "available":false,"update_available":false,"update_required":false,"status":"no_release","latest":null})).unwrap()
    }
    fn artifact(bytes: &[u8]) -> Artifact {
        Artifact {
            platform: std::env::consts::OS.into(),
            arch: architecture().into(),
            package_type: "portable".into(),
            url: "https://foren.dev/downloads/HashHelm-99.0.0.zip".into(),
            sha256: format!("{:x}", Sha256::digest(bytes)),
            size_bytes: Some(bytes.len() as u64),
        }
    }
    fn available(version: &str, build: u32, status: &str) -> Report {
        let mut r = report();
        r.available = true;
        r.update_available = matches!(status, "update_available" | "new_build_available");
        r.status = status.into();
        r.latest = Some(Release {
            release_id: 1,
            version: version.into(),
            build,
            release_notes: "<b>plain text</b>".into(),
            published_at: "2026-11-10T00:00:00Z".into(),
            minimum_version: None,
            artifact: artifact(b"archive"),
        });
        r
    }
    #[test]
    fn state_and_version_comparison() {
        validate(&report(), &options()).unwrap();
        validate(&available("99.0.0", 1, "update_available"), &options()).unwrap();
        validate(
            &available(
                env!("CARGO_PKG_VERSION"),
                build_number() + 1,
                "new_build_available",
            ),
            &options(),
        )
        .unwrap();
        validate(&available("0.0.1", 1, "current_is_newer"), &options()).unwrap();
        validate(
            &available(env!("CARGO_PKG_VERSION"), build_number(), "up_to_date"),
            &options(),
        )
        .unwrap();
        let mut r = available("99.0.0", 1, "update_available");
        r.update_available = false;
        assert!(validate(&r, &options()).is_err());
        let mut r = report();
        r.status = "up_to_date".into();
        assert!(validate(&r, &options()).is_err());
        let r = available(
            &format!("{}+abc", env!("CARGO_PKG_VERSION")),
            build_number(),
            "up_to_date",
        );
        validate(&r, &options()).unwrap();
    }
    #[test]
    fn reject_wrong_targets_checksums_and_downgrades() {
        let good = available("99.0.0", 1, "update_available");
        for (key, value) in [
            ("app", json!({"app_id":"another"})),
            ("platform", json!("source")),
            ("arch", json!("unknown")),
            ("schema_version", json!(2)),
            ("update_required", json!(true)),
        ] {
            let mut v = json!(good);
            v[key] = value;
            let r: Report = serde_json::from_value(v).unwrap();
            assert!(validate(&r, &options()).is_err(), "{key}");
        }
        for (key, value) in [
            ("url", json!("http://foren.dev/a.zip")),
            ("url", json!("https://user:pass@foren.dev/a.zip")),
            ("url", json!("https://foren.dev/a.zip#fragment")),
            ("sha256", json!("bad")),
            ("size_bytes", json!(0)),
            ("size_bytes", json!(MAX_PACKAGE + 1)),
            ("package_type", json!("source")),
            ("platform", json!("source")),
            ("arch", json!("mystery")),
        ] {
            let mut v = json!(good);
            v["latest"]["artifact"][key] = value;
            assert!(
                validate(&serde_json::from_value(v).unwrap(), &options()).is_err(),
                "{key}"
            );
        }
        assert!(validate(&available("0.0.1", 1, "update_available"), &options()).is_err());
        assert!(
            validate(
                &available("99.0.0-beta.1", 1, "update_available"),
                &options()
            )
            .is_err()
        );
        let mut beta = available("99.0.0-beta.1", 1, "update_available");
        beta.channel = "beta".into();
        validate(&beta, &Options::new("beta", "en").unwrap()).unwrap();
    }
    #[test]
    fn verified_download_is_atomic_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("update.zip");
        let bytes = b"public synthetic archive bytes";
        let a = artifact(bytes);
        let cancel = AtomicBool::new(false);
        save_stream(&bytes[..], &a, &dest, &cancel, |_| {}).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), bytes);
        assert_eq!(
            save_stream(&b"changed"[..], &a, &dest, &cancel, |_| {}).unwrap_err(),
            "exists"
        );
        assert_eq!(fs::read(&dest).unwrap(), bytes);
        let fail = dir.path().join("bad.zip");
        let mut wrong = bytes.to_vec();
        wrong[0] ^= 1;
        assert_eq!(
            save_stream(&wrong[..], &a, &fail, &cancel, |_| {}).unwrap_err(),
            "checksum"
        );
        assert!(!fail.exists());
        assert_eq!(
            save_stream(&bytes[..3], &a, &fail, &cancel, |_| {}).unwrap_err(),
            "size"
        );
        cancel.store(true, Ordering::SeqCst);
        assert_eq!(
            save_stream(&bytes[..], &a, &fail, &cancel, |_| {}).unwrap_err(),
            "cancelled"
        );
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            1,
            "Partial files must be removed"
        );
    }
    #[test]
    fn cache_is_bound_to_current_version_and_target() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("cache")).unwrap();
        let path = cache_path(dir.path(), &options());
        crate::settings::write_json(
            &path,
            &json!(Cache {
                etag: Some("\"test\"".into()),
                report: report()
            }),
        )
        .unwrap();
        assert!(cached(dir.path(), &options()).is_some());
        let mut r = report();
        r.current.version = "0.0.1".into();
        crate::settings::write_json(
            &path,
            &json!(Cache {
                etag: None,
                report: r
            }),
        )
        .unwrap();
        assert!(cached(dir.path(), &options()).is_none());
    }

    #[test]
    fn update_paths_cannot_escape_destination() {
        assert_eq!(
            safe_relative("HashHelm-1.0/HashHelm.exe").unwrap(),
            PathBuf::from("HashHelm-1.0").join("HashHelm.exe")
        );
        assert_eq!(
            safe_relative("HashHelm-1.0\\assets\\rules\\a.rule").unwrap(),
            PathBuf::from("HashHelm-1.0")
                .join("assets")
                .join("rules")
                .join("a.rule")
        );
        assert_eq!(
            safe_relative("HashHelm-1.0/").unwrap(),
            PathBuf::from("HashHelm-1.0")
        );
        for bad in [
            "",
            "/abs",
            "\\abs",
            "../x",
            "a/../../b",
            "a/./b",
            "C:/x",
            "a//b",
            "a\0b",
        ] {
            assert!(safe_relative(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn archives_extract_and_reject_path_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let zip_path = dir.path().join("package.zip");
        {
            let mut zip = zip::ZipWriter::new(fs::File::create(&zip_path).unwrap());
            let options = zip::write::SimpleFileOptions::default();
            zip.add_directory("HashHelm-9.9.9/", options).unwrap();
            zip.start_file("HashHelm-9.9.9/HashHelm.exe", options)
                .unwrap();
            zip.write_all(b"binary").unwrap();
            zip.finish().unwrap();
        }
        let zip_out = dir.path().join("zip-out");
        fs::create_dir(&zip_out).unwrap();
        extract_archive(&zip_path, &zip_out, &cancel, |_, _| {}).unwrap();
        assert_eq!(
            fs::read(zip_out.join("HashHelm-9.9.9/HashHelm.exe")).unwrap(),
            b"binary"
        );
        let seven_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/update/package.7z");
        let seven_out = dir.path().join("seven-out");
        fs::create_dir(&seven_out).unwrap();
        extract_archive(&seven_path, &seven_out, &cancel, |_, _| {}).unwrap();
        assert_eq!(
            fs::read(seven_out.join("HashHelm-9.9.9/HashHelm.exe")).unwrap(),
            b"seven"
        );
        let evil_zip = dir.path().join("evil.zip");
        {
            let mut zip = zip::ZipWriter::new(fs::File::create(&evil_zip).unwrap());
            zip.start_file("../escape.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"no").unwrap();
            zip.finish().unwrap();
        }
        let evil_out = dir.path().join("evil-out");
        fs::create_dir(&evil_out).unwrap();
        assert_eq!(
            extract_archive(&evil_zip, &evil_out, &cancel, |_, _| {}).unwrap_err(),
            "package"
        );
        assert!(!dir.path().join("escape.txt").exists());
        let unknown = dir.path().join("unknown.bin");
        fs::write(&unknown, b"not an archive").unwrap();
        assert_eq!(
            extract_archive(&unknown, &evil_out, &cancel, |_, _| {}).unwrap_err(),
            "unsupported"
        );
    }

    #[test]
    fn install_replaces_package_files_and_keeps_runtime_and_workspace() {
        fn write(path: &Path, content: &[u8]) {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, content).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let install = dir.path().join("app");
        let staging = dir.path().join("staging");
        let package = staging.join("HashHelm-9.9.9");
        let binary = executable_relative();
        write(&install.join(binary), b"old-binary");
        write(&install.join("assets/rule.txt"), b"old-rule");
        write(&install.join("assets/keep.txt"), b"only-old");
        write(&install.join("hashcat/hashcat.exe"), b"same-engine");
        write(&install.join("runtime/webview2/msedge.dll"), b"runtime");
        write(&install.join("workspace/settings.json"), b"{\"user\":true}");
        write(&package.join(binary), b"new-binary");
        write(&package.join("assets/rule.txt"), b"new-rule");
        write(&package.join("hashcat/hashcat.exe"), b"same-engine");
        write(&package.join("workspace/ignored.txt"), b"package workspace");
        assert_eq!(find_package_root(&staging).unwrap(), package);
        let cancel = AtomicBool::new(false);
        let replaced = install_files(&package, &install, &cancel, |_, _| {}).unwrap();
        assert_eq!(replaced, 2, "binary and changed rule only");
        assert_eq!(fs::read(install.join(binary)).unwrap(), b"new-binary");
        assert_eq!(fs::read(install.join("assets/rule.txt")).unwrap(), b"new-rule");
        assert_eq!(
            fs::read(install.join("assets/keep.txt")).unwrap(),
            b"only-old"
        );
        assert_eq!(
            fs::read(install.join("runtime/webview2/msedge.dll")).unwrap(),
            b"runtime"
        );
        assert_eq!(
            fs::read(install.join("workspace/settings.json")).unwrap(),
            b"{\"user\":true}"
        );
        assert!(!install.join("workspace/ignored.txt").exists());
        assert!(!install.join(".hashhelm-update-tmp").exists());
        assert!(!install.join(".hashhelm-update-old").exists());
    }

    #[test]
    fn interrupted_download_never_commits_and_removes_partial() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("interrupted.zip");
        let bytes = vec![42u8; 200_000];
        let artifact = artifact(&bytes);
        let cancel = AtomicBool::new(false);
        let result = save_stream(&bytes[..], &artifact, &dest, &cancel, |_| {
            cancel.store(true, Ordering::SeqCst)
        });
        assert_eq!(result.unwrap_err(), "cancelled");
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        struct Interrupted;
        impl Read for Interrupted {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("connection lost"))
            }
        }
        cancel.store(false, Ordering::SeqCst);
        assert_eq!(
            save_stream(Interrupted, &artifact, &dest, &cancel, |_| {}).unwrap_err(),
            "network"
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
