use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const OWNER: &str = "abir614";
const REPO: &str = "odoh-client-openwrt";
const MAX_MANIFEST_BYTES: u64 = 16 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DOWNLOAD_TIME: Duration = Duration::from_secs(300);

struct TempDir(PathBuf);

impl TempDir {
    fn create(path: PathBuf) -> io::Result<Self> {
        fs::create_dir(&path)?;
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug)]
struct Manifest {
    version: String,
    tag: String,
    asset: String,
    sha256: String,
}

pub fn run() -> i32 {
    match update() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("[odoh-client] update failed: {error}");
            1
        }
    }
}

fn update() -> Result<(), String> {
    if !is_root() {
        return Err("run 'odoh-client update' as root".to_string());
    }

    let executable = std::env::current_exe()
        .map_err(|e| format!("cannot locate the running executable: {e}"))?;
    if executable.file_name().and_then(|name| name.to_str()) != Some("odoh-client")
        || executable.parent() != Some(Path::new("/usr/sbin"))
    {
        return Err(format!(
            "refusing to replace unexpected executable path: {} (expected /usr/sbin/odoh-client)",
            executable.display()
        ));
    }

    let arch = target_asset_arch().ok_or_else(|| {
        format!(
            "no published updater build for target architecture '{}'",
            std::env::consts::ARCH
        )
    })?;
    let current_version = env!("CARGO_PKG_VERSION");

    let pid = std::process::id();
    let downloads = TempDir::create(PathBuf::from(format!("/tmp/odoh-client-update-{pid}")))
        .map_err(|e| format!("cannot create private temporary directory: {e}"))?;

    println!("[odoh-client] checking maintenance manifest for {arch}...");
    let manifest = fetch_manifest(downloads.path(), arch)?;
    if compare_versions(current_version, &manifest.version)? == std::cmp::Ordering::Greater {
        return Err(format!(
            "refusing downgrade from {current_version} to {}",
            manifest.version
        ));
    }

    let archive = downloads.path().join(&manifest.asset);
    let download_url = format!(
        "https://github.com/{OWNER}/{REPO}/releases/download/{}/{}",
        manifest.tag, manifest.asset
    );
    fetch_url(&download_url, &archive, MAX_ARCHIVE_BYTES)
        .map_err(|e| format!("release download failed: {e}"))?;
    check_file_size(&archive, MAX_ARCHIVE_BYTES, "release archive")?;

    let actual_hash = sha256_file(&archive)?;
    if !constant_time_hex_eq(&actual_hash, &manifest.sha256) {
        return Err("downloaded archive SHA-256 does not match the published manifest; refusing installation".to_string());
    }

    let parent = executable
        .parent()
        .ok_or_else(|| "installed executable has no parent directory".to_string())?;
    let install_tmp = TempDir::create(parent.join(format!(".odoh-client-update-{pid}")))
        .map_err(|e| format!("cannot create same-filesystem staging directory: {e}"))?;
    let new_binary = install_tmp.path().join("odoh-client.new");
    let archive_member = format!("{}/odoh-client", manifest.asset.trim_end_matches(".tar.gz"));

    extract_binary(&archive, &archive_member, &new_binary)?;
    validate_elf(&new_binary, arch)?;
    set_executable_permissions(&new_binary)?;

    // The signed manifest digest authenticates the compressed archive, not the
    // extracted executable. Compare the installed binary with the verified
    // release binary so an unchanged installation is a true no-op.
    let installed_hash = sha256_file(&executable)?;
    let release_binary_hash = sha256_file(&new_binary)?;
    if installed_binary_matches_release(
        current_version,
        &manifest.version,
        &installed_hash,
        &release_binary_hash,
    )? {
        println!(
            "[odoh-client] already up to date (v{current_version}, {arch}); no restart needed"
        );
        return Ok(());
    }

    if compare_versions(current_version, &manifest.version)? == std::cmp::Ordering::Equal {
        println!(
            "[odoh-client] installed version is v{current_version}, but its binary differs; repairing from the verified release"
        );
    } else {
        println!("[odoh-client] installing v{} ({arch})...", manifest.version);
    }

    let backup = parent.join(".odoh-client.previous");
    if let Ok(metadata) = fs::symlink_metadata(&backup) {
        if !metadata.file_type().is_file() {
            return Err(
                "refusing to overwrite non-regular rollback path /usr/sbin/.odoh-client.previous"
                    .to_string(),
            );
        }
        fs::remove_file(&backup)
            .map_err(|e| format!("cannot remove previous rollback file: {e}"))?;
    }

    create_rollback_backup(&executable, &backup)?;
    if let Err(error) = fs::rename(&new_binary, &executable) {
        let _ = fs::remove_file(&backup);
        return Err(format!("atomic executable replacement failed: {error}"));
    }
    sync_parent(parent);

    println!(
        "[odoh-client] installed v{}; restarting OpenWrt service...",
        manifest.version
    );
    let restart = restart_service(Duration::from_secs(15));
    let restart_succeeded = restart
        .as_ref()
        .map(|status| status.success())
        .unwrap_or(false);
    let service_started =
        restart_succeeded && wait_for_service(&executable, Duration::from_secs(8));

    if service_started {
        println!(
            "[odoh-client] update successful: v{} ({arch}); previous binary retained at {}",
            manifest.version,
            backup.display()
        );
        Ok(())
    } else {
        let detail = match restart {
            Ok(status) if !status.success() => format!("service restart exited with {status}"),
            Err(error) => format!("could not restart service: {error}"),
            _ => "service did not appear in /proc after restart".to_string(),
        };
        if let Err(rollback_error) = fs::rename(&backup, &executable) {
            return Err(format!(
                "{detail}; automatic rollback also failed: {rollback_error}; previous binary remains at {}",
                backup.display()
            ));
        }
        sync_parent(parent);
        let _ = restart_service(Duration::from_secs(15));
        Err(format!("{detail}; restored the previous binary"))
    }
}

fn target_asset_arch() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("x86_64"),
        "aarch64" => Some("aarch64"),
        "arm" => Some("armv7"),
        "mips" if cfg!(target_endian = "little") => Some("mipsel"),
        "mips" if cfg!(target_endian = "big") => Some("mips"),
        _ => None,
    }
}

fn fetch_manifest(directory: &Path, arch: &str) -> Result<Manifest, String> {
    let urls = [
        format!("https://github.com/{OWNER}/{REPO}/releases/latest/download/UPDATE-MANIFEST.txt"),
        format!("https://raw.githubusercontent.com/{OWNER}/{REPO}/main/update/stable.txt"),
        format!("https://cdn.jsdelivr.net/gh/{OWNER}/{REPO}@main/update/stable.txt"),
    ];
    let mut errors = Vec::new();
    for (index, url) in urls.iter().enumerate() {
        let path = directory.join(format!("manifest-{index}.txt"));
        let signature_path = directory.join(format!("manifest-{index}.txt.sig"));
        match fetch_url(url, &path, MAX_MANIFEST_BYTES).and_then(|_| {
            check_file_size(&path, MAX_MANIFEST_BYTES, "update manifest")
                .map_err(|e| e.to_string())?;
            let signature_url = format!("{url}.sig");
            fetch_url(&signature_url, &signature_path, 256)
                .map_err(|e| format!("cannot retrieve detached manifest signature: {e}"))?;
            check_file_size(&signature_path, 256, "manifest signature")
                .map_err(|e| e.to_string())?;

            let manifest_bytes =
                fs::read(&path).map_err(|e| format!("cannot read update manifest: {e}"))?;
            let signature_hex = fs::read_to_string(&signature_path)
                .map_err(|e| format!("cannot read manifest signature: {e}"))?;
            verify_manifest_signature(&manifest_bytes, &signature_hex)?;
            let content = std::str::from_utf8(&manifest_bytes)
                .map_err(|_| "update manifest is not valid UTF-8".to_string())?;
            parse_manifest(content, arch)
        }) {
            Ok(manifest) => return Ok(manifest),
            Err(error) => errors.push(format!("{url}: {error}")),
        }
    }
    Err(format!(
        "could not retrieve a valid update manifest from either source ({})",
        errors.join("; ")
    ))
}

const UPDATE_SIGNING_PUBLIC_KEY: [u8; 32] = [
    0xf9, 0x03, 0x3d, 0x73, 0x86, 0xa7, 0xea, 0x8b, 0x20, 0x89, 0xc0, 0xd0, 0x92, 0xb1, 0x5d, 0x3a,
    0xab, 0x3e, 0xda, 0x88, 0x9e, 0xc5, 0xaa, 0x80, 0xee, 0x10, 0x32, 0x6e, 0x0e, 0xc2, 0x61, 0xeb,
];

fn decode_hex<const N: usize>(input: &str) -> Result<[u8; N], String> {
    let value = input.trim();
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("hex value must be exactly {} characters", N * 2));
    }
    let mut output = [0u8; N];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let digit = |byte: u8| -> u8 {
            match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => unreachable!(),
            }
        };
        output[index] = (digit(pair[0]) << 4) | digit(pair[1]);
    }
    Ok(output)
}

fn verify_ed25519(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), String> {
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, public_key)
        .verify(message, signature)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

fn verify_manifest_signature(manifest: &[u8], signature_hex: &str) -> Result<(), String> {
    let signature = decode_hex::<64>(signature_hex)?;
    verify_ed25519(&UPDATE_SIGNING_PUBLIC_KEY, manifest, &signature)
        .map_err(|_| "update manifest Ed25519 signature verification failed".to_string())
}

fn parse_manifest(input: &str, arch: &str) -> Result<Manifest, String> {
    let mut fields = std::collections::BTreeMap::new();
    for (line_number, raw) in input.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("invalid manifest line {}", line_number + 1))?;
        if value.is_empty()
            || fields
                .insert(key.trim().to_string(), value.trim().to_string())
                .is_some()
        {
            return Err(format!(
                "empty or duplicate manifest field on line {}",
                line_number + 1
            ));
        }
    }

    let version = fields
        .get("version")
        .cloned()
        .ok_or("manifest lacks version")?;
    parse_version(&version)?;
    let tag = fields.get("tag").cloned().ok_or("manifest lacks tag")?;
    if tag != format!("v{version}") {
        return Err("manifest tag does not match its version".to_string());
    }
    let asset = fields
        .get(&format!("asset.{arch}"))
        .cloned()
        .ok_or_else(|| format!("manifest has no asset for {arch}"))?;
    let expected_asset = format!("odoh-client-v{version}-openwrt-{arch}.tar.gz");
    if asset != expected_asset {
        return Err(
            "manifest asset name is not the expected architecture-specific filename".to_string(),
        );
    }
    let sha256 = fields
        .get(&format!("sha256.{arch}"))
        .cloned()
        .ok_or_else(|| format!("manifest has no SHA-256 for {arch}"))?;
    if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("manifest contains an invalid SHA-256 digest".to_string());
    }

    Ok(Manifest {
        version,
        tag,
        asset,
        sha256: sha256.to_ascii_lowercase(),
    })
}

fn parse_version(version: &str) -> Result<(u64, u64, u64), String> {
    let mut parts = version.split('.');
    let major = parts
        .next()
        .ok_or("invalid version")?
        .parse()
        .map_err(|_| "invalid major version")?;
    let minor = parts
        .next()
        .ok_or("invalid version")?
        .parse()
        .map_err(|_| "invalid minor version")?;
    let patch = parts
        .next()
        .ok_or("invalid version")?
        .parse()
        .map_err(|_| "invalid patch version")?;
    if parts.next().is_some() {
        return Err("version must be MAJOR.MINOR.PATCH".to_string());
    }
    Ok((major, minor, patch))
}

fn compare_versions(left: &str, right: &str) -> Result<std::cmp::Ordering, String> {
    Ok(parse_version(left)?.cmp(&parse_version(right)?))
}

fn installed_binary_matches_release(
    installed_version: &str,
    release_version: &str,
    installed_sha256: &str,
    release_sha256: &str,
) -> Result<bool, String> {
    Ok(
        compare_versions(installed_version, release_version)? == std::cmp::Ordering::Equal
            && constant_time_hex_eq(installed_sha256, release_sha256),
    )
}

fn fetch_url(url: &str, destination: &Path, max_bytes: u64) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err("refusing non-HTTPS update URL".to_string());
    }
    let _ = fs::remove_file(destination);
    let mut command = Command::new("uclient-fetch")
        .arg("-T")
        .arg("30")
        .arg("-O")
        .arg(destination)
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            format!("OpenWrt uclient-fetch is required for verified HTTPS updates: {e}")
        })?;

    let started = Instant::now();
    loop {
        match command.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(_)) => {
                let _ = fs::remove_file(destination);
                return Err(
                    "uclient-fetch failed; no insecure downloader fallback is attempted"
                        .to_string(),
                );
            }
            Ok(None) => {
                if started.elapsed() > MAX_DOWNLOAD_TIME
                    || fs::metadata(destination)
                        .map(|m| m.len() > max_bytes)
                        .unwrap_or(false)
                {
                    let _ = command.kill();
                    let _ = command.wait();
                    let _ = fs::remove_file(destination);
                    return Err("download exceeded its time or size limit".to_string());
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(error) => {
                let _ = command.kill();
                let _ = command.wait();
                let _ = fs::remove_file(destination);
                return Err(format!("cannot monitor uclient-fetch: {error}"));
            }
        }
    }
}

fn create_rollback_backup(executable: &Path, backup: &Path) -> Result<(), String> {
    if fs::hard_link(executable, backup).is_err() {
        if let Err(error) = fs::copy(executable, backup) {
            let _ = fs::remove_file(backup);
            return Err(format!("cannot create rollback copy: {error}"));
        }
    }
    File::open(backup)
        .and_then(|file| file.sync_all())
        .map_err(|e| format!("cannot sync rollback copy: {e}"))?;
    Ok(())
}

fn check_file_size(path: &Path, maximum: u64, label: &str) -> Result<(), String> {
    let size = fs::metadata(path)
        .map_err(|e| format!("cannot inspect {label}: {e}"))?
        .len();
    if size == 0 || size > maximum {
        return Err(format!("{label} size {size} is outside the allowed range"));
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let output = Command::new("sha256sum")
        .arg(path)
        .output()
        .map_err(|e| format!("sha256sum is required to verify updates: {e}"))?;
    if !output.status.success() {
        return Err("sha256sum failed".to_string());
    }
    let value = String::from_utf8_lossy(&output.stdout);
    let digest = value.split_whitespace().next().unwrap_or_default();
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("sha256sum returned an invalid digest".to_string());
    }
    Ok(digest.to_ascii_lowercase())
}

fn constant_time_hex_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.bytes()
        .zip(right.bytes())
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn extract_binary(archive: &Path, member: &str, destination: &Path) -> Result<(), String> {
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|e| format!("cannot create staged executable: {e}"))?;
    let mut child = Command::new("tar")
        .arg("-xOzf")
        .arg(archive)
        .arg(member)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("tar is required to unpack the update: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "cannot capture tar output".to_string())?;
    let mut output = output;
    let mut limited = stdout.take(MAX_BINARY_BYTES + 1);
    let copied = match io::copy(&mut limited, &mut output) {
        Ok(copied) => copied,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(destination);
            return Err(format!("cannot extract staged executable: {error}"));
        }
    };
    drop(limited);
    if copied > MAX_BINARY_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_file(destination);
        return Err("extracted executable exceeds the maximum allowed size".to_string());
    }
    output
        .sync_all()
        .map_err(|e| format!("cannot sync staged executable: {e}"))?;
    let status = child
        .wait()
        .map_err(|e| format!("cannot wait for tar: {e}"))?;
    if !status.success() {
        let _ = fs::remove_file(destination);
        return Err("archive does not contain the expected executable".to_string());
    }
    check_file_size(destination, MAX_BINARY_BYTES, "new executable")?;
    Ok(())
}

fn validate_elf(path: &Path, arch: &str) -> Result<(), String> {
    let mut file = File::open(path).map_err(|e| format!("cannot read staged executable: {e}"))?;
    let mut header = [0u8; 20];
    file.read_exact(&mut header)
        .map_err(|e| format!("staged executable has a truncated ELF header: {e}"))?;
    if &header[..4] != b"\x7fELF" {
        return Err("downloaded executable is not an ELF binary".to_string());
    }
    let little_endian = match header[5] {
        1 => true,
        2 => false,
        _ => return Err("ELF binary has invalid byte order".to_string()),
    };
    let expected_class = match arch {
        "x86_64" | "aarch64" => 2,
        "armv7" | "mips" | "mipsel" => 1,
        _ => return Err("unsupported executable architecture".to_string()),
    };
    if header[4] != expected_class {
        return Err("ELF class does not match the selected architecture".to_string());
    }
    if (arch == "mips" && little_endian) || (arch != "mips" && !little_endian) {
        return Err("ELF byte order does not match the selected architecture".to_string());
    }
    let machine = if little_endian {
        u16::from_le_bytes([header[18], header[19]])
    } else {
        u16::from_be_bytes([header[18], header[19]])
    };
    let expected_machine = match arch {
        "x86_64" => 62,
        "aarch64" => 183,
        "armv7" => 40,
        "mips" | "mipsel" => 8,
        _ => return Err("unsupported executable architecture".to_string()),
    };
    if machine != expected_machine {
        return Err(format!("ELF machine type {machine} does not match {arch}"));
    }
    Ok(())
}

fn set_executable_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("cannot set executable permissions: {e}"))?;
    }
    Ok(())
}

fn restart_service(timeout: Duration) -> io::Result<std::process::ExitStatus> {
    let mut child = Command::new("/etc/init.d/odoh-client")
        .arg("restart")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "OpenWrt service restart exceeded its time limit",
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_service(executable: &Path, timeout: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < timeout {
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(pid) = name.to_str().and_then(|value| value.parse::<u32>().ok()) else {
                    continue;
                };
                if pid == std::process::id() {
                    continue;
                }
                if fs::read_link(entry.path().join("exe")).ok().as_deref() == Some(executable) {
                    return true;
                }
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    false
}

fn sync_parent(parent: &Path) {
    if let Ok(directory) = File::open(parent) {
        let _ = directory.sync_all();
    }
}

fn is_root() -> bool {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        if let Some(uid_line) = status.lines().find(|line| line.starts_with("Uid:")) {
            return uid_line
                .split_whitespace()
                .nth(1)
                .and_then(|uid| uid.parse::<u32>().ok())
                == Some(0);
        }
    }
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim() == "0")
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_rfc8032_ed25519_test_vector() {
        let public_key =
            decode_hex::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap();
        let signature = decode_hex::<64>(concat!(
            "e5564300c360ac729086e2cc806e828a",
            "84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46b",
            "d25bf5f0595bbe24655141438e7a100b"
        ))
        .unwrap();
        assert!(verify_ed25519(&public_key, b"", &signature).is_ok());
        assert!(verify_ed25519(&public_key, b"tampered", &signature).is_err());
    }

    #[test]
    fn rejects_malformed_manifest_signatures() {
        assert!(decode_hex::<64>("not-a-signature").is_err());
        assert!(decode_hex::<64>(&"00".repeat(63)).is_err());
        assert!(verify_manifest_signature(b"version=0.1.5", &"00".repeat(64)).is_err());
    }

    #[test]
    fn parses_architecture_specific_manifest() {
        let text = "version=0.1.5\ntag=v0.1.5\nasset.mipsel=odoh-client-v0.1.5-openwrt-mipsel.tar.gz\nsha256.mipsel=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        let manifest = parse_manifest(text, "mipsel").unwrap();
        assert_eq!(manifest.version, "0.1.5");
        assert_eq!(manifest.tag, "v0.1.5");
        assert_eq!(manifest.asset, "odoh-client-v0.1.5-openwrt-mipsel.tar.gz");
    }

    #[test]
    fn rejects_manifest_path_injection_and_invalid_digest() {
        let unsafe_asset = "version=0.1.5\ntag=v0.1.5\nasset.mips=../../evil.tar.gz\nsha256.mips=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        assert!(parse_manifest(unsafe_asset, "mips").is_err());
        let invalid_hash = "version=0.1.5\ntag=v0.1.5\nasset.mips=odoh-client-v0.1.5-openwrt-mips.tar.gz\nsha256.mips=xyz\n";
        assert!(parse_manifest(invalid_hash, "mips").is_err());
    }

    #[test]
    fn rejects_duplicate_manifest_keys() {
        let text = "version=0.1.5\nversion=0.1.6\ntag=v0.1.5\nasset.mips=odoh-client-v0.1.5-openwrt-mips.tar.gz\nsha256.mips=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        assert!(parse_manifest(text, "mips").is_err());
    }

    #[test]
    fn version_comparison_is_semantic() {
        assert_eq!(
            compare_versions("0.1.5", "0.1.5").unwrap(),
            std::cmp::Ordering::Equal
        );
        assert_eq!(
            compare_versions("0.1.5", "1.0.0").unwrap(),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_versions("1.0.0", "0.1.5").unwrap(),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn updater_skips_restart_only_when_version_and_executable_digest_match() {
        let digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(installed_binary_matches_release("0.1.6", "0.1.6", digest, digest).unwrap());
        assert!(!installed_binary_matches_release(
            "0.1.6",
            "0.1.6",
            digest,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        )
        .unwrap());
        assert!(!installed_binary_matches_release("0.1.5", "0.1.6", digest, digest).unwrap());
        assert!(!installed_binary_matches_release("0.1.7", "0.1.6", digest, digest).unwrap());
    }

    fn write_test_elf(path: &Path, class: u8, endian: u8, machine: u16) {
        let mut header = [0u8; 20];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = class;
        header[5] = endian;
        let bytes = if endian == 1 {
            machine.to_le_bytes()
        } else {
            machine.to_be_bytes()
        };
        header[18..20].copy_from_slice(&bytes);
        fs::write(path, header).unwrap();
    }

    #[test]
    fn validates_elf_class_endian_and_machine_for_each_target_family() {
        let root = std::env::temp_dir().join(format!("odoh-update-elf-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();

        let x64 = root.join("x64");
        write_test_elf(&x64, 2, 1, 62);
        assert!(validate_elf(&x64, "x86_64").is_ok());

        let mipsel = root.join("mipsel");
        write_test_elf(&mipsel, 1, 1, 8);
        assert!(validate_elf(&mipsel, "mipsel").is_ok());

        let mips = root.join("mips");
        write_test_elf(&mips, 1, 2, 8);
        assert!(validate_elf(&mips, "mips").is_ok());

        let wrong_endian = root.join("wrong-endian");
        write_test_elf(&wrong_endian, 1, 2, 8);
        assert!(validate_elf(&wrong_endian, "mipsel").is_err());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn atomic_replacement_keeps_a_rollback_copy_and_restores_it_atomically() {
        let root = std::env::temp_dir().join(format!("odoh-update-atomic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let executable = root.join("odoh-client");
        let backup = root.join(".odoh-client.previous");
        let staged = root.join("odoh-client.new");
        fs::write(&executable, b"old-binary").unwrap();
        fs::write(&staged, b"new-binary").unwrap();

        create_rollback_backup(&executable, &backup).unwrap();
        fs::rename(&staged, &executable).unwrap();
        assert_eq!(fs::read(&executable).unwrap(), b"new-binary");
        assert_eq!(fs::read(&backup).unwrap(), b"old-binary");

        fs::rename(&backup, &executable).unwrap();
        assert_eq!(fs::read(&executable).unwrap(), b"old-binary");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn digest_comparison_matches_normalized_hex_and_is_constant_time() {
        assert!(constant_time_hex_eq(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
        assert!(!constant_time_hex_eq(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        ));
    }
}
