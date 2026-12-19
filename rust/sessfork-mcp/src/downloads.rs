use crate::native_host::ensure_dir_no_symlink;
use crate::storage::is_sensitive_secret_path;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const MAX_TRACKED_DOWNLOADS: usize = 64;
pub const MAX_NATIVE_FALLBACK_COPY_BYTES: usize = 64 * 1024 * 1024;
const MAX_DOWNLOAD_FILENAME_CHARS: usize = 160;

fn is_windows_reserved_device_stem(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Sanitize an untrusted download filename into a safe single-segment basename that cannot
/// traverse directories, become a hidden dotfile, overwrite Windows device names, or collide with
/// known credential filenames.
pub fn sanitize_download_filename(raw: &str) -> String {
    let tail = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let mut cleaned: String = tail
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            c => c,
        })
        .collect();

    cleaned = cleaned.trim().trim_start_matches('.').trim().to_string();
    while cleaned.ends_with('.') || cleaned.ends_with(' ') {
        cleaned.pop();
    }

    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return "download.bin".to_string();
    }

    if let Some((stem, ext)) = cleaned.rsplit_once('.') {
        let mut bounded_stem: String = stem.chars().collect();
        let ext_clean: String = ext.chars().take(16).collect();
        if is_windows_reserved_device_stem(&bounded_stem) {
            bounded_stem = format!("_{}", bounded_stem);
        }
        let max_stem = MAX_DOWNLOAD_FILENAME_CHARS.saturating_sub(ext_clean.chars().count() + 1);
        if bounded_stem.chars().count() > max_stem {
            bounded_stem = bounded_stem.chars().take(max_stem).collect();
        }
        cleaned = if ext_clean.is_empty() {
            bounded_stem
        } else {
            format!("{}.{}", bounded_stem, ext_clean)
        };
    } else {
        if is_windows_reserved_device_stem(&cleaned) {
            cleaned = format!("_{}", cleaned);
        }
        if cleaned.chars().count() > MAX_DOWNLOAD_FILENAME_CHARS {
            cleaned = cleaned.chars().take(MAX_DOWNLOAD_FILENAME_CHARS).collect();
        }
    }

    if is_sensitive_secret_path(Path::new(&cleaned)) {
        cleaned.push_str(".downloaded");
    }
    cleaned
}

/// Ensure `<output_dir>`, `<output_dir>/downloads`, and `<output_dir>/downloads/.incoming` exist
/// as `0700` non-symlink directories, returning `(downloads_dir, incoming_dir)`.
pub fn ensure_downloads_incoming_dir(output_dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    ensure_dir_no_symlink(output_dir, true)?;
    let dl_dir = output_dir.join("downloads");
    ensure_dir_no_symlink(&dl_dir, true)?;
    let incoming_dir = dl_dir.join(".incoming");
    ensure_dir_no_symlink(&incoming_dir, true)?;
    Ok((dl_dir, incoming_dir))
}

fn split_stem_ext(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, e),
        _ => (name, ""),
    }
}

/// Atomically create and write a new download file inside `downloads_dir` using `O_CREAT | O_EXCL`
/// (`create_new(true)`) + `O_NOFOLLOW` so consecutive exports with the same name never clobber.
pub fn write_unique_download_file(
    downloads_dir: &Path,
    suggested_name: &str,
    data: &[u8],
) -> Result<PathBuf, String> {
    if data.len() > MAX_NATIVE_FALLBACK_COPY_BYTES {
        return Err(format!(
            "Download payload exceeds {} MiB limit",
            MAX_NATIVE_FALLBACK_COPY_BYTES / (1024 * 1024)
        ));
    }
    let safe_name = sanitize_download_filename(suggested_name);
    let (stem, ext) = split_stem_ext(&safe_name);

    for idx in 0..100usize {
        let candidate_name = if idx == 0 {
            safe_name.clone()
        } else if ext.is_empty() {
            format!("{} ({})", stem, idx)
        } else {
            format!("{} ({}).{}", stem, idx, ext)
        };
        let target = downloads_dir.join(&candidate_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        match opts.open(&target) {
            Ok(mut file) => {
                file.write_all(data)
                    .and_then(|()| file.flush())
                    .map_err(|e| {
                        format!("Failed writing download file '{}': {}", target.display(), e)
                    })?;
                return fs::canonicalize(&target).or(Ok(target));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Failed creating download file '{}': {}",
                    target.display(),
                    e
                ));
            }
        }
    }
    Err(format!(
        "Exhausted 100 unique filenames for '{}'",
        safe_name
    ))
}

/// Move a native CDP downloaded file out of `incoming_dir` into `downloads_dir` under a sanitized,
/// unique non-clobbering name (`file.csv`, `file (1).csv`, ...) via `hard_link` + `remove_file`
/// (with bounded `create_new` copy fallback), enforcing `0600` permissions on Unix.
pub fn finalize_incoming_download(
    downloads_dir: &Path,
    incoming_dir: &Path,
    guid: &str,
    suggested_name: &str,
) -> Result<(PathBuf, u64), String> {
    let canon_dl = fs::canonicalize(downloads_dir).map_err(|e| {
        format!(
            "Failed canonicalizing downloads dir '{}': {}",
            downloads_dir.display(),
            e
        )
    })?;
    let canon_incoming = fs::canonicalize(incoming_dir).map_err(|e| {
        format!(
            "Failed canonicalizing incoming downloads dir '{}': {}",
            incoming_dir.display(),
            e
        )
    })?;

    // With allowAndName, neither a suggested filename nor a late filePath event
    // identifies the bytes. Only consume the owner's GUID in the staging directory.
    if guid.is_empty() || !guid.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')) {
        return Err("Invalid download GUID".into());
    }
    if canon_incoming.parent() != Some(canon_dl.as_path()) {
        return Err("Invalid download staging directory".into());
    }
    let canon_src = canon_incoming.join(guid);
    let meta = fs::symlink_metadata(&canon_src).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(format!(
            "Downloaded target is not a regular file: '{}'",
            canon_src.display()
        ));
    }

    let safe_name = sanitize_download_filename(suggested_name);
    let (stem, ext) = split_stem_ext(&safe_name);

    for idx in 0..100usize {
        let target_name = if idx == 0 {
            safe_name.clone()
        } else if ext.is_empty() {
            format!("{} ({})", stem, idx)
        } else {
            format!("{} ({}).{}", stem, idx, ext)
        };
        let dest = canon_dl.join(&target_name);
        match fs::hard_link(&canon_src, &dest) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
                }
                let _ = fs::remove_file(&canon_src);
                return Ok((dest, meta.len()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                let bytes = fs::read(&canon_src).map_err(|e| {
                    format!(
                        "Failed reading downloaded file '{}': {}",
                        canon_src.display(),
                        e
                    )
                })?;
                let written = write_unique_download_file(&canon_dl, &safe_name, &bytes)?;
                let _ = fs::remove_file(&canon_src);
                return Ok((written, bytes.len() as u64));
            }
        }
    }

    Err(format!(
        "Exhausted 100 unique filenames finalizing '{}'",
        safe_name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dl_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "sessfork_dl_test_{}_{}_{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn sanitize_download_filename_neutralizes_traversal_dotfiles_and_secrets() {
        assert_eq!(sanitize_download_filename("backlinks.csv"), "backlinks.csv");
        assert_eq!(sanitize_download_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_download_filename("..\\..\\.env"), "env");
        assert_eq!(
            sanitize_download_filename("credentials.json"),
            "credentials.json.downloaded"
        );
        assert_eq!(sanitize_download_filename(".dev.vars"), "dev.vars");
        assert_eq!(sanitize_download_filename("CON.csv"), "_CON.csv");
        assert_eq!(sanitize_download_filename("..."), "download.bin");
        assert_eq!(
            sanitize_download_filename("report:2026?.csv"),
            "report_2026_.csv"
        );
    }

    #[test]
    fn write_unique_download_file_increments_without_overwriting() {
        let root = tmp_dl_dir("unique");
        let (dl_dir, _) = ensure_downloads_incoming_dir(&root).expect("dl dir");

        let p1 = write_unique_download_file(&dl_dir, "export.csv", b"row1\n").expect("first");
        let p2 = write_unique_download_file(&dl_dir, "export.csv", b"row2\n").expect("second");
        assert_eq!(p1.file_name().and_then(|s| s.to_str()), Some("export.csv"));
        assert_eq!(
            p2.file_name().and_then(|s| s.to_str()),
            Some("export (1).csv")
        );
        assert_eq!(fs::read(&p1).expect("read p1"), b"row1\n");
        assert_eq!(fs::read(&p2).expect("read p2"), b"row2\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn download_names_are_labels_not_sources() {
        let root = tmp_dl_dir("guid");
        let (dl, incoming) = ensure_downloads_incoming_dir(&root).unwrap();
        let dl = fs::canonicalize(dl).unwrap();
        let a = incoming.join("a1");
        let b = incoming.join("b2");
        fs::write(&b, b"fast").unwrap();
        fs::write(&a, b"slow").unwrap();
        fs::write(incoming.join("shared.txt"), b"unrelated").unwrap();
        let (first, _) = finalize_incoming_download(&dl, &incoming, "b2", "shared.txt").unwrap();
        let (last, _) = finalize_incoming_download(&dl, &incoming, "a1", "shared.txt").unwrap();
        assert_eq!(first, dl.join("shared.txt"));
        assert_eq!(last, dl.join("shared (1).txt"));
        assert_eq!(fs::read(first).unwrap(), b"fast");
        assert_eq!(fs::read(last).unwrap(), b"slow");
        for absent in ["b2", "missing", "../shared.txt", ""] {
            assert!(finalize_incoming_download(&dl, &incoming, absent, "shared.txt").is_err());
        }
        assert_eq!(fs::read(incoming.join("shared.txt")).unwrap(), b"unrelated");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn finalize_incoming_download_moves_without_clobbering_and_sanitizes_dotfiles() {
        let root = tmp_dl_dir("finalize");
        let (dl_dir, incoming_dir) = ensure_downloads_incoming_dir(&root).expect("dirs");

        let raw1 = incoming_dir.join("id1");
        fs::write(&raw1, b"run,1\n").expect("write raw1");
        let (final1, len1) =
            finalize_incoming_download(&dl_dir, &incoming_dir, "id1", "dup.csv")
                .expect("finalize 1");
        assert_eq!(len1, 6);
        assert_eq!(final1.file_name().and_then(|s| s.to_str()), Some("dup.csv"));
        assert!(!raw1.exists());

        let raw2 = incoming_dir.join("id2");
        fs::write(&raw2, b"run,2\n").expect("write raw2");
        let (final2, len2) =
            finalize_incoming_download(&dl_dir, &incoming_dir, "id2", "dup.csv")
                .expect("finalize 2");
        assert_eq!(len2, 6);
        assert_eq!(
            final2.file_name().and_then(|s| s.to_str()),
            Some("dup (1).csv")
        );
        assert!(!raw2.exists());
        assert_eq!(fs::read(&final1).expect("read 1"), b"run,1\n");
        assert_eq!(fs::read(&final2).expect("read 2"), b"run,2\n");

        let dotfile = incoming_dir.join("id3");
        fs::write(&dotfile, b"SECRET=1").expect("write .env");
        let (final_dot, _) =
            finalize_incoming_download(&dl_dir, &incoming_dir, "id3", ".env")
                .expect("finalize dot");
        assert_eq!(final_dot.file_name().and_then(|s| s.to_str()), Some("env"));
        assert!(!dotfile.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
