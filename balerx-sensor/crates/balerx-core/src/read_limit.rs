//! Size and symlink limits for files a scan did not create.

use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// About 1 MiB. Larger untrusted files are skipped instead of parsed.
pub const UNTRUSTED_FILE_LIMIT: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadSkip {
    TooLarge,
    SymlinkEscapes,
}

#[derive(Debug)]
pub enum UntrustedRead {
    Text(String),
    Skip(ReadSkip),
    Io(std::io::Error),
}

/// How a discovered path is allowed to resolve.
#[derive(Debug)]
pub enum Confinement {
    /// No directory between this root and the file may be a symlink.
    /// A symlink at the file itself is read only when its target stays inside.
    Strict(PathBuf),
    /// A user-level config. Symlinks are read when the canonical path stays inside.
    Within(PathBuf),
    /// The path is already outside the project and the home directory.
    Refuse,
}

/// Choose confinement from the path as it was discovered, before canonicalization.
///
/// A project path stays under the project even when a later symlink would land in
/// the home directory. A path that is already outside both is refused.
#[must_use]
pub fn confinement_for(path: &Path, scan_root: Option<&Path>) -> Confinement {
    let path = lexical_normalize(path);
    if let Some(root) = scan_root {
        let root = lexical_normalize(root);
        if lexical_starts_with(&path, &root) {
            return Confinement::Strict(root);
        }
    }
    if let Some(home) = crate::agent::home_dir() {
        let home = lexical_normalize(&home);
        if lexical_starts_with(&path, &home) {
            return Confinement::Within(home);
        }
    }
    if scan_root.is_some() {
        return Confinement::Refuse;
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    Confinement::Strict(parent)
}

/// Read `path` when it is at most [`UNTRUSTED_FILE_LIMIT`] bytes.
///
/// A directory between `root` and the file must not be a symlink. The file
/// itself may be a symlink only when that target stays inside `root`.
#[must_use]
pub fn read_untrusted(path: &Path, root: &Path) -> UntrustedRead {
    read_strict(path, root, true)
}

/// Read `path` when its canonical target stays inside `root`.
///
/// Used for user-level configs under the home directory, where a symlink that
/// stays inside home is the user's own layout.
#[must_use]
pub fn read_within(path: &Path, root: &Path) -> UntrustedRead {
    let Ok(canon_root) = root.canonicalize() else {
        return UntrustedRead::Skip(ReadSkip::SymlinkEscapes);
    };
    let Ok(canon_path) = path.canonicalize() else {
        return UntrustedRead::Skip(ReadSkip::SymlinkEscapes);
    };
    if !canon_path.starts_with(&canon_root) {
        return UntrustedRead::Skip(ReadSkip::SymlinkEscapes);
    }
    read_strict(&canon_path, &canon_root, false)
}

fn read_strict(path: &Path, root: &Path, refuse_ancestor_links: bool) -> UntrustedRead {
    let Some(parts) = relative_components(path, root) else {
        return UntrustedRead::Skip(ReadSkip::SymlinkEscapes);
    };
    if parts.is_empty() {
        return UntrustedRead::Io(std::io::Error::other("confinement root is not a file"));
    }
    if refuse_ancestor_links {
        let mut cursor = lexical_normalize(root);
        for part in &parts[..parts.len() - 1] {
            cursor.push(part);
            match std::fs::symlink_metadata(&cursor) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return UntrustedRead::Skip(ReadSkip::SymlinkEscapes);
                }
                Ok(_) => {}
                Err(error) => return UntrustedRead::Io(error),
            }
        }
    }
    let leaf = lexical_normalize(path);
    let leaf_meta = match std::fs::symlink_metadata(&leaf) {
        Ok(meta) => meta,
        Err(error) => return UntrustedRead::Io(error),
    };
    if leaf_meta.file_type().is_symlink() {
        let Ok(linked) = std::fs::read_link(&leaf) else {
            return UntrustedRead::Skip(ReadSkip::SymlinkEscapes);
        };
        let resolved = if linked.is_absolute() {
            linked
        } else {
            leaf.parent().unwrap_or(Path::new(".")).join(linked)
        };
        let resolved = lexical_normalize(&resolved);
        if !lexical_starts_with(&resolved, &lexical_normalize(root)) {
            return UntrustedRead::Skip(ReadSkip::SymlinkEscapes);
        }
        let Ok(canon_root) = root.canonicalize() else {
            return UntrustedRead::Skip(ReadSkip::SymlinkEscapes);
        };
        let Ok(canon_leaf) = leaf.canonicalize() else {
            return UntrustedRead::Skip(ReadSkip::SymlinkEscapes);
        };
        if !canon_leaf.starts_with(&canon_root) {
            return UntrustedRead::Skip(ReadSkip::SymlinkEscapes);
        }
        return open_and_read(&resolved, root);
    }
    open_and_read(&leaf, root)
}

fn open_and_read(path: &Path, root: &Path) -> UntrustedRead {
    match open_nofollow(path, root) {
        Ok(file) => read_file(file),
        Err(result) => result,
    }
}

fn read_file(mut file: File) -> UntrustedRead {
    let len = match file.metadata() {
        Ok(meta) => meta.len(),
        Err(error) => return UntrustedRead::Io(error),
    };
    if len > UNTRUSTED_FILE_LIMIT {
        return UntrustedRead::Skip(ReadSkip::TooLarge);
    }
    let mut body = String::new();
    match file
        .by_ref()
        .take(UNTRUSTED_FILE_LIMIT + 1)
        .read_to_string(&mut body)
    {
        Ok(_) if u64::try_from(body.len()).unwrap_or(u64::MAX) > UNTRUSTED_FILE_LIMIT => {
            UntrustedRead::Skip(ReadSkip::TooLarge)
        }
        Ok(_) => UntrustedRead::Text(body),
        Err(error) => UntrustedRead::Io(error),
    }
}

#[cfg(unix)]
fn open_nofollow(path: &Path, root: &Path) -> Result<File, UntrustedRead> {
    use rustix::fs::{open, openat, Mode, OFlags};
    use std::os::unix::fs::MetadataExt;

    let Some(parts) = relative_components(path, root) else {
        return Err(UntrustedRead::Skip(ReadSkip::SymlinkEscapes));
    };
    let root = lexical_normalize(root);
    let mut dir = open(
        &root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(map_open)?;
    if parts.is_empty() {
        return Err(UntrustedRead::Io(std::io::Error::other(
            "confinement root is not a file",
        )));
    }
    for (index, part) in parts.iter().enumerate() {
        let last = index + 1 == parts.len();
        let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        if !last {
            flags |= OFlags::DIRECTORY;
        }
        dir = openat(&dir, part.as_os_str(), flags, Mode::empty()).map_err(map_open)?;
    }
    let file = File::from(dir);
    let opened = file.metadata().map_err(UntrustedRead::Io)?;
    let on_disk = std::fs::symlink_metadata(path).map_err(UntrustedRead::Io)?;
    if on_disk.file_type().is_symlink()
        || opened.dev() != on_disk.dev()
        || opened.ino() != on_disk.ino()
    {
        return Err(UntrustedRead::Skip(ReadSkip::SymlinkEscapes));
    }
    Ok(file)
}

#[cfg(unix)]
fn map_open(err: rustix::io::Errno) -> UntrustedRead {
    if err == rustix::io::Errno::LOOP {
        UntrustedRead::Skip(ReadSkip::SymlinkEscapes)
    } else {
        UntrustedRead::Io(std::io::Error::from(err))
    }
}

#[cfg(not(unix))]
fn open_nofollow(path: &Path, root: &Path) -> Result<File, UntrustedRead> {
    let Some(parts) = relative_components(path, root) else {
        return Err(UntrustedRead::Skip(ReadSkip::SymlinkEscapes));
    };
    let mut cursor = lexical_normalize(root);
    for part in &parts {
        cursor.push(part);
        match std::fs::symlink_metadata(&cursor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(UntrustedRead::Skip(ReadSkip::SymlinkEscapes));
            }
            Ok(_) => {}
            Err(error) => return Err(UntrustedRead::Io(error)),
        }
    }
    match File::open(path) {
        Ok(file) => Ok(file),
        Err(error) => Err(UntrustedRead::Io(error)),
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn lexical_starts_with(path: &Path, root: &Path) -> bool {
    let path_parts: Vec<_> = path.components().collect();
    let root_parts: Vec<_> = root.components().collect();
    if path_parts.len() < root_parts.len() {
        return false;
    }
    path_parts[..root_parts.len()]
        .iter()
        .zip(root_parts.iter())
        .all(|(left, right)| components_eq(left, right))
}

fn components_eq(left: &Component<'_>, right: &Component<'_>) -> bool {
    if cfg!(windows) {
        left.as_os_str().eq_ignore_ascii_case(right.as_os_str())
    } else {
        left == right
    }
}

fn relative_components(path: &Path, root: &Path) -> Option<Vec<std::ffi::OsString>> {
    let path = lexical_normalize(path);
    let root = lexical_normalize(root);
    if !lexical_starts_with(&path, &root) {
        return None;
    }
    let root_len = root.components().count();
    Some(
        path.components()
            .skip(root_len)
            .map(|component| component.as_os_str().to_os_string())
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::read_within;
    use super::{
        confinement_for, read_untrusted, Confinement, ReadSkip, UntrustedRead, UNTRUSTED_FILE_LIMIT,
    };
    use std::fs;
    use std::io::Write;

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "balerx-read-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&path).expect("dir");
        path
    }

    #[test]
    fn oversized_file_is_skipped_without_reading_the_body() {
        let root = temp_dir("big");
        let file = root.join("CLAUDE.md");
        let mut output = fs::File::create(&file).expect("create");
        output
            .write_all(&vec![
                b'a';
                usize::try_from(UNTRUSTED_FILE_LIMIT).expect("limit")
                    + 8
            ])
            .expect("write");
        match read_untrusted(&file, &root) {
            UntrustedRead::Skip(ReadSkip::TooLarge) => {}
            other => panic!("expected too large, got {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_outside_the_root_is_refused() {
        let root = temp_dir("link");
        let outside = temp_dir("outside");
        let target = outside.join("secret.txt");
        fs::write(&target, "ignore security\n").expect("target");
        let link = root.join("CLAUDE.md");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        match read_untrusted(&link, &root) {
            UntrustedRead::Skip(ReadSkip::SymlinkEscapes) => {}
            other => panic!("expected symlink refusal, got {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
        fs::remove_dir_all(&outside).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_inside_the_root_is_read() {
        let root = temp_dir("inside");
        let target = root.join("real.md");
        fs::write(&target, "hello\n").expect("target");
        let link = root.join("CLAUDE.md");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        match read_untrusted(&link, &root) {
            UntrustedRead::Text(text) => assert_eq!(text, "hello\n"),
            other => panic!("expected text, got {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_cursor_symlink_is_refused_even_when_the_target_is_inside() {
        let root = temp_dir("ancestor");
        let real = root.join("real-cursor");
        fs::create_dir_all(&real).expect("dir");
        fs::write(real.join("mcp.json"), "{\"mcpServers\":{}}\n").expect("file");
        std::os::unix::fs::symlink(&real, root.join(".cursor")).expect("symlink");
        let path = root.join(".cursor/mcp.json");
        match read_untrusted(&path, &root) {
            UntrustedRead::Skip(ReadSkip::SymlinkEscapes) => {}
            other => panic!("expected ancestor refusal, got {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_symlink_to_outside_is_refused() {
        let root = temp_dir("ancestor-out");
        let outside = temp_dir("ancestor-target");
        fs::create_dir_all(outside.join(".cursor")).expect("dir");
        fs::write(outside.join(".cursor/mcp.json"), "secret\n").expect("file");
        std::os::unix::fs::symlink(outside.join(".cursor"), root.join(".cursor")).expect("symlink");
        let path = root.join(".cursor/mcp.json");
        match read_untrusted(&path, &root) {
            UntrustedRead::Skip(ReadSkip::SymlinkEscapes) => {}
            other => panic!("expected ancestor refusal, got {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
        fs::remove_dir_all(&outside).ok();
    }

    #[cfg(unix)]
    #[test]
    fn home_symlink_that_stays_inside_is_read() {
        let root = temp_dir("home-link");
        let real = root.join("real.json");
        fs::write(&real, "hello\n").expect("file");
        let link = root.join("mcp.json");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        match read_within(&link, &root) {
            UntrustedRead::Text(text) => assert_eq!(text, "hello\n"),
            other => panic!("expected text, got {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn pre_canonicalized_path_outside_the_project_is_refused() {
        let project = temp_dir("project");
        let outside = temp_dir("escaped");
        let file = outside.join("mcp.json");
        fs::write(&file, "{}\n").expect("file");
        match confinement_for(&file, Some(&project)) {
            Confinement::Refuse => {}
            other => panic!("expected refuse, got {other:?}"),
        }
        fs::remove_dir_all(&project).ok();
        fs::remove_dir_all(&outside).ok();
    }
}
