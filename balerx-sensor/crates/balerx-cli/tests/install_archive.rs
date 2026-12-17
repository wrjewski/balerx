//! The public install script must extract with both GNU tar and bsdtar, and
//! must reject an archive that hides a symlink or a write-through member.

#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

fn install_script() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let private = manifest.join("../../../scripts/oss-public/install.sh");
    let public = manifest.join("../../../install.sh");
    if private.is_file() {
        private
    } else {
        public
    }
}

#[cfg(unix)]
fn sh(script: &Path, body: &str) -> std::process::Output {
    Command::new("sh")
        .arg("-c")
        .arg(format!(r#"BALERX_INSTALL_LIB=1 . "$1"; {body}"#))
        .arg("sh")
        .arg(script)
        .output()
        .expect("sh")
}

#[test]
fn install_script_rejects_a_version_with_an_embedded_newline() {
    let script = install_script();
    let ok = Command::new("sh")
        .arg("-c")
        .arg(r#"BALERX_INSTALL_LIB=1 . "$1"; balerx_version_ok "$2""#)
        .arg("sh")
        .arg(&script)
        .arg("1.2.3")
        .status()
        .expect("sh");
    assert!(ok.success());
    // Build the newline inside the shell. A Windows process argument cannot
    // carry a newline, so passing it as argv never reaches balerx_version_ok.
    let bad = Command::new("sh")
        .arg("-c")
        .arg(
            r#"BALERX_INSTALL_LIB=1 . "$1"
bad=$(printf '0.2.0\n../../evil')
balerx_version_ok "$bad""#,
        )
        .arg("sh")
        .arg(&script)
        .status()
        .expect("sh");
    assert!(!bad.success(), "newline version must fail");
}

#[cfg(unix)]
fn work_dir() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "balerx-install-archive-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("dir");
    root
}

#[cfg(unix)]
fn assert_extract_fails(script: &Path, archive: &Path, stage: &Path) {
    std::fs::create_dir_all(stage).expect("stage");
    let rejected = sh(
        script,
        &format!(
            "balerx_extract_archive '{}' '{}'",
            archive.display(),
            stage.display()
        ),
    );
    assert!(
        !rejected.status.success(),
        "archive must be rejected: {}",
        String::from_utf8_lossy(&rejected.stderr)
    );
}

#[cfg(unix)]
fn write_malicious_archives(root: &Path, outside: &Path) {
    let evil_tar = root.join("evil.tar.gz");
    let evil_zip = root.join("evil.zip");
    let builder = format!(
        r##"
import io, stat, tarfile, zipfile
outside = {outside:?}
with tarfile.open({tar:?}, "w:gz") as tar:
    link = tarfile.TarInfo("escape")
    link.type = tarfile.SYMTYPE
    link.linkname = outside
    tar.addfile(link)
    payload = b"pwned\n"
    through = tarfile.TarInfo("escape/owned")
    through.size = len(payload)
    tar.addfile(through, io.BytesIO(payload))
    body = b"#!/bin/sh\n"
    binary = tarfile.TarInfo("balerx")
    binary.size = len(body)
    binary.mode = 0o755
    tar.addfile(binary, io.BytesIO(body))
with zipfile.ZipFile({zip:?}, "w") as zipped:
    info = zipfile.ZipInfo("balerx")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    zipped.writestr(info, outside)
    zipped.writestr("balerx.exe", b"not-the-binary")
"##,
        outside = outside.display().to_string(),
        tar = evil_tar.display().to_string(),
        zip = evil_zip.display().to_string(),
    );
    let python = Command::new("python3")
        .arg("-c")
        .arg(&builder)
        .status()
        .expect("python3");
    assert!(python.success(), "python archive builder");
}

#[cfg(unix)]
#[test]
fn install_script_extracts_a_regular_binary_and_rejects_link_archives() {
    let script = install_script();
    let root = work_dir();
    let outside = root.join("outside");
    std::fs::create_dir_all(&outside).expect("outside");
    let good = root.join("good");
    std::fs::create_dir_all(&good).expect("good");
    std::fs::write(good.join("balerx"), b"#!/bin/sh\necho ok\n").expect("binary");
    let archive = root.join("good.tar.gz");
    let packed = Command::new("tar")
        .args(["-czf"])
        .arg(&archive)
        .arg("-C")
        .arg(&good)
        .arg("balerx")
        .status()
        .expect("tar");
    assert!(packed.success(), "tar create");

    let stage = root.join("stage");
    std::fs::create_dir_all(&stage).expect("stage");
    let extracted = sh(
        &script,
        &format!(
            "balerx_extract_archive '{}' '{}' && balerx_regular_inside '{}/balerx' '{}'",
            archive.display(),
            stage.display(),
            stage.display(),
            stage.display()
        ),
    );
    assert!(
        extracted.status.success(),
        "extract failed: {}",
        String::from_utf8_lossy(&extracted.stderr)
    );
    let installed = std::fs::read(stage.join("balerx")).expect("read binary");
    assert!(installed.starts_with(b"#!/bin/sh\n"));

    write_malicious_archives(&root, &outside);
    assert_extract_fails(&script, &root.join("evil.tar.gz"), &root.join("tar-stage"));
    assert!(
        !outside.join("owned").exists(),
        "write-through member was extracted"
    );
    assert_extract_fails(&script, &root.join("evil.zip"), &root.join("zip-stage"));
    std::fs::remove_dir_all(&root).ok();
}
