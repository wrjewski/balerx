mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SYNTHETIC_KEY: &str = "local-test-ingest-key-not-for-production";

const SERVER_YAML: &str = "\
# keep this comment
version: \"1.0.0\"
global:
  fail_open: true
  timeout_ms: 50
rules:
  - id: deny_env_files
    description: Deny reading .env files
    enabled: true
    action: deny
    conditions:
      - type: path_pattern
        pattern: '**/.env'
";

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-policy-pull-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn header_end(data: &[u8]) -> Option<usize> {
    data.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn content_length(headers: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(headers).ok()?.to_ascii_lowercase();
    let line = text
        .lines()
        .find(|line| line.starts_with("content-length:"))?;
    line.split_once(':')?.1.trim().parse().ok()
}

fn read_http_request(stream: &mut TcpStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut data = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if let Some(end) = header_end(&data) {
                    match content_length(&data[..end]) {
                        Some(len) if data.len() >= end + len => break,
                        None => break,
                        Some(_) => {}
                    }
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(error) => panic!("read mock request: {error}"),
        }
    }
    String::from_utf8_lossy(&data).into_owned()
}

fn start_local_policy(status_line: &str, body: &str) -> (String, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback receiver");
    let addr = listener.local_addr().expect("receiver addr");
    let status_line = status_line.to_string();
    let body = body.to_string();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept policy pull");
        let request = read_http_request(&mut stream);
        let response = format!(
            "{status_line}\r\nContent-Type: text/yaml; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(response.as_bytes())
            .expect("write policy body");
        let _ = stream.flush();
        request
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

fn policy_command() -> Command {
    let home = temp_dir("policy-home");
    let mut command = Command::new(env!("CARGO_BIN_EXE_balerx"));
    common::isolate_agent_discovery(&mut command, &home);
    command
        .env_remove("BALERX_API_KEY")
        .env_remove("BALERX_API_URL")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn pull_to(url: &str, output: &Path, raw: bool) -> std::process::Output {
    let mut command = policy_command();
    command.args([
        "policy",
        "pull",
        "--api-url",
        url,
        "--output",
        output.to_str().expect("policy path"),
    ]);
    if raw {
        command.arg("--raw");
    }
    command
        .env("BALERX_API_KEY", SYNTHETIC_KEY)
        .output()
        .expect("run policy pull")
}

#[test]
fn policy_pull_reserializes_server_yaml() {
    let dir = temp_dir("rewrite");
    let output_path = dir.join("policy.yaml");
    let (url, handle) = start_local_policy("HTTP/1.1 200 OK", SERVER_YAML);
    let output = pull_to(&url, &output_path, false);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let request = handle.join().expect("receiver thread");
    assert!(
        output.status.success(),
        "policy pull should succeed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        request.starts_with("GET /v1/ingest/policy"),
        "CLI must GET the policy ingest path: {request}"
    );
    let saved = fs::read_to_string(&output_path).expect("read pulled policy");
    assert_ne!(saved, SERVER_YAML);
    assert!(
        !saved.contains("keep this comment"),
        "default pull must drop comments: {saved}"
    );
    assert!(saved.contains("deny_env_files"), "{saved}");
}

#[test]
fn policy_pull_raw_keeps_server_bytes() {
    let dir = temp_dir("raw");
    let output_path = dir.join("policy.yaml");
    let (url, handle) = start_local_policy("HTTP/1.1 200 OK", SERVER_YAML);
    let output = pull_to(&url, &output_path, true);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let request = handle.join().expect("receiver thread");
    assert!(
        output.status.success(),
        "policy pull --raw should succeed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        request.starts_with("GET /v1/ingest/policy"),
        "CLI must GET the policy ingest path: {request}"
    );
    let saved = fs::read_to_string(&output_path).expect("read pulled policy");
    assert_eq!(saved, SERVER_YAML);
    assert!(stdout.contains("Wrote organization policy"), "{stdout}");
}

#[test]
fn policy_pull_raw_rejects_invalid_yaml() {
    let dir = temp_dir("raw-invalid");
    let output_path = dir.join("policy.yaml");
    fs::write(&output_path, "previous: true\n").expect("seed previous policy");
    let (url, handle) = start_local_policy("HTTP/1.1 200 OK", "version: [\n");
    let start = Instant::now();
    let output = pull_to(&url, &output_path, true);
    let _ = handle.join();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "invalid YAML must exit 1: {stderr}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "invalid YAML must fail quickly"
    );
    let saved = fs::read_to_string(&output_path).expect("previous file stays");
    assert_eq!(saved, "previous: true\n");
}
