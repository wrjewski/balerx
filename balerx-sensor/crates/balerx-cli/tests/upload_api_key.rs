mod common;

use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SYNTHETIC_KEY: &str = "local-test-ingest-key-not-for-production";

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "balerx-upload-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn scan_json(dir: &std::path::Path) -> PathBuf {
    let path = dir.join("scan.json");
    fs::write(
        &path,
        r#"{"scan_id":"local-test","device":{"hostname":"local-test"},"summary":{},"agents":[],"findings":[]}"#,
    )
    .expect("write scan.json");
    path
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

fn activity_jsonl(dir: &std::path::Path, count: usize) -> PathBuf {
    let path = dir.join("activity.jsonl");
    let mut body = String::new();
    for i in 0..count {
        writeln!(
            body,
            "{{\"event_type\":\"tool\",\"agent\":\"lab\",\"i\":{i}}}"
        )
        .expect("write activity line");
    }
    fs::write(&path, body).expect("write activity.jsonl");
    path
}

fn write_202(stream: &mut TcpStream) {
    stream
        .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
        .expect("write 202");
    let _ = stream.flush();
}

fn start_local_ingest_many(min_requests: usize) -> (String, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback receiver");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let addr = listener.local_addr().expect("receiver addr");
    let handle = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut requests = Vec::new();
        let mut streams: Vec<TcpStream> = Vec::new();
        while Instant::now() < deadline && requests.len() < min_requests {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).expect("blocking stream");
                    stream
                        .set_read_timeout(Some(Duration::from_millis(400)))
                        .expect("read timeout");
                    streams.push(stream);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => panic!("accept upload: {error}"),
            }
            let mut index = 0;
            while index < streams.len() && requests.len() < min_requests {
                let request = read_http_request(&mut streams[index]);
                if request.starts_with("POST ") {
                    write_202(&mut streams[index]);
                    requests.push(request);
                    continue;
                }
                index += 1;
            }
        }
        requests
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

fn start_local_ingest_status(
    status_line: &str,
    body: &str,
) -> (String, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback receiver");
    let addr = listener.local_addr().expect("receiver addr");
    let status_line = status_line.to_string();
    let body = body.to_string();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept upload");
        let request = read_http_request(&mut stream);
        let response = format!(
            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(response.as_bytes())
            .expect("write ingest status");
        let _ = stream.flush();
        request
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

fn start_local_ingest() -> (String, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback receiver");
    let addr = listener.local_addr().expect("receiver addr");
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept upload");
        let request = read_http_request(&mut stream);
        stream
            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .expect("write 202");
        let _ = stream.flush();
        request
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

fn upload_command() -> Command {
    let home = temp_dir("upload-home");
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

#[test]
fn literal_api_key_flag_is_rejected() {
    let scan = scan_json(&temp_dir("literal"));
    let output = upload_command()
        .args([
            "upload",
            "--api-url",
            "http://127.0.0.1:1",
            "--api-key",
            "YOUR_INGEST_KEY",
            "--scan",
            scan.to_str().expect("scan path"),
        ])
        .output()
        .expect("run upload with literal --api-key");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "literal --api-key VALUE must be rejected: {stderr}"
    );
    assert!(
        stderr.contains("--api-key VALUE is not accepted"),
        "stderr must name the rejected flag form: {stderr}"
    );
    assert!(
        stderr.contains("BALERX_API_KEY"),
        "stderr must recommend BALERX_API_KEY: {stderr}"
    );
    assert!(
        stderr.contains("--api-key -"),
        "stderr must recommend --api-key -: {stderr}"
    );
    assert!(
        !stderr.contains("YOUR_INGEST_KEY"),
        "stderr must not echo the rejected key: {stderr}"
    );
    assert!(
        stderr.contains("export BALERX_API_KEY=\"<key>\""),
        "stderr bash example must quote the placeholder: {stderr}"
    );
    assert!(
        !stderr.contains("export BALERX_API_KEY=<key>"),
        "stderr bash example must not use an unquoted placeholder: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn rejected_key_error_bash_examples_parse() {
    let scan = scan_json(&temp_dir("bash-n"));
    let output = upload_command()
        .args([
            "upload",
            "--api-url",
            "http://127.0.0.1:1",
            "--api-key",
            "YOUR_INGEST_KEY",
            "--scan",
            scan.to_str().expect("scan path"),
        ])
        .output()
        .expect("run upload with literal --api-key");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let start = stderr
        .find("bash/zsh:")
        .expect("bash/zsh examples in reject error");
    let rest = stderr[start..]
        .split("PowerShell:")
        .next()
        .expect("bash section");
    let script = rest
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.starts_with("export ")
                || line.starts_with("balerx ")
                || line.starts_with("printf ")
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        script.contains("export BALERX_API_KEY=\"<key>\""),
        "extracted bash must include the quoted export:\n{script}"
    );
    let mut syntax = Command::new("bash")
        .args(["-n"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bash -n");
    {
        let mut stdin = syntax.stdin.take().expect("bash stdin");
        stdin
            .write_all(script.as_bytes())
            .expect("write bash snippet");
    }
    let syntax = syntax.wait_with_output().expect("wait bash -n");
    assert!(
        syntax.status.success(),
        "reject-error bash examples must parse: {}\n{script}",
        String::from_utf8_lossy(&syntax.stderr)
    );
}

#[test]
fn env_api_key_uploads_to_a_local_202_receiver() {
    let scan = scan_json(&temp_dir("env"));
    let (url, handle) = start_local_ingest();
    let output = upload_command()
        .args([
            "upload",
            "--api-url",
            &url,
            "--scan",
            scan.to_str().expect("scan path"),
        ])
        .env("BALERX_API_KEY", SYNTHETIC_KEY)
        .output()
        .expect("run upload with BALERX_API_KEY");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "env-key upload should be accepted by the CLI: status={} stdout={stdout} stderr={stderr}",
        output.status
    );
    assert!(
        stdout.contains("Uploaded scan"),
        "successful upload should print a receipt: {stdout}"
    );
    let request = handle.join().expect("receiver thread");
    assert!(
        request.starts_with("POST /v1/ingest/scans"),
        "CLI must POST the scan ingest path: {request}"
    );
    let lowered = request.to_ascii_lowercase();
    assert!(
        lowered.contains(&format!("authorization: bearer {SYNTHETIC_KEY}").to_ascii_lowercase()),
        "CLI must send the env key as a bearer credential: {request}"
    );
}

#[test]
fn stdin_api_key_uploads_to_a_local_202_receiver() {
    let scan = scan_json(&temp_dir("stdin"));
    let (url, handle) = start_local_ingest();
    let mut child = upload_command()
        .args([
            "upload",
            "--api-url",
            &url,
            "--api-key",
            "-",
            "--scan",
            scan.to_str().expect("scan path"),
        ])
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn upload --api-key -");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin
            .write_all(format!("{SYNTHETIC_KEY}\n").as_bytes())
            .expect("write stdin key");
    }
    let output = child.wait_with_output().expect("wait upload --api-key -");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stdin-key upload should be accepted by the CLI: status={} stdout={stdout} stderr={stderr}",
        output.status
    );
    assert!(
        stdout.contains("Uploaded scan"),
        "successful stdin upload should print a receipt: {stdout}"
    );
    let request = handle.join().expect("receiver thread");
    let lowered = request.to_ascii_lowercase();
    assert!(
        lowered.contains(&format!("authorization: bearer {SYNTHETIC_KEY}").to_ascii_lowercase()),
        "CLI must send the stdin key as a bearer credential: {request}"
    );
}

#[test]
fn activity_log_upload_chunks_to_a_local_202_receiver() {
    let dir = temp_dir("activity-chunks");
    let log = activity_jsonl(&dir, 600);
    let (url, handle) = start_local_ingest_many(2);
    let output = upload_command()
        .args([
            "upload",
            "--api-url",
            &url,
            "--activity-log",
            log.to_str().expect("activity path"),
        ])
        .env("BALERX_API_KEY", SYNTHETIC_KEY)
        .output()
        .expect("run activity-log upload");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "chunked activity upload should succeed: status={} stdout={stdout} stderr={stderr}",
        output.status
    );
    assert!(
        stdout.contains("Uploaded 600 activity events"),
        "receipt should include the event count: {stdout}"
    );
    assert!(
        stdout.contains("in 2 requests"),
        "600 events must split into two ingest posts: {stdout}"
    );
    let requests = handle.join().expect("receiver thread");
    assert_eq!(
        requests.len(),
        2,
        "loopback should see two POSTs: {requests:?}"
    );
    for request in &requests {
        assert!(
            request.contains("POST /v1/ingest/activity"),
            "CLI must POST activity ingest: {request}"
        );
        let end = header_end(request.as_bytes()).expect("headers");
        let len = content_length(&request.as_bytes()[..end]).expect("content-length");
        assert!(len < 5 * 1024 * 1024, "chunk {len} must stay under 5 MB");
    }
}

#[test]
fn missing_scope_403_prints_a_plain_message() {
    let scan = scan_json(&temp_dir("scope-403"));
    let body = r#"{"statusCode":403,"error":"Forbidden","message":"This key cannot upload scans. It needs the scan:upload scope.","scope":"scan:upload","id":"must-not-leak"}"#;
    let (url, handle) = start_local_ingest_status("HTTP/1.1 403 Forbidden", body);
    let output = upload_command()
        .args([
            "upload",
            "--api-url",
            &url,
            "--scan",
            scan.to_str().expect("scan path"),
        ])
        .env("BALERX_API_KEY", SYNTHETIC_KEY)
        .output()
        .expect("run upload against 403");
    let _ = handle.join();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "missing scope must fail: {stderr}"
    );
    assert!(
        stderr.contains(
            "This key is missing the scan:upload permission. Create a key with it in Settings."
        ),
        "stderr must name the missing scope without dumping JSON: {stderr}"
    );
    assert!(
        !stderr.contains("must-not-leak"),
        "stderr must not leak extra 403 fields: {stderr}"
    );
    assert!(
        !stderr.contains("\"scope\""),
        "stderr must not dump the 403 JSON: {stderr}"
    );
}

#[test]
fn unknown_key_401_still_names_the_api_key() {
    let scan = scan_json(&temp_dir("scope-401"));
    let body = r#"{"statusCode":401,"message":"Invalid ingest API key."}"#;
    let (url, handle) = start_local_ingest_status("HTTP/1.1 401 Unauthorized", body);
    let output = upload_command()
        .args([
            "upload",
            "--api-url",
            &url,
            "--scan",
            scan.to_str().expect("scan path"),
        ])
        .env("BALERX_API_KEY", SYNTHETIC_KEY)
        .output()
        .expect("run upload against 401");
    let _ = handle.join();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "unknown key must fail: {stderr}");
    assert!(
        stderr.contains("the server rejected the API key (HTTP 401)"),
        "stderr must keep the 401 key message: {stderr}"
    );
}

#[test]
fn oversized_activity_event_fails_without_posting() {
    let dir = temp_dir("activity-oversize");
    let path = dir.join("activity.jsonl");
    let line = format!("{{\"blob\":\"{}\"}}\n", "x".repeat(5 * 1024 * 1024));
    fs::write(&path, line).expect("write oversize activity");
    let output = upload_command()
        .args([
            "upload",
            "--api-url",
            "http://127.0.0.1:1",
            "--activity-log",
            path.to_str().expect("activity path"),
        ])
        .env("BALERX_API_KEY", SYNTHETIC_KEY)
        .output()
        .expect("run oversize activity-log upload");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "oversize event must fail: {stderr}"
    );
    assert!(
        stderr.contains("5 MB ingest limit"),
        "error should name the ingest limit: {stderr}"
    );
}

#[test]
fn remote_http_upload_is_refused_in_under_one_second() {
    let scan = scan_json(&temp_dir("remote-http"));
    let start = Instant::now();
    let output = upload_command()
        .args([
            "upload",
            "--api-url",
            "http://192.0.2.1",
            "--scan",
            scan.to_str().expect("scan path"),
        ])
        .env("BALERX_API_KEY", SYNTHETIC_KEY)
        .output()
        .expect("run upload to documentation IP");
    let elapsed = start.elapsed();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "remote http must exit 1: {stderr}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "remote http must fail in under 1s, took {elapsed:?}: {stderr}"
    );
    assert!(
        stderr.contains("Refusing plain HTTP to 192.0.2.1"),
        "stderr must name the refused host: {stderr}"
    );
    assert!(
        stderr.contains("--allow-insecure"),
        "stderr must mention --allow-insecure: {stderr}"
    );
    assert!(
        !stderr.contains(SYNTHETIC_KEY),
        "stderr must not print the ingest key: {stderr}"
    );
}

#[test]
fn remote_http_policy_pull_is_refused_in_under_one_second() {
    let dir = temp_dir("remote-http-policy");
    let output_path = dir.join("policy.yaml");
    let start = Instant::now();
    let output = upload_command()
        .args([
            "policy",
            "pull",
            "--api-url",
            "http://192.0.2.1",
            "--output",
            output_path.to_str().expect("policy path"),
        ])
        .env("BALERX_API_KEY", SYNTHETIC_KEY)
        .output()
        .expect("run policy pull to documentation IP");
    let elapsed = start.elapsed();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "remote http policy pull must exit 1: {stderr}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "remote http must fail in under 1s, took {elapsed:?}: {stderr}"
    );
    assert!(
        stderr.contains("Refusing plain HTTP to 192.0.2.1"),
        "stderr must name the refused host: {stderr}"
    );
    assert!(!output_path.exists(), "refused pull must not write a file");
}

#[test]
fn unreachable_upload_fails_within_thirty_seconds() {
    let scan = scan_json(&temp_dir("unreachable"));
    let start = Instant::now();
    let output = upload_command()
        .args([
            "upload",
            "--api-url",
            "http://192.0.2.1",
            "--allow-insecure",
            "--scan",
            scan.to_str().expect("scan path"),
        ])
        .env("BALERX_API_KEY", SYNTHETIC_KEY)
        .output()
        .expect("run upload to unreachable host");
    let elapsed = start.elapsed();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "unreachable host must fail: {stderr}"
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "unreachable host must fail within 30s, took {elapsed:?}: {stderr}"
    );
    assert!(
        stderr.contains("Upload failed:"),
        "stderr must keep the upload failure prefix: {stderr}"
    );
    assert!(
        !stderr.contains(SYNTHETIC_KEY),
        "stderr must not print the ingest key: {stderr}"
    );
}
