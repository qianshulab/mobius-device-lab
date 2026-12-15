use super::blocking_api;
use crate::{
    models::{
        ApiError, ApiResult, AppResult, BuiltinProxyEntry, BuiltinProxySnapshot,
        BuiltinProxyStatus, OperationResult,
    },
    state::{AppState, ManagedBuiltinProxy},
};
use std::{
    collections::{BTreeSet, VecDeque},
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tauri::State;

const MAX_PROXY_ENTRIES: usize = 500;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_PREVIEW_BODY_BYTES: usize = 32 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(12);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

#[tauri::command]
pub async fn start_builtin_proxy(
    port: Option<u16>,
    bind_all_interfaces: Option<bool>,
    state: State<'_, AppState>,
) -> Result<ApiResult<BuiltinProxyStatus>, ApiError> {
    let app_state = state.inner().clone();
    Ok(blocking_api(move || {
        start_builtin_proxy_inner(
            &app_state,
            port.unwrap_or(8899),
            bind_all_interfaces.unwrap_or(false),
        )
    })
    .await)
}

#[tauri::command]
pub async fn stop_builtin_proxy(
    state: State<'_, AppState>,
) -> Result<ApiResult<BuiltinProxyStatus>, ApiError> {
    let app_state = state.inner().clone();
    Ok(blocking_api(move || {
        stop_builtin_proxy_inner(&app_state);
        Ok(BuiltinProxyStatus {
            running: false,
            bind_address: "127.0.0.1".into(),
            port: 0,
            captured_count: 0,
            risky_count: 0,
            unique_hosts: 0,
        })
    })
    .await)
}

#[tauri::command]
pub async fn get_builtin_proxy_snapshot(
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<ApiResult<BuiltinProxySnapshot>, ApiError> {
    let app_state = state.inner().clone();
    Ok(blocking_api(move || Ok(snapshot_builtin_proxy(&app_state, limit.unwrap_or(200)))).await)
}

#[tauri::command]
pub async fn clear_builtin_proxy_entries(
    state: State<'_, AppState>,
) -> Result<ApiResult<OperationResult>, ApiError> {
    let app_state = state.inner().clone();
    Ok(blocking_api(move || {
        if let Ok(guard) = app_state.builtin_proxy.lock() {
            if let Some(proxy) = guard.as_ref() {
                if let Ok(mut entries) = proxy.entries.lock() {
                    entries.clear();
                }
            }
        }
        Ok(OperationResult {
            success: true,
            message: "已清空内置流量监听记录".into(),
            stdout: None,
            stderr: None,
            pid: None,
            exit_code: Some(0),
            timed_out: false,
        })
    })
    .await)
}

pub(crate) fn cleanup_managed_builtin_proxy(state: &AppState) {
    stop_builtin_proxy_inner(state);
}

fn start_builtin_proxy_inner(
    state: &AppState,
    port: u16,
    bind_all: bool,
) -> AppResult<BuiltinProxyStatus> {
    if state.shutting_down.load(Ordering::Acquire) {
        return Err(ApiError::new(
            "app_shutting_down",
            "Mobius is shutting down and cannot start the built-in proxy",
        ));
    }
    let bind_ip = if bind_all { "0.0.0.0" } else { "127.0.0.1" };
    let mut guard = state
        .builtin_proxy
        .lock()
        .map_err(|_| ApiError::new("state_error", "Built-in proxy state lock was poisoned"))?;
    if let Some(existing) = guard.take() {
        existing.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(
            &format!("127.0.0.1:{}", existing.port)
                .parse()
                .unwrap_or_else(|_| ([127, 0, 0, 1], existing.port).into()),
            Duration::from_millis(120),
        );
    }

    let listener = TcpListener::bind((bind_ip, port)).map_err(|error| {
        ApiError::new(
            "proxy_bind_failed",
            format!("无法监听 {bind_ip}:{port}：{error}"),
        )
    })?;
    let actual_port = listener
        .local_addr()
        .map(|addr| addr.port())
        .unwrap_or(port);
    let _ = listener.set_nonblocking(true);

    let managed = ManagedBuiltinProxy {
        bind_address: bind_ip.to_string(),
        port: actual_port,
        stop: Arc::new(AtomicBool::new(false)),
        next_id: Arc::new(AtomicU64::new(1)),
        entries: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_PROXY_ENTRIES))),
    };
    let worker = managed.clone();
    thread::Builder::new()
        .name(format!("mobius-proxy-{actual_port}"))
        .spawn(move || accept_loop(listener, worker))
        .map_err(|error| {
            ApiError::new(
                "proxy_thread_failed",
                format!("无法启动代理监听线程：{error}"),
            )
        })?;

    *guard = Some(managed);
    Ok(BuiltinProxyStatus {
        running: true,
        bind_address: bind_ip.to_string(),
        port: actual_port,
        captured_count: 0,
        risky_count: 0,
        unique_hosts: 0,
    })
}

fn stop_builtin_proxy_inner(state: &AppState) {
    if let Ok(mut guard) = state.builtin_proxy.lock() {
        if let Some(existing) = guard.take() {
            existing.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect_timeout(
                &([127, 0, 0, 1], existing.port).into(),
                Duration::from_millis(100),
            );
        }
    }
}

fn snapshot_builtin_proxy(state: &AppState, limit: usize) -> BuiltinProxySnapshot {
    let clamped = limit.clamp(1, MAX_PROXY_ENTRIES);
    let guard = match state.builtin_proxy.lock() {
        Ok(g) => g,
        Err(_) => {
            return BuiltinProxySnapshot {
                status: BuiltinProxyStatus {
                    running: false,
                    bind_address: "127.0.0.1".into(),
                    port: 0,
                    captured_count: 0,
                    risky_count: 0,
                    unique_hosts: 0,
                },
                hosts: Vec::new(),
                entries: Vec::new(),
            }
        }
    };
    let Some(proxy) = guard.as_ref() else {
        return BuiltinProxySnapshot {
            status: BuiltinProxyStatus {
                running: false,
                bind_address: "127.0.0.1".into(),
                port: 0,
                captured_count: 0,
                risky_count: 0,
                unique_hosts: 0,
            },
            hosts: Vec::new(),
            entries: Vec::new(),
        };
    };
    let (all_entries, hosts, risky_count) = match proxy.entries.lock() {
        Ok(queue) => {
            let mut host_set = BTreeSet::new();
            let mut risky = 0usize;
            for item in queue.iter() {
                if !item.host.is_empty() {
                    host_set.insert(item.host.clone());
                }
                if !item.risk_flags.is_empty() {
                    risky += 1;
                }
            }
            let recent: Vec<BuiltinProxyEntry> =
                queue.iter().rev().take(clamped).cloned().collect();
            (recent, host_set.into_iter().collect::<Vec<_>>(), risky)
        }
        Err(_) => (Vec::new(), Vec::new(), 0),
    };
    let total_captured = proxy.entries.lock().map(|q| q.len()).unwrap_or(0);
    BuiltinProxySnapshot {
        status: BuiltinProxyStatus {
            running: !proxy.stop.load(Ordering::Acquire),
            bind_address: proxy.bind_address.clone(),
            port: proxy.port,
            captured_count: total_captured,
            risky_count,
            unique_hosts: hosts.len(),
        },
        hosts,
        entries: all_entries,
    }
}

fn accept_loop(listener: TcpListener, proxy: ManagedBuiltinProxy) {
    while !proxy.stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let worker_proxy = proxy.clone();
                let _ = thread::Builder::new()
                    .name("mobius-proxy-conn".into())
                    .spawn(move || handle_client(stream, worker_proxy));
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(35));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn handle_client(mut client: TcpStream, proxy: ManagedBuiltinProxy) {
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(IO_TIMEOUT));
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));

    let started = Instant::now();
    let Some((raw_head, leftover)) = read_http_head(&mut client) else {
        return;
    };
    let head_str = String::from_utf8_lossy(&raw_head);
    let mut lines = head_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        return;
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    let version = parts[2].to_string();

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_https_tunnel(client, proxy, target, started);
        return;
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: usize = 0;
    let mut host_header: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().unwrap_or(0).min(2 * 1024 * 1024);
            } else if key.eq_ignore_ascii_case("host") {
                host_header = Some(val.clone());
            }
            headers.push((key, val));
        }
    }

    let mut req_body = leftover;
    if content_length > req_body.len() {
        let missing = content_length - req_body.len();
        let mut rest = vec![0u8; missing];
        let mut read_total = 0;
        while read_total < missing {
            match client.read(&mut rest[read_total..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => read_total += n,
            }
        }
        rest.truncate(read_total);
        req_body.extend_from_slice(&rest);
    }

    let (upstream_host, upstream_port, path, full_url) =
        parse_http_target(&target, host_header.as_deref());
    if upstream_host.is_empty() {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        return;
    }

    let mut upstream = match connect_upstream(&upstream_host, upstream_port) {
        Ok(stream) => stream,
        Err(msg) => {
            let body = format!("Mobius Built-in Proxy upstream error: {msg}");
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = client.write_all(resp.as_bytes());
            record_entry(
                &proxy,
                BuiltinProxyEntry {
                    id: proxy.next_id.fetch_add(1, Ordering::Relaxed),
                    timestamp: format_local_hms(),
                    protocol: "HTTP".into(),
                    method,
                    host: upstream_host,
                    url: full_url,
                    status_code: Some(502),
                    duration_ms: started.elapsed().as_millis() as u64,
                    request_bytes: (raw_head.len() + req_body.len()) as u64,
                    response_bytes: body.len() as u64,
                    request_headers: format_headers(&headers),
                    request_body: format_body_preview(&req_body),
                    response_headers: String::new(),
                    response_body: body,
                    risk_flags: vec!["上游连接失败".into()],
                },
            );
            return;
        }
    };
    let _ = upstream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(IO_TIMEOUT));

    // Reconstruct origin-form request for upstream server with Connection: close
    let mut outbound = Vec::with_capacity(raw_head.len() + req_body.len() + 64);
    outbound.extend_from_slice(format!("{method} {path} {version}\r\n").as_bytes());
    let mut saw_host = false;
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("proxy-connection") || k.eq_ignore_ascii_case("connection") {
            continue;
        }
        if k.eq_ignore_ascii_case("host") {
            saw_host = true;
        }
        outbound.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !saw_host {
        let host_line = if upstream_port == 80 {
            upstream_host.clone()
        } else {
            format!("{upstream_host}:{upstream_port}")
        };
        outbound.extend_from_slice(format!("Host: {host_line}\r\n").as_bytes());
    }
    outbound.extend_from_slice(b"Connection: close\r\n\r\n");
    outbound.extend_from_slice(&req_body);

    if upstream.write_all(&outbound).is_err() {
        return;
    }
    let _ = upstream.flush();

    let mut resp_bytes = Vec::new();
    let mut buf = [0u8; 8192];
    let mut total_resp_bytes: u64 = 0;
    loop {
        match upstream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total_resp_bytes += n as u64;
                if client.write_all(&buf[..n]).is_err() {
                    break;
                }
                if resp_bytes.len() < MAX_HEADER_BYTES + MAX_PREVIEW_BODY_BYTES {
                    let take =
                        (MAX_HEADER_BYTES + MAX_PREVIEW_BODY_BYTES - resp_bytes.len()).min(n);
                    resp_bytes.extend_from_slice(&buf[..take]);
                }
            }
            Err(_) => break,
        }
    }
    let _ = client.flush();

    let (status_code, resp_headers, resp_body) = split_http_response(&resp_bytes);
    let req_headers_text = format_headers(&headers);
    let req_body_text = format_body_preview(&req_body);
    let risk_flags = inspect_http_risks(
        &upstream_host,
        &full_url,
        &req_headers_text,
        &req_body_text,
        &resp_headers,
    );

    record_entry(
        &proxy,
        BuiltinProxyEntry {
            id: proxy.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp: format_local_hms(),
            protocol: "HTTP".into(),
            method,
            host: upstream_host,
            url: full_url,
            status_code,
            duration_ms: started.elapsed().as_millis() as u64,
            request_bytes: (raw_head.len() + req_body.len()) as u64,
            response_bytes: total_resp_bytes,
            request_headers: req_headers_text,
            request_body: req_body_text,
            response_headers: resp_headers,
            response_body: resp_body,
            risk_flags,
        },
    );
}

fn handle_https_tunnel(
    mut client: TcpStream,
    proxy: ManagedBuiltinProxy,
    target: String,
    started: Instant,
) {
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (
            h.trim_matches(['[', ']']).to_string(),
            p.parse::<u16>().unwrap_or(443),
        ),
        None => (target.clone(), 443),
    };
    let upstream = match connect_upstream(&host, port) {
        Ok(s) => s,
        Err(msg) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            record_entry(
                &proxy,
                BuiltinProxyEntry {
                    id: proxy.next_id.fetch_add(1, Ordering::Relaxed),
                    timestamp: format_local_hms(),
                    protocol: "HTTPS".into(),
                    method: "CONNECT".into(),
                    host: host.clone(),
                    url: format!("https://{host}:{port}"),
                    status_code: Some(502),
                    duration_ms: started.elapsed().as_millis() as u64,
                    request_bytes: 0,
                    response_bytes: 0,
                    request_headers: String::new(),
                    request_body: String::new(),
                    response_headers: String::new(),
                    response_body: msg,
                    risk_flags: vec!["TLS 隧道连接失败".into()],
                },
            );
            return;
        }
    };

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Mobius\r\n\r\n")
        .is_err()
    {
        return;
    }

    let _ = client.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(60)));

    let mut c_read = match client.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut u_write = match upstream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut u_read = upstream;
    let mut c_write = client;

    let up_handle = thread::spawn(move || -> u64 {
        let mut total = 0u64;
        let mut buf = [0u8; 8192];
        while let Ok(n) = c_read.read(&mut buf) {
            if n == 0 || u_write.write_all(&buf[..n]).is_err() {
                break;
            }
            total += n as u64;
        }
        let _ = u_write.shutdown(Shutdown::Write);
        total
    });

    let mut down_bytes = 0u64;
    let mut buf = [0u8; 8192];
    while let Ok(n) = u_read.read(&mut buf) {
        if n == 0 || c_write.write_all(&buf[..n]).is_err() {
            break;
        }
        down_bytes += n as u64;
    }
    let _ = c_write.shutdown(Shutdown::Write);
    let up_bytes = up_handle.join().unwrap_or(0);

    let mut risk_flags = Vec::new();
    if is_private_host(&host) {
        risk_flags.push("连接私网/内网主机".into());
    }
    record_entry(
        &proxy,
        BuiltinProxyEntry {
            id: proxy.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp: format_local_hms(),
            protocol: "HTTPS".into(),
            method: "CONNECT".into(),
            host: host.clone(),
            url: if port == 443 {
                format!("https://{host}")
            } else {
                format!("https://{host}:{port}")
            },
            status_code: Some(200),
            duration_ms: started.elapsed().as_millis() as u64,
            request_bytes: up_bytes,
            response_bytes: down_bytes,
            request_headers: format!("CONNECT {host}:{port} HTTP/1.1"),
            request_body: String::new(),
            response_headers: "TLS 端到端加密隧道（未执行 MITM 解密；若需明文抓 HTTPS 请配合 CA 证书 + Burp/Reqable）".into(),
            response_body: String::new(),
            risk_flags,
        },
    );
}

fn connect_upstream(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS 解析失败 ({host}): {e}"))?;
    let mut last_err = String::from("no address resolved");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}

fn read_http_head(stream: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut data = Vec::with_capacity(2048);
    let mut buf = [0u8; 4096];
    while data.len() < MAX_HEADER_BYTES {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if let Some(pos) = find_crlfcrlf(&data) {
                    let leftover = data.split_off(pos + 4);
                    return Some((data, leftover));
                }
            }
            Err(_) => break,
        }
    }
    None
}

fn find_crlfcrlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_target(target: &str, host_header: Option<&str>) -> (String, u16, String, String) {
    if let Some(rest) = target.strip_prefix("http://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port) = split_host_port(authority, 80);
        return (host, port, path.to_string(), target.to_string());
    }
    let authority = host_header.unwrap_or("");
    let (host, port) = split_host_port(authority, 80);
    let path = if target.starts_with('/') {
        target.to_string()
    } else {
        format!("/{target}")
    };
    let full = if port == 80 {
        format!("http://{host}{path}")
    } else {
        format!("http://{host}:{port}{path}")
    };
    (host, port, path, full)
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let clean = authority.trim();
    if let Some((h, p)) = clean.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.trim_matches(['[', ']']).to_string(), port);
        }
    }
    (clean.trim_matches(['[', ']']).to_string(), default_port)
}

fn split_http_response(raw: &[u8]) -> (Option<u16>, String, String) {
    let Some(pos) = find_crlfcrlf(raw) else {
        return (None, String::new(), format_body_preview(raw));
    };
    let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());
    let body = format_body_preview(&raw[pos + 4..]);
    (status, head, body)
}

fn format_headers(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_body_preview(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let slice = &bytes[..bytes.len().min(MAX_PREVIEW_BODY_BYTES)];
    let non_text = slice
        .iter()
        .filter(|&&b| b < 0x09 || (b > 0x0d && b < 0x20))
        .count();
    if non_text * 5 > slice.len() {
        return format!("<二进制载荷 · {} bytes>", bytes.len());
    }
    let text = String::from_utf8_lossy(slice).into_owned();
    if bytes.len() > MAX_PREVIEW_BODY_BYTES {
        format!("{text}\n…（已截断，共 {} bytes）", bytes.len())
    } else {
        text
    }
}

fn inspect_http_risks(
    host: &str,
    url: &str,
    req_headers: &str,
    req_body: &str,
    resp_headers: &str,
) -> Vec<String> {
    let mut flags = vec!["明文 HTTP 传输".to_string()];
    let lower_req = format!("{url}\n{req_headers}\n{req_body}").to_ascii_lowercase();
    if lower_req.contains("authorization:")
        || lower_req.contains("cookie:")
        || lower_req.contains("access_token")
        || lower_req.contains("token=")
        || lower_req.contains("\"token\"")
    {
        flags.push("明文携带认证凭据/Cookie".into());
    }
    if lower_req.contains("password")
        || lower_req.contains("passwd")
        || lower_req.contains("secret")
        || lower_req.contains("apikey")
        || lower_req.contains("api_key")
    {
        flags.push("明文含密码或密钥参数".into());
    }
    if resp_headers.to_ascii_lowercase().contains("set-cookie:") {
        flags.push("明文响应下发 Set-Cookie".into());
    }
    if is_private_host(host) {
        flags.push("访问内网/私网地址".into());
    }
    flags
}

fn is_private_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "localhost"
        || lower.starts_with("127.")
        || lower.starts_with("10.")
        || lower.starts_with("192.168.")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || (lower.starts_with("172.")
            && lower
                .split('.')
                .nth(1)
                .and_then(|n| n.parse::<u8>().ok())
                .map(|n| (16..=31).contains(&n))
                .unwrap_or(false))
}

fn record_entry(proxy: &ManagedBuiltinProxy, entry: BuiltinProxyEntry) {
    if let Ok(mut queue) = proxy.entries.lock() {
        if queue.len() >= MAX_PROXY_ENTRIES {
            queue.pop_front();
        }
        queue.push_back(entry);
    }
}

fn format_local_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let day = secs % 86_400;
    let h = day / 3600;
    let m = (day % 3600) / 60;
    let s = day % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxies_http_request_and_flags_cleartext_credentials() {
        let upstream = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock upstream");
        let upstream_port = upstream.local_addr().unwrap().port();
        let server_handle = thread::spawn(move || {
            if let Ok((mut conn, _)) = upstream.accept() {
                let mut buf = [0u8; 2048];
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}",
                );
            }
        });

        let state = AppState::default();
        let status = start_builtin_proxy_inner(&state, 0, false).expect("start builtin proxy");
        assert!(status.running);
        assert!(status.port > 0);

        let mut client =
            TcpStream::connect(("127.0.0.1", status.port)).expect("connect to builtin proxy");
        let req = format!(
            "POST http://127.0.0.1:{upstream_port}/api/login HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nAuthorization: Bearer secret123\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{{\"password\":\"demo123\"}}"
        );
        client.write_all(req.as_bytes()).expect("send proxy req");
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read proxy resp");
        assert!(resp.contains("200 OK"));
        assert!(resp.contains("\"status\":\"ok\""));
        let _ = server_handle.join();

        let snap = snapshot_builtin_proxy(&state, 10);
        assert_eq!(snap.entries.len(), 1);
        let entry = &snap.entries[0];
        assert_eq!(entry.method, "POST");
        assert_eq!(entry.status_code, Some(200));
        assert!(entry.risk_flags.iter().any(|f| f.contains("明文 HTTP")));
        assert!(entry.risk_flags.iter().any(|f| f.contains("认证凭据")));
        assert!(entry.risk_flags.iter().any(|f| f.contains("密码")));

        stop_builtin_proxy_inner(&state);
    }
}
