//! On-demand isolated sing-box proxy runtime for VLESS, Hysteria2, and Trojan connections,
//! plus real end-to-end proxy latency probing.
//!
//! Each proxied connection starts a short-lived loopback-only `sing-box` process
//! bound to an ephemeral `127.0.0.1` port protected by random per-session SOCKS5
//! credentials. Dropping the returned stream terminates the child process and
//! deletes the temporary configuration file.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use nyaterm_core::proxy_nodes::{
    SingBoxBatchProbeNode, build_singbox_batch_probe_config_json, build_singbox_config_json,
};
use nyaterm_core::{ProxyNodeOptions, SecretString};
use tempfile::NamedTempFile;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::Semaphore;

use crate::SshProxyConfig;

pub const SINGBOX_BIN_ENV: &str = "NYATERM_SINGBOX_BIN";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(6);
const STARTUP_POLL_INTERVAL: Duration = Duration::from_millis(30);
const PROBE_TARGET_HOST: &str = "cp.cloudflare.com";
const PROBE_TARGET_PORT: u16 = 80;
const PROBE_HTTP_REQUEST: &[u8] =
    b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nUser-Agent: NyaTermPlus\r\nConnection: close\r\n\r\n";
const MAX_CONCURRENT_PROBES: usize = 10;
const MAX_FALLBACK_SINGBOX_PROBES: usize = 4;

pub(crate) struct SingBoxProxyStream {
    stream: TcpStream,
    _child: Child,
    _config_file: NamedTempFile,
}

impl AsyncRead for SingBoxProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SingBoxProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub fn resolve_singbox_binary() -> Option<PathBuf> {
    if let Some(configured) = std::env::var_os(SINGBOX_BIN_ENV) {
        let path = PathBuf::from(configured);
        if path.is_file() {
            return Some(path);
        }
    }

    let binary_name = if cfg!(windows) {
        "sing-box.exe"
    } else {
        "sing-box"
    };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for candidate in [
                dir.join(binary_name),
                dir.join("bin").join(binary_name),
                dir.join("sing-box").join(binary_name),
            ] {
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
            // Development fallback: locate staged sing-box under target/singbox-package.
            for ancestor in dir.ancestors().take(5) {
                let target_pkg = ancestor.join("singbox-package");
                if let Some(found) = find_staged_singbox(&target_pkg, binary_name) {
                    return Some(found);
                }
                let nested = ancestor.join("target").join("singbox-package");
                if let Some(found) = find_staged_singbox(&nested, binary_name) {
                    return Some(found);
                }
            }
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(binary_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

fn find_staged_singbox(root: &Path, binary_name: &str) -> Option<PathBuf> {
    if !root.is_dir() {
        return None;
    }
    let direct = root.join(binary_name);
    if direct.is_file() {
        return Some(direct);
    }
    let arch_dir = if cfg!(target_arch = "aarch64") {
        if cfg!(windows) {
            "aarch64-pc-windows-msvc"
        } else if cfg!(target_os = "macos") {
            "aarch64-apple-darwin"
        } else {
            "aarch64-unknown-linux-gnu"
        }
    } else if cfg!(windows) {
        "x86_64-pc-windows-msvc"
    } else if cfg!(target_os = "macos") {
        "x86_64-apple-darwin"
    } else {
        "x86_64-unknown-linux-gnu"
    };
    let staged = root.join(arch_dir).join(binary_name);
    staged.is_file().then_some(staged)
}

fn allocate_ephemeral_loopback_port() -> anyhow::Result<u16> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .context("allocate local port for sing-box proxy")?;
    Ok(listener.local_addr()?.port())
}

pub(crate) async fn open_singbox_proxy_stream(
    proxy: &SshProxyConfig,
    target_host: &str,
    target_port: u16,
) -> anyhow::Result<SingBoxProxyStream> {
    let singbox_bin = resolve_singbox_binary().ok_or_else(|| {
        anyhow::anyhow!(
            "sing-box engine not found; install a bundled NyaTerm Plus release or set {SINGBOX_BIN_ENV}"
        )
    })?;

    let listen_port = allocate_ephemeral_loopback_port()?;
    let socks_user = uuid::Uuid::new_v4().simple().to_string();
    let socks_pass = uuid::Uuid::new_v4().simple().to_string();

    let config_json = build_singbox_config_json(
        listen_port,
        &socks_user,
        &socks_pass,
        &proxy.protocol,
        &proxy.host,
        proxy.port,
        proxy.password.as_deref(),
        proxy.node_options.as_ref(),
    )
    .map_err(|error| anyhow::anyhow!("invalid {} proxy config: {error}", proxy.protocol))?;

    let mut config_file = tempfile::Builder::new()
        .prefix("nyaterm-sb-")
        .suffix(".json")
        .tempfile()
        .context("create temporary sing-box configuration file")?;
    config_file
        .write_all(config_json.as_bytes())
        .context("write temporary sing-box configuration")?;
    config_file
        .flush()
        .context("flush temporary sing-box configuration")?;

    let mut command = Command::new(&singbox_bin);
    command
        .arg("run")
        .arg("-c")
        .arg(config_file.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = command.spawn().with_context(|| {
        format!(
            "start sing-box proxy engine '{}'",
            singbox_bin
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("sing-box")
        )
    })?;

    let listen_addr = format!("127.0.0.1:{listen_port}");
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait().context("poll sing-box process status")? {
            let detail = read_truncated_stderr(&mut child).await;
            anyhow::bail!(
                "sing-box exited before listening (status {status}){}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            );
        }
        if let Ok(probe) = TcpStream::connect(&listen_addr).await {
            drop(probe);
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.start_kill();
            anyhow::bail!("sing-box proxy engine timed out waiting for local listener");
        }
        tokio::time::sleep(STARTUP_POLL_INTERVAL).await;
    }

    let socks = tokio_socks::tcp::Socks5Stream::connect_with_password(
        listen_addr.as_str(),
        (target_host, target_port),
        &socks_user,
        &socks_pass,
    )
    .await
    .map_err(|error| anyhow::anyhow!("{} proxy tunnel failed: {error}", proxy.protocol))?;

    let stream = socks.into_inner();
    let _ = stream.set_nodelay(true);

    Ok(SingBoxProxyStream {
        stream,
        _child: child,
        _config_file: config_file,
    })
}

async fn read_truncated_stderr(child: &mut Child) -> String {
    let Some(mut stderr) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = vec![0u8; 512];
    let n = stderr.read(&mut buf).await.unwrap_or(0);
    buf.truncate(n);
    String::from_utf8_lossy(&buf)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .join(" | ")
}

const MAX_SUBSCRIPTION_BYTES: usize = 8 * 1024 * 1024;
const SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(20);

/// Fetches raw subscription text from an HTTP/HTTPS subscription URL off the UI thread.
///
/// Errors intentionally omit the full URL so subscription tokens are never leaked.
pub fn fetch_proxy_subscription_blocking(raw_url: &str) -> anyhow::Result<String> {
    let trimmed = raw_url.trim();
    let parsed =
        reqwest::Url::parse(trimmed).map_err(|_| anyhow::anyhow!("invalid subscription URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("subscription URL must use http:// or https://");
    }
    let host_label = parsed.host_str().unwrap_or("subscription host").to_string();

    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(SUBSCRIPTION_TIMEOUT)
        .user_agent("v2rayN/6.45")
        .build()
        .map_err(|error| anyhow::anyhow!("failed to build HTTP client: {error}"))?;

    let response = client
        .get(trimmed)
        .header("Accept", "*/*")
        .send()
        .map_err(|_| anyhow::anyhow!("failed to connect to {host_label}"))?;

    let status = response.status();
    if !status.is_success() {
        anyhow::bail!("subscription endpoint {host_label} returned HTTP {status}");
    }

    let mut body = Vec::new();
    let mut limited = std::io::Read::take(response, (MAX_SUBSCRIPTION_BYTES + 1) as u64);
    std::io::Read::read_to_end(&mut limited, &mut body)
        .map_err(|_| anyhow::anyhow!("failed to read subscription body from {host_label}"))?;
    if body.len() > MAX_SUBSCRIPTION_BYTES {
        anyhow::bail!("subscription response exceeded 8 MiB limit");
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[derive(Clone)]
pub struct ProxyLatencyTarget {
    pub key: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<SecretString>,
    pub node_options: Option<ProxyNodeOptions>,
}

impl std::fmt::Debug for ProxyLatencyTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProxyLatencyTarget")
            .field("key", &self.key)
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("node_options", &self.node_options)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyLatencyResult {
    Reachable { latency_ms: u64 },
    Failed { reason: String },
}

async fn spawn_singbox_and_wait(
    singbox_bin: &Path,
    config_json: &str,
    listen_port: u16,
) -> anyhow::Result<(Child, NamedTempFile)> {
    let mut config_file = tempfile::Builder::new()
        .prefix("nyaterm-sb-probe-")
        .suffix(".json")
        .tempfile()
        .context("create temporary sing-box probe configuration")?;
    config_file
        .write_all(config_json.as_bytes())
        .context("write temporary sing-box probe configuration")?;
    config_file
        .flush()
        .context("flush temporary sing-box probe configuration")?;

    let mut command = Command::new(singbox_bin);
    command
        .arg("run")
        .arg("-c")
        .arg(config_file.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = command.spawn().context("start sing-box probe engine")?;

    let listen_addr = format!("127.0.0.1:{listen_port}");
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait().context("poll sing-box probe process")? {
            let detail = read_truncated_stderr(&mut child).await;
            anyhow::bail!(
                "sing-box exited ({status}){}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            );
        }
        if let Ok(probe) = TcpStream::connect(&listen_addr).await {
            drop(probe);
            return Ok((child, config_file));
        }
        if Instant::now() >= deadline {
            let _ = child.start_kill();
            anyhow::bail!("sing-box probe engine timed out");
        }
        tokio::time::sleep(STARTUP_POLL_INTERVAL).await;
    }
}

async fn send_http_204_probe<S>(stream: &mut S) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(PROBE_HTTP_REQUEST)
        .await
        .context("write HTTP probe request")?;
    stream.flush().await.context("flush HTTP probe request")?;
    let mut buf = [0u8; 256];
    let n = stream
        .read(&mut buf)
        .await
        .context("read HTTP probe response")?;
    if n == 0 {
        anyhow::bail!("connection closed");
    }
    let head = std::str::from_utf8(&buf[..n]).unwrap_or_default();
    if head.starts_with("HTTP/") {
        Ok(())
    } else {
        anyhow::bail!("unexpected response")
    }
}

async fn probe_via_loopback_socks5(
    listen_addr: &str,
    username: &str,
    password: &str,
    timeout: Duration,
) -> ProxyLatencyResult {
    let started = Instant::now();
    let work = async {
        let socks = tokio_socks::tcp::Socks5Stream::connect_with_password(
            listen_addr,
            (PROBE_TARGET_HOST, PROBE_TARGET_PORT),
            username,
            password,
        )
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))?;
        let mut stream = socks.into_inner();
        let _ = stream.set_nodelay(true);
        send_http_204_probe(&mut stream).await
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(Ok(())) => ProxyLatencyResult::Reachable {
            latency_ms: started.elapsed().as_millis().max(1) as u64,
        },
        Ok(Err(error)) => ProxyLatencyResult::Failed {
            reason: concise_probe_error(&error.to_string()),
        },
        Err(_) => ProxyLatencyResult::Failed {
            reason: "timeout".to_string(),
        },
    }
}

async fn probe_direct_target(target: &ProxyLatencyTarget, timeout: Duration) -> ProxyLatencyResult {
    let started = Instant::now();
    let proxy_addr = format!("{}:{}", target.host.trim(), target.port);
    let work = async {
        match target.protocol.as_str() {
            "socks5" => {
                let socks = match (
                    target.username.as_deref().filter(|v| !v.is_empty()),
                    target.password.as_deref().filter(|v| !v.is_empty()),
                ) {
                    (Some(user), Some(pass)) => {
                        tokio_socks::tcp::Socks5Stream::connect_with_password(
                            proxy_addr.as_str(),
                            (PROBE_TARGET_HOST, PROBE_TARGET_PORT),
                            user,
                            pass,
                        )
                        .await
                    }
                    _ => {
                        tokio_socks::tcp::Socks5Stream::connect(
                            proxy_addr.as_str(),
                            (PROBE_TARGET_HOST, PROBE_TARGET_PORT),
                        )
                        .await
                    }
                }
                .map_err(|error| anyhow::anyhow!("{error}"))?;
                let mut stream = socks.into_inner();
                let _ = stream.set_nodelay(true);
                send_http_204_probe(&mut stream).await
            }
            "http" => {
                let mut stream = TcpStream::connect(&proxy_addr)
                    .await
                    .map_err(|error| anyhow::anyhow!("{error}"))?;
                let _ = stream.set_nodelay(true);
                crate::http_proxy::connect(
                    &mut stream,
                    PROBE_TARGET_HOST,
                    PROBE_TARGET_PORT,
                    target
                        .username
                        .as_deref()
                        .filter(|v| !v.is_empty())
                        .zip(target.password.as_deref().filter(|v| !v.is_empty())),
                )
                .await
                .map_err(|error| anyhow::anyhow!("{error}"))?;
                send_http_204_probe(&mut stream).await
            }
            _ => anyhow::bail!("unsupported protocol"),
        }
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(Ok(())) => ProxyLatencyResult::Reachable {
            latency_ms: started.elapsed().as_millis().max(1) as u64,
        },
        Ok(Err(error)) => ProxyLatencyResult::Failed {
            reason: concise_probe_error(&error.to_string()),
        },
        Err(_) => ProxyLatencyResult::Failed {
            reason: "timeout".to_string(),
        },
    }
}

async fn probe_single_singbox_target(
    singbox_bin: &Path,
    target: &ProxyLatencyTarget,
    timeout: Duration,
) -> ProxyLatencyResult {
    let listen_port = match allocate_ephemeral_loopback_port() {
        Ok(port) => port,
        Err(error) => {
            return ProxyLatencyResult::Failed {
                reason: concise_probe_error(&error.to_string()),
            };
        }
    };
    let socks_user = uuid::Uuid::new_v4().simple().to_string();
    let socks_pass = uuid::Uuid::new_v4().simple().to_string();
    let config_json = match build_singbox_config_json(
        listen_port,
        &socks_user,
        &socks_pass,
        &target.protocol,
        &target.host,
        target.port,
        target.password.as_deref(),
        target.node_options.as_ref(),
    ) {
        Ok(json) => json,
        Err(error) => {
            return ProxyLatencyResult::Failed {
                reason: concise_probe_error(&error.to_string()),
            };
        }
    };
    let (mut child, _config_file) =
        match spawn_singbox_and_wait(singbox_bin, &config_json, listen_port).await {
            Ok(started) => started,
            Err(error) => {
                return ProxyLatencyResult::Failed {
                    reason: concise_probe_error(&error.to_string()),
                };
            }
        };
    let listen_addr = format!("127.0.0.1:{listen_port}");
    let outcome = probe_via_loopback_socks5(&listen_addr, &socks_user, &socks_pass, timeout).await;
    let _ = child.start_kill();
    outcome
}

fn concise_probe_error(raw: &str) -> String {
    let first = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("failed");
    let mut out: String = first.chars().take(72).collect();
    if first.chars().count() > 72 {
        out.push_str("...");
    }
    out
}

/// Probes real end-to-end proxy latencies off the UI thread, streaming each
/// `(key, ProxyLatencyResult)` to `on_result` as soon as it finishes.
///
/// All VLESS / Hysteria2 / Trojan targets share one temporary `sing-box`
/// process routed by `auth_user` (with automatic per-node fallback if a single
/// malformed node breaks batch startup), so process startup time is excluded
/// from measured latencies.
pub fn probe_proxy_latencies_blocking<F>(
    targets: Vec<ProxyLatencyTarget>,
    timeout: Duration,
    on_result: F,
) where
    F: Fn(String, ProxyLatencyResult) + Send + Sync + 'static,
{
    if targets.is_empty() {
        return;
    }
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        for target in targets {
            on_result(
                target.key,
                ProxyLatencyResult::Failed {
                    reason: "failed to initialize probe runtime".to_string(),
                },
            );
        }
        return;
    };

    let on_result = Arc::new(on_result);
    rt.block_on(async move {
        let mut singbox_targets = Vec::new();
        let mut direct_targets = Vec::new();
        for target in targets {
            match target.protocol.as_str() {
                "vless" | "hysteria2" | "trojan" => singbox_targets.push(target),
                "socks5" | "http" => direct_targets.push(target),
                _ => on_result(
                    target.key,
                    ProxyLatencyResult::Failed {
                        reason: "unsupported".to_string(),
                    },
                ),
            }
        }

        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));

        let direct_fut = async {
            let mut tasks = Vec::with_capacity(direct_targets.len());
            for target in direct_targets {
                let sem = Arc::clone(&sem);
                let cb = Arc::clone(&on_result);
                tasks.push(tokio::spawn(async move {
                    let _permit = sem.acquire_owned().await;
                    let key = target.key.clone();
                    let outcome = probe_direct_target(&target, timeout).await;
                    cb(key, outcome);
                }));
            }
            for task in tasks {
                let _ = task.await;
            }
        };

        let singbox_fut = async {
            if singbox_targets.is_empty() {
                return;
            }
            let Some(singbox_bin) = resolve_singbox_binary() else {
                for target in singbox_targets {
                    on_result(
                        target.key,
                        ProxyLatencyResult::Failed {
                            reason: "sing-box not found".to_string(),
                        },
                    );
                }
                return;
            };

            let listen_port = match allocate_ephemeral_loopback_port() {
                Ok(port) => port,
                Err(error) => {
                    let reason = concise_probe_error(&error.to_string());
                    for target in singbox_targets {
                        on_result(
                            target.key,
                            ProxyLatencyResult::Failed {
                                reason: reason.clone(),
                            },
                        );
                    }
                    return;
                }
            };
            let socks_pass = uuid::Uuid::new_v4().simple().to_string();
            let batch_inputs: Vec<SingBoxBatchProbeNode<'_>> = singbox_targets
                .iter()
                .map(|target| SingBoxBatchProbeNode {
                    key: &target.key,
                    protocol: &target.protocol,
                    host: &target.host,
                    port: target.port,
                    password: target.password.as_deref(),
                    options: target.node_options.as_ref(),
                })
                .collect();

            let batch = match build_singbox_batch_probe_config_json(
                listen_port,
                &socks_pass,
                &batch_inputs,
            ) {
                Ok(batch) => batch,
                Err(error) => {
                    let reason = concise_probe_error(&error.to_string());
                    for target in singbox_targets {
                        on_result(
                            target.key,
                            ProxyLatencyResult::Failed {
                                reason: reason.clone(),
                            },
                        );
                    }
                    return;
                }
            };

            for (bad_key, err_msg) in batch.invalid_nodes {
                on_result(
                    bad_key,
                    ProxyLatencyResult::Failed {
                        reason: concise_probe_error(&err_msg),
                    },
                );
            }
            if batch.routes.is_empty() {
                return;
            }

            match spawn_singbox_and_wait(&singbox_bin, &batch.config_json, listen_port).await {
                Ok((mut child, _config_file)) => {
                    let listen_addr = Arc::new(format!("127.0.0.1:{listen_port}"));
                    let socks_pass = Arc::new(socks_pass);
                    let mut tasks = Vec::with_capacity(batch.routes.len());
                    for (key, tag) in batch.routes {
                        let sem = Arc::clone(&sem);
                        let cb = Arc::clone(&on_result);
                        let listen_addr = Arc::clone(&listen_addr);
                        let socks_pass = Arc::clone(&socks_pass);
                        tasks.push(tokio::spawn(async move {
                            let _permit = sem.acquire_owned().await;
                            let outcome =
                                probe_via_loopback_socks5(&listen_addr, &tag, &socks_pass, timeout)
                                    .await;
                            cb(key, outcome);
                        }));
                    }
                    for task in tasks {
                        let _ = task.await;
                    }
                    let _ = child.start_kill();
                }
                Err(batch_error) => {
                    if batch.routes.len() == 1 {
                        let (key, _) = &batch.routes[0];
                        on_result(
                            key.clone(),
                            ProxyLatencyResult::Failed {
                                reason: concise_probe_error(&batch_error.to_string()),
                            },
                        );
                        return;
                    }
                    // One malformed node can abort batch sing-box startup; isolate nodes
                    // individually so valid nodes still get measured cleanly.
                    let valid_keys: std::collections::HashSet<String> =
                        batch.routes.into_iter().map(|(k, _)| k).collect();
                    let fallback_sem = Arc::new(Semaphore::new(MAX_FALLBACK_SINGBOX_PROBES));
                    let singbox_bin = Arc::new(singbox_bin);
                    let mut tasks = Vec::new();
                    for target in singbox_targets
                        .into_iter()
                        .filter(|t| valid_keys.contains(&t.key))
                    {
                        let fallback_sem = Arc::clone(&fallback_sem);
                        let cb = Arc::clone(&on_result);
                        let bin = Arc::clone(&singbox_bin);
                        tasks.push(tokio::spawn(async move {
                            let _permit = fallback_sem.acquire_owned().await;
                            let key = target.key.clone();
                            let outcome = probe_single_singbox_target(&bin, &target, timeout).await;
                            cb(key, outcome);
                        }));
                    }
                    for task in tasks {
                        let _ = task.await;
                    }
                }
            }
        };

        tokio::join!(direct_fut, singbox_fut);
    });
}
