use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

pub const DEFAULT_AGENT_LISTEN_PORT: u16 = 9095;
pub const DEFAULT_HEARTBEAT_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_UDP_PORT: u16 = 51821;

/// Persisted central server settings for cluster/agent connectivity (`cluster_settings.json`, `0600`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterSettings {
    #[serde(default)]
    pub advertised_server_url: String,
    #[serde(default = "default_agent_port")]
    pub agent_listen_port: u16,
    #[serde(default = "default_hb_timeout")]
    pub heartbeat_timeout_secs: u64,
    #[serde(default)]
    pub agent_token_override: String,
    #[serde(default = "default_udp_port")]
    pub default_udp_port: u16,
    #[serde(default = "default_true")]
    pub default_firewall: bool,
    #[serde(default = "default_true")]
    pub default_sniff_autoban: bool,
}

fn default_agent_port() -> u16 {
    DEFAULT_AGENT_LISTEN_PORT
}
fn default_hb_timeout() -> u64 {
    DEFAULT_HEARTBEAT_TIMEOUT_SECS
}
fn default_udp_port() -> u16 {
    DEFAULT_UDP_PORT
}
fn default_true() -> bool {
    true
}

impl Default for ClusterSettings {
    fn default() -> Self {
        Self {
            advertised_server_url: String::new(),
            agent_listen_port: DEFAULT_AGENT_LISTEN_PORT,
            heartbeat_timeout_secs: DEFAULT_HEARTBEAT_TIMEOUT_SECS,
            agent_token_override: String::new(),
            default_udp_port: DEFAULT_UDP_PORT,
            default_firewall: true,
            default_sniff_autoban: true,
        }
    }
}

impl ClusterSettings {
    pub fn normalized(mut self) -> Self {
        self.advertised_server_url = self.advertised_server_url.trim().trim_end_matches('/').to_string();
        if self.agent_listen_port == 0 {
            self.agent_listen_port = DEFAULT_AGENT_LISTEN_PORT;
        }
        self.heartbeat_timeout_secs = self.heartbeat_timeout_secs.clamp(10, 300);
        self.agent_token_override = self.agent_token_override.trim().to_string();
        self
    }
}

fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join("cluster_settings.json")
}

pub fn load_cluster_settings(data_dir: &Path) -> ClusterSettings {
    if data_dir.as_os_str().is_empty() {
        return ClusterSettings::default();
    }
    let path = settings_path(data_dir);
    let Ok(bytes) = fs::read(&path) else {
        return ClusterSettings::default();
    };
    serde_json::from_slice::<ClusterSettings>(&bytes)
        .map(ClusterSettings::normalized)
        .unwrap_or_default()
}

pub fn save_cluster_settings(data_dir: &Path, settings: &ClusterSettings) -> Result<(), String> {
    if data_dir.as_os_str().is_empty() {
        return Ok(());
    }
    fs::create_dir_all(data_dir).map_err(|e| format!("create data_dir: {e}"))?;
    let path = settings_path(data_dir);
    let tmp = data_dir.join("cluster_settings.json.tmp");
    let data = serde_json::to_vec_pretty(settings).map_err(|e| format!("serialize: {e}"))?;
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(&tmp).map_err(|e| format!("open tmp: {e}"))?;
    f.write_all(&data).map_err(|e| format!("write tmp: {e}"))?;
    f.sync_all().ok();
    drop(f);
    fs::rename(&tmp, &path).map_err(|e| format!("rename settings: {e}"))?;
    Ok(())
}

pub fn mask_secret(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() {
        return String::new();
    }
    let len = t.chars().count();
    if len <= 8 {
        return "••••••••".to_string();
    }
    let prefix: String = t.chars().take(4).collect();
    let suffix: String = t.chars().skip(len - 4).collect();
    format!("{prefix}••••{suffix}")
}

pub fn generate_random_token() -> String {
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn is_valid_host(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.len() <= 253
        && !t.starts_with('-')
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
}

pub fn is_valid_user(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.len() <= 64
        && !t.starts_with('-')
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub fn is_valid_agent_id(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty()
        && t.len() <= 32
        && !t.starts_with('-')
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn is_valid_region(s: &str) -> bool {
    let t = s.trim();
    t.len() <= 16
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn is_valid_server_url(s: &str) -> bool {
    let t = s.trim();
    let ok_scheme = t.starts_with("http://") || t.starts_with("https://");
    ok_scheme
        && t.len() <= 256
        && !t.bytes().any(|b| {
            b.is_ascii_control()
                || matches!(b, b' ' | b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'&' | b'<' | b'>' | b'\\' | b'\n' | b'\r')
        })
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentBinaryInfo {
    pub arch: String,
    pub path: String,
    pub size_bytes: u64,
    pub flavor: String,
}

fn host_arch_norm() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => other,
    }
}

fn push_bin_if_exists(out: &mut Vec<AgentBinaryInfo>, arch: &str, flavor: &str, path: PathBuf) {
    if let Ok(meta) = fs::metadata(&path) {
        if meta.is_file() && meta.len() > 100_000 {
            let p_str = path.to_string_lossy().to_string();
            if !out.iter().any(|x| x.path == p_str) {
                out.push(AgentBinaryInfo {
                    arch: arch.to_string(),
                    path: p_str,
                    size_bytes: meta.len(),
                    flavor: flavor.to_string(),
                });
            }
        }
    }
}

pub fn list_available_binaries(data_dir: &Path) -> Vec<AgentBinaryInfo> {
    let mut out = Vec::new();
    let bases = [
        data_dir.join("agent-bins"),
        PathBuf::from("dist/attack-analyzer-v2.0.0/bin"),
        PathBuf::from("/var/lib/attack-analyzer/agent-bins"),
    ];
    for base in bases {
        push_bin_if_exists(
            &mut out,
            "x86_64",
            "musl",
            base.join("attack-analyzer-linux-x86_64-musl"),
        );
        push_bin_if_exists(
            &mut out,
            "x86_64",
            "gnu",
            base.join("attack-analyzer-linux-x86_64-gnu"),
        );
        push_bin_if_exists(
            &mut out,
            "aarch64",
            "gnu",
            base.join("attack-analyzer-linux-arm64-gnu"),
        );
        push_bin_if_exists(
            &mut out,
            "aarch64",
            "gnu",
            base.join("attack-analyzer-linux-aarch64-gnu"),
        );
    }
    if cfg!(target_os = "linux") {
        if let Ok(exe) = std::env::current_exe() {
            push_bin_if_exists(&mut out, host_arch_norm(), "current-server-bin", exe);
        }
    }
    out
}

pub fn pick_binary_for_arch(data_dir: &Path, remote_arch: &str) -> Option<AgentBinaryInfo> {
    let norm = match remote_arch.trim() {
        "x86_64" | "amd64" => "x86_64",
        "aarch64" | "arm64" => "aarch64",
        other => other,
    };
    let bins = list_available_binaries(data_dir);
    // Prefer musl for x86_64, then any binary matching arch (with current server bin last or first if matching).
    bins.iter()
        .find(|b| b.arch == norm && b.flavor == "current-server-bin")
        .or_else(|| bins.iter().find(|b| b.arch == norm && b.flavor == "musl"))
        .or_else(|| bins.iter().find(|b| b.arch == norm))
        .cloned()
}

pub fn build_manual_install_snippet(
    server_url: &str,
    agent_port: u16,
    udp_port: u16,
    firewall: bool,
    sniff_autoban: bool,
) -> String {
    let url = if server_url.trim().is_empty() {
        "http://<SERVER_IP>:777"
    } else {
        server_url.trim()
    };
    let udp_flag = if udp_port > 0 {
        format!(" \\\n  --udp 0.0.0.0:{udp_port}")
    } else {
        String::new()
    };
    let fw_flag = if firewall { " \\\n  --firewall" } else { "" };
    let sniff_flag = if sniff_autoban {
        " \\\n  --sniff --sniff-autoban"
    } else {
        " \\\n  --sniff"
    };
    format!(
        "cat > /etc/attack-analyzer-agent.env <<'EOF'\n\
ATTACK_ANALYZER_AGENT_TOKEN=<YOUR_AGENT_TOKEN>\n\
EOF\n\
chmod 0600 /etc/attack-analyzer-agent.env\n\
cat > /etc/systemd/system/attack-analyzer-agent.service <<'EOF'\n\
[Unit]\n\
Description=OBWG Attack Analyzer Agent\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
EnvironmentFile=/etc/attack-analyzer-agent.env\n\
ExecStart=/usr/local/bin/attack-analyzer \\\n\
  --mode agent \\\n\
  --server-url {url} \\\n\
  --agent-id <NODE_ID> \\\n\
  --region <REGION> \\\n\
  --http 0.0.0.0:{agent_port}{udp_flag}{fw_flag}{sniff_flag}\n\
Restart=always\n\
RestartSec=3\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n\
EOF\n\
systemctl daemon-reload && systemctl enable --now attack-analyzer-agent"
    )
}

#[derive(Debug, Deserialize)]
pub struct DeploySshReq {
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default = "default_ssh_user")]
    pub user: String,
    /// `"key"` (use `private_key` from request) or `"agent"` (use server SSH key / ssh-agent)
    #[serde(default = "default_auth_mode")]
    pub auth_mode: String,
    #[serde(default)]
    pub private_key: String,
    pub agent_id: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub server_url: String,
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub udp_port: Option<u16>,
    #[serde(default)]
    pub firewall: Option<bool>,
    #[serde(default)]
    pub sniff_autoban: Option<bool>,
}

fn default_ssh_port() -> u16 {
    22
}
fn default_ssh_user() -> String {
    "root".to_string()
}
fn default_auth_mode() -> String {
    "agent".to_string()
}

struct EphemeralKeyFile(PathBuf);

impl EphemeralKeyFile {
    fn create(content: &str) -> Result<Self, String> {
        let mut rnd = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let path = std::env::temp_dir().join(format!("aa-ssh-key-{}.pem", hex::encode(rnd)));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts
            .open(&path)
            .map_err(|e| format!("create temp key: {e}"))?;
        let mut body = content.replace("\r\n", "\n");
        if !body.ends_with('\n') {
            body.push('\n');
        }
        f.write_all(body.as_bytes())
            .map_err(|e| format!("write temp key: {e}"))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for EphemeralKeyFile {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(&self.0) {
            let zeros = vec![0u8; meta.len().min(65536) as usize];
            let _ = fs::write(&self.0, &zeros);
        }
        let _ = fs::remove_file(&self.0);
    }
}

#[derive(Debug, Serialize)]
pub struct DeployStep {
    pub step: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct DeploySshResp {
    pub ok: bool,
    pub agent_id: String,
    pub host: String,
    pub remote_arch: String,
    pub binary_used: String,
    pub steps: Vec<DeployStep>,
}

async fn run_ssh_cmd(
    host: &str,
    port: u16,
    user: &str,
    key_path: Option<&Path>,
    remote_cmd: &str,
    stdin_data: Option<&[u8]>,
    timeout_secs: u64,
) -> Result<String, String> {
    let mut cmd = Command::new("ssh");
    cmd.arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg("ConnectTimeout=10")
        .arg("-p")
        .arg(port.to_string());
    if let Some(k) = key_path {
        cmd.arg("-i")
            .arg(k)
            .arg("-o")
            .arg("IdentitiesOnly=yes");
    }
    cmd.arg(format!("{user}@{host}")).arg(remote_cmd);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().map_err(|e| format!("spawn ssh: {e}"))?;
    if let (Some(bytes), Some(mut stdin)) = (stdin_data, child.stdin.take()) {
        let _ = stdin.write_all(bytes).await;
        let _ = stdin.shutdown().await;
    }

    let out = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output())
        .await
        .map_err(|_| format!("ssh timeout after {timeout_secs}s"))?
        .map_err(|e| format!("ssh wait: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!("exit {}: {msg}", out.status));
    }
    Ok(stdout)
}

async fn run_scp_upload(
    host: &str,
    port: u16,
    user: &str,
    key_path: Option<&Path>,
    local_file: &Path,
    remote_path: &str,
) -> Result<(), String> {
    let mut cmd = Command::new("scp");
    cmd.arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg("ConnectTimeout=10")
        .arg("-P")
        .arg(port.to_string());
    if let Some(k) = key_path {
        cmd.arg("-i")
            .arg(k)
            .arg("-o")
            .arg("IdentitiesOnly=yes");
    }
    let dst = if host.contains(':') {
        format!("{user}@[{host}]:{remote_path}")
    } else {
        format!("{user}@{host}:{remote_path}")
    };
    cmd.arg(local_file)
        .arg(dst)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = tokio::time::timeout(Duration::from_secs(120), cmd.output())
        .await
        .map_err(|_| "scp timeout after 120s".to_string())?
        .map_err(|e| format!("spawn scp: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("scp failed ({}): {err}", out.status));
    }
    Ok(())
}

pub async fn deploy_agent_via_ssh(
    req: &DeploySshReq,
    settings: &ClusterSettings,
    agent_token: &str,
    data_dir: &Path,
) -> Result<DeploySshResp, (String, Value)> {
    let host = req.host.trim();
    let user = req.user.trim();
    let agent_id = req.agent_id.trim();
    let region = req.region.trim();
    let server_url = if req.server_url.trim().is_empty() {
        settings.advertised_server_url.trim()
    } else {
        req.server_url.trim()
    };
    let port = if req.port == 0 { 22 } else { req.port };
    let http_port = req.http_port.unwrap_or(settings.agent_listen_port);
    let udp_port = req.udp_port.unwrap_or(settings.default_udp_port);
    let firewall = req.firewall.unwrap_or(settings.default_firewall);
    let sniff_autoban = req.sniff_autoban.unwrap_or(settings.default_sniff_autoban);

    if !is_valid_host(host) {
        return Err(("Некорректный host/IP".into(), json!({})));
    }
    if !is_valid_user(user) {
        return Err(("Некорректный SSH user".into(), json!({})));
    }
    if !is_valid_agent_id(agent_id) {
        return Err(("Некорректный agent_id (разрешены a-z, 0-9, -, _)".into(), json!({})));
    }
    if !is_valid_region(region) {
        return Err(("Некорректный region".into(), json!({})));
    }
    if !is_valid_server_url(server_url) {
        return Err((
            "Укажите корректный server_url (http://... или https://...) в форме или в настройках кластера".into(),
            json!({}),
        ));
    }
    if http_port == 0 {
        return Err(("Некорректный порт агента".into(), json!({})));
    }

    let _ephemeral_key = if req.auth_mode.trim().eq_ignore_ascii_case("key") {
        if req.private_key.trim().is_empty() {
            return Err(("Вставьте приватный SSH-ключ или выберите режим ключа сервера".into(), json!({})));
        }
        Some(EphemeralKeyFile::create(&req.private_key).map_err(|e| (e, json!({})))?)
    } else {
        None
    };
    let key_path = _ephemeral_key.as_ref().map(EphemeralKeyFile::path);

    let mut steps = Vec::new();

    // 1. Probe SSH + arch + systemctl
    let probe = match run_ssh_cmd(
        host,
        port,
        user,
        key_path,
        "uname -m; command -v systemctl >/dev/null && echo SYSTEMD=yes || echo SYSTEMD=no",
        None,
        20,
    )
    .await
    {
        Ok(o) => o,
        Err(e) => {
            steps.push(DeployStep {
                step: "ssh_probe".into(),
                ok: false,
                detail: e.clone(),
            });
            return Err((format!("SSH подключение не удалось: {e}"), json!({ "steps": steps })));
        }
    };
    let mut lines = probe.lines();
    let remote_arch = lines.next().unwrap_or("").trim().to_string();
    let has_systemd = probe.contains("SYSTEMD=yes");
    steps.push(DeployStep {
        step: "ssh_probe".into(),
        ok: true,
        detail: format!("arch={remote_arch}, systemd={has_systemd}"),
    });
    if !has_systemd {
        return Err((
            "На удалённом сервере не найден systemd (для CentOS 6 / FreeBSD используйте ручную установку из dist/)".into(),
            json!({ "steps": steps, "remote_arch": remote_arch }),
        ));
    }

    // 2. Select binary matching remote arch
    let Some(bin) = pick_binary_for_arch(data_dir, &remote_arch) else {
        let avail: Vec<String> = list_available_binaries(data_dir)
            .into_iter()
            .map(|b| format!("{} ({})", b.arch, b.flavor))
            .collect();
        steps.push(DeployStep {
            step: "select_binary".into(),
            ok: false,
            detail: format!("Нет бинарника для {remote_arch}; доступно: {avail:?}"),
        });
        return Err((
            format!("На сервере нет бинарника для архитектуры '{remote_arch}'. Поместите его в {}/agent-bins/.", data_dir.display()),
            json!({ "steps": steps, "remote_arch": remote_arch }),
        ));
    };
    steps.push(DeployStep {
        step: "select_binary".into(),
        ok: true,
        detail: format!("{} ({}, {} KB)", bin.path, bin.flavor, bin.size_bytes / 1024),
    });

    // 3. Upload binary atomically
    if let Err(e) = run_scp_upload(
        host,
        port,
        user,
        key_path,
        Path::new(&bin.path),
        "/usr/local/bin/attack-analyzer.new",
    )
    .await
    {
        steps.push(DeployStep {
            step: "upload_binary".into(),
            ok: false,
            detail: e.clone(),
        });
        return Err((e, json!({ "steps": steps })));
    }
    if let Err(e) = run_ssh_cmd(
        host,
        port,
        user,
        key_path,
        "mkdir -p /var/lib/attack-analyzer && chmod 0700 /var/lib/attack-analyzer && chmod 0755 /usr/local/bin/attack-analyzer.new && mv -f /usr/local/bin/attack-analyzer.new /usr/local/bin/attack-analyzer",
        None,
        20,
    )
    .await
    {
        steps.push(DeployStep {
            step: "install_binary".into(),
            ok: false,
            detail: e.clone(),
        });
        return Err((e, json!({ "steps": steps })));
    }
    steps.push(DeployStep {
        step: "upload_binary".into(),
        ok: true,
        detail: "/usr/local/bin/attack-analyzer".into(),
    });

    // 4. Write /etc/attack-analyzer-agent.env (0600) via stdin (token never in argv!)
    let env_body = format!("ATTACK_ANALYZER_AGENT_TOKEN={agent_token}\n");
    if let Err(e) = run_ssh_cmd(
        host,
        port,
        user,
        key_path,
        "umask 077 && cat > /etc/attack-analyzer-agent.env && chmod 0600 /etc/attack-analyzer-agent.env",
        Some(env_body.as_bytes()),
        20,
    )
    .await
    {
        steps.push(DeployStep {
            step: "write_env".into(),
            ok: false,
            detail: e.clone(),
        });
        return Err((e, json!({ "steps": steps })));
    }
    steps.push(DeployStep {
        step: "write_env".into(),
        ok: true,
        detail: "/etc/attack-analyzer-agent.env (0600)".into(),
    });

    // 5. Write systemd unit via stdin
    let mut exec = format!(
        "/usr/local/bin/attack-analyzer --mode agent --server-url {server_url} --agent-id {agent_id}"
    );
    if !region.is_empty() {
        exec.push_str(&format!(" --region {region}"));
    }
    exec.push_str(&format!(" --http 0.0.0.0:{http_port}"));
    if udp_port > 0 {
        exec.push_str(&format!(" --udp 0.0.0.0:{udp_port}"));
    }
    if firewall {
        exec.push_str(" --firewall");
    }
    exec.push_str(" --sniff");
    if sniff_autoban {
        exec.push_str(" --sniff-autoban");
    }
    let unit = format!(
        "[Unit]\n\
Description=OBWG Attack Analyzer Agent ({agent_id})\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
EnvironmentFile=/etc/attack-analyzer-agent.env\n\
ExecStart={exec}\n\
Restart=always\n\
RestartSec=3\n\
LimitNOFILE=65536\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    );
    if let Err(e) = run_ssh_cmd(
        host,
        port,
        user,
        key_path,
        "cat > /etc/systemd/system/attack-analyzer-agent.service && chmod 0644 /etc/systemd/system/attack-analyzer-agent.service",
        Some(unit.as_bytes()),
        20,
    )
    .await
    {
        steps.push(DeployStep {
            step: "write_unit".into(),
            ok: false,
            detail: e.clone(),
        });
        return Err((e, json!({ "steps": steps })));
    }
    steps.push(DeployStep {
        step: "write_unit".into(),
        ok: true,
        detail: "attack-analyzer-agent.service".into(),
    });

    // 6. Enable & restart service
    let status = match run_ssh_cmd(
        host,
        port,
        user,
        key_path,
        "systemctl daemon-reload && systemctl enable attack-analyzer-agent >/dev/null 2>&1 && systemctl restart attack-analyzer-agent && sleep 1 && systemctl is-active attack-analyzer-agent",
        None,
        30,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            steps.push(DeployStep {
                step: "start_service".into(),
                ok: false,
                detail: e.clone(),
            });
            return Err((e, json!({ "steps": steps })));
        }
    };
    steps.push(DeployStep {
        step: "start_service".into(),
        ok: status.trim() == "active",
        detail: status,
    });

    Ok(DeploySshResp {
        ok: true,
        agent_id: agent_id.to_string(),
        host: host.to_string(),
        remote_arch,
        binary_used: bin.path,
        steps,
    })
}
