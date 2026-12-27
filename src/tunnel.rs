// Public ingress: Tailscale Funnel, or optional supervised cloudflared / pinggy tunnels
use crate::json::J;
use crate::{obj, sys};
use std::io::{BufRead, BufReader, Read};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct Cfg {
    pub port: u16,
    pub cloudflare: bool,
    pub pinggy: bool,
    pub funnel: bool,
    pub funnel_port: Option<u16>,
    pub funnel_path: Option<String>,
    pub localhostrun: bool,
    pub cloudflared: Option<String>,
    pub cf_token: Option<String>,
    pub cf_url: Option<String>,
    pub pinggy_token: Option<String>,
    pub on_url: Option<String>,
}

pub struct Tun { pub name: &'static str, pub url: Option<String>, pub pid: u32, pub up_since: u64, pub restarts: u64 }
pub static TUNS: Mutex<Vec<Tun>> = Mutex::new(Vec::new());
pub static STOPPING: AtomicBool = AtomicBool::new(false);

pub fn bases() -> Vec<String> { TUNS.lock().unwrap().iter().filter_map(|t| t.url.clone()).collect() }
pub fn status() -> J {
    J::Arr(TUNS.lock().unwrap().iter().map(|t| obj! {"name" => t.name, "url" => t.url.clone().unwrap_or_default(), "pid" => t.pid as u64,
        "up_since" => if t.up_since > 0 { sys::iso(t.up_since) } else { String::new() }, "restarts" => t.restarts}).collect())
}
pub fn restart() { for t in TUNS.lock().unwrap().iter() { if t.pid > 1 { sys::kill_tree(t.pid, true); } } }
pub fn shutdown() { STOPPING.store(true, Ordering::SeqCst); restart(); funnel_off(); }

fn update(name: &str, f: impl FnOnce(&mut Tun)) {
    let mut v = TUNS.lock().unwrap();
    if let Some(t) = v.iter_mut().find(|t| t.name == name) { f(t) }
    let urls: String = v.iter().filter_map(|t| t.url.as_ref().map(|u| format!("{} {}\n", t.name, u))).collect();
    sys::write_private("urls", &urls);
    let pids: String = v.iter().filter(|t| t.pid > 1).map(|t| format!("{} ", t.pid)).collect();
    sys::write_private("tunnel.pids", &pids);
}

fn find_url(name: &str, line: &str) -> Option<String> {
    let mut rest = line;
    while let Some(i) = rest.find("https://") {
        let tail = &rest[i + 8..];
        let host: String = tail.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.').collect();
        let good = match name {
            "cloudflare" => host.ends_with(".trycloudflare.com") && host != "api.trycloudflare.com",
            "localhostrun" => host.ends_with(".lhr.life") || host.ends_with(".lhr.rocks"),
            _ => (host.contains("pinggy") && host.matches('.').count() >= 2 && !host.starts_with("dashboard.") && !host.starts_with("www.")) || host.ends_with(".pinggy.link"),
        };
        if good { return Some(format!("https://{host}")) }
        rest = tail;
    }
    None
}

pub fn find_cloudflared() -> Option<PathBuf> {
    let exe = if cfg!(windows) { "cloudflared.exe" } else { "cloudflared" };
    if let Some(p) = std::env::var_os("RMCP_CLOUDFLARED").map(PathBuf::from).filter(|p| p.is_file()) { return Some(p) }
    sys::which("cloudflared").or_else(|| {
        let mut v = vec![sys::dir().join("bin").join(exe)];
        for k in ["ProgramFiles", "ProgramFiles(x86)"] { if let Some(d) = std::env::var_os(k) { v.push(PathBuf::from(d).join("cloudflared").join(exe)) } }
        if let Some(d) = std::env::var_os("LOCALAPPDATA") { v.push(PathBuf::from(d).join("Microsoft\\WinGet\\Links").join(exe)) }
        v.extend(["/usr/local/bin/cloudflared", "/opt/homebrew/bin/cloudflared"].map(PathBuf::from));
        v.into_iter().find(|p| p.is_file())
    })
}

/// Fetch the official release from Cloudflare's GitHub when the user asked for this tunnel and it is missing.
fn download_cloudflared() -> Result<PathBuf, String> {
    let arm = cfg!(target_arch = "aarch64");
    let asset = if cfg!(windows) { "cloudflared-windows-amd64.exe" } // also runs on Windows on ARM
        else if cfg!(target_os = "linux") { if arm { "cloudflared-linux-arm64" } else { "cloudflared-linux-amd64" } }
        else { return Err("install cloudflared manually (Termux: pkg install cloudflared, macOS: brew install cloudflared)".into()) };
    let dir = sys::dir().join("bin");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let dest = dir.join(if cfg!(windows) { "cloudflared.exe" } else { "cloudflared" });
    let tmp = dest.with_extension("part");
    let url = format!("https://github.com/cloudflare/cloudflared/releases/latest/download/{asset}");
    sys::log(&format!("cloudflare: downloading {url}"));
    let (ok, out) = sys::run_timeout("curl", &["-fsSL", "--proto", "=https", "--connect-timeout", "20", "-o", &tmp.display().to_string(), &url], 600)?;
    if !ok { return Err(format!("download failed: {}", out.trim())) }
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?; }
    std::fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
    Ok(dest)
}

fn command(name: &str, c: &Cfg, metrics: u16, http2: bool) -> Result<Command, String> {
    let local = format!("127.0.0.1:{}", c.port);
    if name == "cloudflare" {
        let bin = match c.cloudflared.as_ref().map(PathBuf::from).filter(|p| p.is_file()).or_else(find_cloudflared) { Some(b) => b, None => download_cloudflared()? };
        let mut cmd = Command::new(bin);
        cmd.args(["tunnel", "--no-autoupdate", "--metrics", &format!("127.0.0.1:{metrics}")]);
        if http2 { cmd.args(["--protocol", "http2"]); }
        match &c.cf_token {
            Some(t) => { cmd.arg("run").env("TUNNEL_TOKEN", t); }
            None => { cmd.args(["--url", &format!("http://{local}")]); }
        }
        return Ok(cmd);
    }
    let mut cmd = Command::new(sys::which("ssh").ok_or("ssh client not found")?);
    let known = sys::dir().join("known_hosts");
    cmd.args(["-T", "-o", "StrictHostKeyChecking=accept-new", "-o", "ServerAliveInterval=20",
        "-o", "ServerAliveCountMax=3", "-o", "ExitOnForwardFailure=yes", "-o", "ConnectTimeout=20"]);
    cmd.arg("-o").arg(format!("UserKnownHostsFile=\"{}\"", known.display()));
    if name == "localhostrun" {
        cmd.args([format!("-R80:{local}"), "nokey@localhost.run".into()]);
    } else {
        cmd.args(["-p", "443"]).arg(format!("-R0:{local}"));
        cmd.arg(match &c.pinggy_token { Some(t) => format!("{t}@pro.pinggy.io"), None => "a.pinggy.io".into() });
    }
    Ok(cmd)
}

/// Restart tunnel processes as soon as the network comes back instead of waiting for their timeouts.
fn watch_network() {
    std::thread::spawn(|| {
        let mut down = 0u32;
        while !STOPPING.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(10));
            if !online() {
                if down == 1 { sys::log("network: connection lost") }
                down += 1;
            } else {
                if down >= 2 { sys::log("network: connection back, restarting tunnels"); restart(); }
                down = 0;
            }
        }
    });
}

pub fn online() -> bool {
    ["1.1.1.1:443", "8.8.8.8:443"].iter().any(|a| a.to_socket_addrs().ok().and_then(|mut i| i.next())
        .map(|a| TcpStream::connect_timeout(&a, Duration::from_secs(4)).is_ok()).unwrap_or(false))
}

fn healthy(url: &str) -> Option<bool> {
    let curl = sys::which("curl")?;
    Some(Command::new(curl).args(["-fsS", "-m", "15", "-o", if cfg!(windows) { "NUL" } else { "/dev/null" }, &format!("{url}/health")])
        .stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false))
}

fn watch_output(name: &'static str, r: impl Read + Send + 'static, cfg: Cfg) {
    std::thread::spawn(move || {
        for line in BufReader::new(r).split(b'\n') {
            let Ok(line) = line else { break };
            let line = String::from_utf8_lossy(&line).into_owned();
            sys::append(&format!("{name}.log"), line.trim_end());
            if let Some(url) = find_url(name, &line) {
                let changed = TUNS.lock().unwrap().iter().any(|t| t.name == name && t.url.as_deref() != Some(&url));
                if changed {
                    sys::log(&format!("{name} url: {url}"));
                    update(name, |t| { t.url = Some(url.clone()); t.up_since = sys::now(); });
                    on_url(&cfg, name, &url);
                }
            }
        }
    });
}

pub fn start(cfg: Cfg) {
    if cfg.funnel { start_funnel(cfg.clone()) }
    let mut names = Vec::new();
    if cfg.cloudflare { names.push("cloudflare") }
    if cfg.pinggy { names.push("pinggy") }
    if cfg.localhostrun { names.push("localhostrun") }
    if !names.is_empty() || cfg.funnel { watch_network() }
    for name in names {
        // named tunnels / pro have a fixed hostname you configure yourself
        let fixed = if name == "cloudflare" && cfg.cf_token.is_some() { cfg.cf_url.clone() } else { None };
        TUNS.lock().unwrap().push(Tun { name, url: fixed.clone(), pid: 0, up_since: 0, restarts: 0 });
        let cfg = cfg.clone();
        std::thread::spawn(move || {
            let mut backoff = 2;
            let mut never_ready = 0;
            while !STOPPING.load(Ordering::SeqCst) {
                let metrics = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).unwrap_or(0);
                // networks that drop QUIC (UDP 7844) work over http2
                let mut cmd = match command(name, &cfg, metrics, never_ready >= 2) {
                    Ok(c) => c,
                    Err(e) => {
                        sys::log(&format!("{name}: {e}; retry in 60s"));
                        for _ in 0..60 { if STOPPING.load(Ordering::SeqCst) { return } std::thread::sleep(Duration::from_secs(1)); }
                        continue;
                    }
                };
                cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
                let started = Instant::now();
                match cmd.spawn() {
                    Ok(mut child) => {
                        update(name, |t| t.pid = child.id());
                        sys::log(&format!("{name} started pid {}", child.id()));
                        watch_output(name, child.stdout.take().unwrap(), cfg.clone());
                        watch_output(name, child.stderr.take().unwrap(), cfg.clone());
                        let (mut fails, mut checked, mut ready) = (0, Instant::now(), false);
                        while let Ok(None) = child.try_wait() {
                            std::thread::sleep(Duration::from_secs(1));
                            if STOPPING.load(Ordering::SeqCst) { let _ = child.kill(); }
                            if checked.elapsed() < Duration::from_secs(30) { continue }
                            checked = Instant::now();
                            let url = TUNS.lock().unwrap().iter().find(|t| t.name == name).and_then(|t| t.url.clone());
                            // only restart for a dead URL while the internet itself works
                            // cloudflared reports its own edge connections; a public DNS lookup of a brand-new
                            // trycloudflare name often fails for minutes and caused needless restarts
                            let bad = if name == "cloudflare" {
                                let ok = crate::net::probe(metrics, "/ready", 5);
                                ready |= ok;
                                !ok && started.elapsed() > Duration::from_secs(60)
                            } else {
                                match url { Some(u) => healthy(&u) == Some(false) && started.elapsed() > Duration::from_secs(120), None => started.elapsed() > Duration::from_secs(90) }
                            };
                            fails = if bad && online() { fails + 1 } else { 0 };
                            if fails >= 4 { sys::log(&format!("{name}: unhealthy, restarting")); let _ = child.kill(); }
                        }
                        let st = child.wait().map(|s| s.to_string()).unwrap_or_default();
                        never_ready = if ready { 0 } else { never_ready + 1 };
                        sys::log(&format!("{name} exited: {st}"));
                    }
                    Err(x) => sys::log(&format!("{name}: spawn failed: {x}")),
                }
                let keep = fixed.clone();
                update(name, |t| { t.url = keep; t.pid = 0; t.up_since = 0; t.restarts += 1; });
                backoff = if started.elapsed() > Duration::from_secs(60) { 2 } else { (backoff * 2).min(60) };
                if STOPPING.load(Ordering::SeqCst) { break }
                while !online() && !STOPPING.load(Ordering::SeqCst) { std::thread::sleep(Duration::from_secs(5)); backoff = 2; }
                std::thread::sleep(Duration::from_secs(backoff));
            }
        });
    }
}

fn on_url(cfg: &Cfg, name: &str, url: &str) {
    let Some(hook) = &cfg.on_url else { return };
    let mut h = crate::proc::shell_command(hook, &sys::default_shell());
    if let Ok(mut ch) = h.env("MCP_URL", format!("{url}/mcp/{}", sys::token())).env("MCP_TUNNEL", name).spawn() {
        std::thread::spawn(move || { let _ = ch.wait(); });
    }
}

// ---- Tailscale Funnel: config lives in tailscaled, so we apply it and keep checking it ----

static FUNNEL: Mutex<()> = Mutex::new(());

pub fn tailscale_bin() -> Option<PathBuf> {
    sys::which("tailscale").or_else(|| {
        ["C:\\Program Files\\Tailscale\\tailscale.exe", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"]
            .iter().map(PathBuf::from).find(|p| p.is_file())
    })
}

/// Run the tailscale CLI with a deadline (it blocks forever if Funnel is not enabled for the tailnet).
fn tailscale(args: &[&str]) -> Result<String, String> {
    let bin = tailscale_bin().ok_or("tailscale CLI not found")?;
    let mut c = Command::new(bin).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|e| e.to_string())?;
    let drain = |r: Box<dyn Read + Send>| {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(AtomicBool::new(false));
        let (b, d) = (buf.clone(), done.clone());
        std::thread::spawn(move || {
            let mut r = r;
            let mut tmp = [0u8; 4096];
            while let Ok(n) = r.read(&mut tmp) {
                if n == 0 { break }
                b.lock().unwrap().extend_from_slice(&tmp[..n]);
            }
            d.store(true, Ordering::SeqCst);
        });
        (buf, done)
    };
    let out = drain(Box::new(c.stdout.take().unwrap()));
    let err = drain(Box::new(c.stderr.take().unwrap()));
    let start = Instant::now();
    let status = loop {
        if let Ok(Some(s)) = c.try_wait() { break Some(s) }
        if start.elapsed() > Duration::from_secs(25) { let _ = c.kill(); let _ = c.wait(); break None }
        std::thread::sleep(Duration::from_millis(100));
    };
    for _ in 0..20 {
        if out.1.load(Ordering::SeqCst) && err.1.load(Ordering::SeqCst) { break }
        std::thread::sleep(Duration::from_millis(50));
    }
    let so = String::from_utf8_lossy(&out.0.lock().unwrap()).into_owned();
    let se = String::from_utf8_lossy(&err.0.lock().unwrap()).into_owned();
    match status {
        Some(s) if s.success() => Ok(so),
        Some(_) => Err(format!("{} {}", so.trim(), se.trim())),
        None => Err(format!("timed out: {} {}", so.trim(), se.trim())),
    }
}

#[derive(PartialEq, Debug)]
enum Port { Free, Ours { public: bool }, Taken(String) }

/// Who owns `mount` on this HTTPS port in `tailscale serve status --json`?
fn port_state(json: &str, port: u16, local: u16, mount: &str) -> Port {
    let Some(j) = J::parse(json.trim()) else { return Port::Taken("unreadable serve status".into()) };
    let mut all = vec![&j];
    if let Some(J::Obj(f)) = j.get("Foreground") { all.extend(f.iter().map(|(_, v)| v)) }
    let suffix = format!(":{port}");
    let want = format!("http://127.0.0.1:{local}");
    let mut state = Port::Free;
    for c in all {
        if c.get("TCP").and_then(|t| t.get(&port.to_string())).is_none() { continue }
        let Some(J::Obj(web)) = c.get("Web") else { return Port::Taken("a TCP forward".into()) };
        let Some((host, w)) = web.iter().find(|(h, _)| h.ends_with(&suffix)) else { return Port::Taken("a TCP forward".into()) };
        let Some(J::Obj(handlers)) = w.get("Handlers") else { return Port::Taken("an unknown handler".into()) };
        let public = c.get("AllowFunnel").map(|a| a.flag(host)).unwrap_or(false);
        let others = handlers.iter().any(|(p, _)| p != mount);
        match handlers.iter().find(|(p, _)| p == mount) {
            Some((_, h)) if h.str("Proxy") == Some(want.as_str()) => state = Port::Ours { public },
            Some((_, h)) => return Port::Taken(format!("{mount} -> {}", h.str("Proxy").unwrap_or("?"))),
            None => {}
        }
        // turning funnel on would publish somebody else's tailnet-only service
        if others && !public { return Port::Taken("a tailnet-only service (funnel would make it public)".into()) }
    }
    state
}

/// Which path to use on the port: "/" when the port is unused, otherwise a sub path next to what is there.
fn pick_mount(json: &str, port: u16, local: u16, wanted: Option<&str>) -> Result<(String, bool), String> {
    let used = J::parse(json.trim()).and_then(|j| j.get("TCP").and_then(|t| t.get(&port.to_string())).map(|_| ())).is_some();
    let fallback = format!("/rmcp-{local}");
    let list: Vec<&str> = match wanted { Some(w) => vec![w], None => vec!["/", "/rmcp", &fallback] };
    let mut why = String::new();
    // reuse an entry that is already ours
    for m in &list { if let Port::Ours { public } = port_state(json, port, local, m) { return Ok((m.to_string(), public)) } }
    for m in &list {
        // "/" would shadow nothing only on an unused port
        if wanted.is_none() && *m == "/" && used { continue }
        match port_state(json, port, local, m) {
            Port::Free => return Ok((m.to_string(), false)),
            Port::Taken(by) => why = by,
            Port::Ours { .. } => {}
        }
    }
    Err(format!("port {port}: {why}; not touching it"))
}

fn off_args(json: &str, port: u16, mount: &str) -> Vec<String> {
    let handlers = J::parse(json.trim()).and_then(|j| match j.get("Web") {
        Some(J::Obj(w)) => w.iter().find(|(h, _)| h.ends_with(&format!(":{port}"))).and_then(|(_, v)| match v.get("Handlers") { Some(J::Obj(h)) => Some(h.len()), _ => None }),
        _ => None,
    }).unwrap_or(0);
    let mut a = vec!["funnel".to_string(), format!("--https={port}")];
    // without --set-path the whole port goes, so only do that when we are alone on it at "/"
    if mount != "/" || handlers > 1 { a.push(format!("--set-path={mount}")) }
    a.push("off".into());
    a
}

fn funnel_url(port: u16) -> Result<String, String> {
    let s = tailscale(&["status", "--json", "--peers=false"])?;
    let host = J::parse(s.trim()).and_then(|j| j.get("Self").and_then(|s| s.str("DNSName")).map(|h| h.trim_end_matches('.').to_string()))
        .filter(|h| !h.is_empty()).ok_or("no MagicDNS name (is Tailscale logged in?)")?;
    Ok(if port == 443 { format!("https://{host}") } else { format!("https://{host}:{port}") })
}

fn saved() -> Option<(u16, u16, String)> {
    let s = sys::read_trim("funnel.port")?;
    let mut it = s.split_whitespace();
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next().unwrap_or("/").to_string()))
}

fn funnel_apply(port: u16, local: u16, path: Option<&str>) -> Result<String, String> {
    let _g = FUNNEL.lock().unwrap_or_else(|e| e.into_inner());
    if STOPPING.load(Ordering::SeqCst) { return Err("stopping".into()) }
    let json = tailscale(&["serve", "status", "--json"])?;
    let (mount, live) = pick_mount(&json, port, local, path)?;
    // remember it first, so `stop` can clean up even if we are killed right after
    sys::write_private("funnel.port", &format!("{port} {local} {mount}"));
    if !live {
        let https = format!("--https={port}");
        let target = format!("http://127.0.0.1:{local}");
        let set = format!("--set-path={mount}");
        let mut args = vec!["funnel", "--bg", &https];
        if mount != "/" { args.push(&set) }
        args.push(&target);
        tailscale(&args)?;
    }
    let base = funnel_url(port)?;
    Ok(if mount == "/" { base } else { format!("{base}{mount}") })
}

/// Remove our Funnel entry, and only ours.
pub fn funnel_off() {
    let _g = FUNNEL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((port, local, mount)) = saved() else { return };
    let res = tailscale(&["serve", "status", "--json"]).and_then(|j| match port_state(&j, port, local, &mount) {
        Port::Ours { .. } => {
            let a = off_args(&j, port, &mount);
            tailscale(&a.iter().map(String::as_str).collect::<Vec<_>>()).map(|_| ())
        }
        _ => Ok(()),
    });
    match res {
        Ok(()) => { let _ = std::fs::remove_file(sys::dir().join("funnel.port")); sys::log(&format!("funnel {port}{mount} removed")) }
        Err(x) => sys::log(&format!("funnel off failed: {x}")),
    }
}

fn start_funnel(cfg: Cfg) {
    TUNS.lock().unwrap().push(Tun { name: "funnel", url: None, pid: 0, up_since: 0, restarts: 0 });
    std::thread::spawn(move || {
        let mut last_err = String::new();
        // a previous run may have left an entry that points at an old local port
        if saved().map(|s| s.1 != cfg.port).unwrap_or(false) { funnel_off(); }
        // 443 by default: Claude and many other clients accept no other port
        let port = cfg.funnel_port.unwrap_or(443);
        if port != 443 { sys::append("warnings", &format!("WARNING: funnel port {port}: Claude connectors only accept port 443")); }
        while !STOPPING.load(Ordering::SeqCst) {
            let result = funnel_apply(port, cfg.port, cfg.funnel_path.as_deref());
            let wait = match result {
                Ok(url) => {
                    last_err.clear();
                    let changed = TUNS.lock().unwrap().iter().any(|t| t.name == "funnel" && t.url.as_deref() != Some(&url));
                    if changed {
                        sys::log(&format!("funnel url: {url}"));
                        update("funnel", |t| { t.url = Some(url.clone()); t.up_since = sys::now(); });
                        on_url(&cfg, "funnel", &url);
                    }
                    30
                }
                Err(x) => {
                    if x != last_err { sys::log(&format!("funnel: {x}")); last_err = x; }
                    update("funnel", |t| { if t.url.take().is_some() { t.restarts += 1 } t.up_since = 0; });
                    15
                }
            };
            for _ in 0..wait { if STOPPING.load(Ordering::SeqCst) { break } std::thread::sleep(Duration::from_secs(1)); }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    const S: &str = r#"{"TCP":{"443":{"HTTPS":true}},"Web":{"a.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:8787"}}}},"AllowFunnel":{"a.ts.net:443":true}}"#;
    #[test]
    fn port_ownership() {
        assert_eq!(port_state(S, 443, 8787, "/"), Port::Ours { public: true });
        assert!(matches!(port_state(S, 443, 8765, "/"), Port::Taken(_)));
        assert_eq!(port_state(S, 443, 8765, "/rmcp"), Port::Free);
        assert_eq!(port_state(S, 8443, 8765, "/"), Port::Free);
        assert!(matches!(port_state("garbage", 443, 8765, "/"), Port::Taken(_)));
        assert!(matches!(port_state(r#"{"TCP":{"443":{"TCPForward":"x"}}}"#, 443, 8765, "/"), Port::Taken(_)));
        assert_eq!(pick_mount(S, 443, 8765, None).unwrap(), ("/rmcp".into(), false));
        assert_eq!(pick_mount("{}", 443, 8765, None).unwrap(), ("/".into(), false));
        assert!(pick_mount(&S.replace("true}}", "false}}"), 443, 8765, None).is_err());
        assert_eq!(off_args(S, 443, "/"), ["funnel", "--https=443", "off"]);
        assert_eq!(off_args(S, 443, "/rmcp"), ["funnel", "--https=443", "--set-path=/rmcp", "off"]);
    }
}
