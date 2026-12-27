// User-managed SSH tunnels (OS OpenSSH), auto-reconnecting and restored after restarts
use crate::json::J;
use crate::{obj, sys};
use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Tunnel { spec: J, stop: AtomicBool, pid: AtomicU32, state: Mutex<String> }
static ALL: Mutex<BTreeMap<String, Arc<Tunnel>>> = Mutex::new(BTreeMap::new());

fn save() {
    let v: Vec<(String, J)> = ALL.lock().unwrap().iter().map(|(k, t)| (k.clone(), t.spec.clone())).collect();
    sys::write_private("ssh_tunnels.json", &J::Obj(v).dump());
}

fn args(spec: &J) -> Result<Vec<String>, String> {
    let get = |k: &str| spec.str(k).filter(|s| !s.is_empty());
    let plain = |s: &str| !s.starts_with('-') && !s.chars().any(|c| c.is_whitespace() || c.is_control());
    let host = get("host").filter(|h| plain(h)).ok_or("host required, like user@server")?;
    let flag = match get("kind").unwrap_or("local") { "local" => "-L", "remote" => "-R", "dynamic" => "-D", _ => return Err("kind: local, remote or dynamic".into()) };
    let fwd = get("forward").filter(|f| plain(f)).ok_or("forward required: local/remote \"8080:localhost:80\", dynamic \"1080\"")?;
    let known = sys::dir().join("known_hosts");
    let mut a: Vec<String> = ["-N", "-T", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
        "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=accept-new", "-o"].iter().map(|s| s.to_string()).collect();
    a.push(format!("UserKnownHostsFile=\"{}\"", known.display()));
    if let Some(p) = spec.num("ssh_port") { a.extend(["-p".into(), (p as u16).to_string()]) }
    if let Some(k) = get("key") { a.extend(["-i".into(), sys::expand(k).display().to_string()]) }
    a.extend([flag.into(), fwd.into(), "--".into(), host.into()]);
    Ok(a)
}

fn run(t: Arc<Tunnel>, args: Vec<String>) {
    std::thread::spawn(move || {
        let mut backoff = 2;
        while !t.stop.load(Ordering::SeqCst) {
            let Some(ssh) = sys::which("ssh") else { *t.state.lock().unwrap() = "ssh client not found (Windows: Settings > Optional features > OpenSSH Client)".into(); return };
            let began = Instant::now();
            match Command::new(ssh).args(&args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn() {
                Ok(mut c) => {
                    t.pid.store(c.id(), Ordering::SeqCst);
                    *t.state.lock().unwrap() = "connecting/up".into();
                    let err = c.stderr.take();
                    let reader = std::thread::spawn(move || {
                        let mut s = String::new();
                        if let Some(e) = err { use std::io::Read; let _ = e.take(4000).read_to_string(&mut s); }
                        s
                    });
                    while let Ok(None) = c.try_wait() {
                        if t.stop.load(Ordering::SeqCst) { let _ = c.kill(); }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    let _ = c.wait();
                    t.pid.store(0, Ordering::SeqCst);
                    let why = reader.join().unwrap_or_default();
                    *t.state.lock().unwrap() = format!("down, retrying: {}", why.trim().lines().last().unwrap_or("connection closed"));
                }
                Err(e) => *t.state.lock().unwrap() = e.to_string(),
            }
            backoff = if began.elapsed() > Duration::from_secs(60) { 2 } else { (backoff * 2).min(60) };
            for _ in 0..backoff * 2 { if t.stop.load(Ordering::SeqCst) { return } std::thread::sleep(Duration::from_millis(500)); }
        }
    });
}

fn add(name: String, spec: J) -> Result<(), String> {
    let a = args(&spec)?;
    let t = Arc::new(Tunnel { spec, stop: AtomicBool::new(false), pid: AtomicU32::new(0), state: Mutex::new("starting".into()) });
    if let Some(old) = ALL.lock().unwrap().insert(name, t.clone()) { kill(&old) }
    run(t, a);
    Ok(())
}
fn kill(t: &Tunnel) { t.stop.store(true, Ordering::SeqCst); let p = t.pid.load(Ordering::SeqCst); if p > 1 { sys::kill_tree(p, true); } }

pub fn start(spec: &J) -> Result<String, String> {
    let name = spec.str("name").map(crate::agents::clean).filter(|n| !n.is_empty()).unwrap_or_else(|| format!("t{}", &sys::new_token()[..6]));
    let keep = J::Obj(["kind", "forward", "host", "ssh_port", "key"].iter().filter_map(|k| spec.get(k).map(|v| (k.to_string(), v.clone()))).collect());
    add(name.clone(), keep)?;
    save();
    std::thread::sleep(Duration::from_secs(3));
    Ok(format!("tunnel '{name}' started\n{}", list()))
}
pub fn stop(name: &str) -> Result<String, String> {
    let t = ALL.lock().unwrap().remove(name).ok_or("no such tunnel")?;
    kill(&t);
    save();
    Ok(format!("tunnel '{name}' stopped"))
}
pub fn list() -> String {
    let l = ALL.lock().unwrap().iter().map(|(n, t)| obj! {"name" => n.as_str(), "spec" => t.spec.clone(), "pid" => t.pid.load(Ordering::SeqCst) as u64, "state" => t.state.lock().unwrap().clone()}.dump()).collect::<Vec<_>>().join("\n");
    if l.is_empty() { "no ssh tunnels".into() } else { l }
}
pub fn restore() { if let Some(J::Obj(o)) = sys::read_trim("ssh_tunnels.json").and_then(|s| J::parse(&s)) { for (n, s) in o { if let Err(e) = add(n, s) { sys::log(&format!("ssh tunnel restore: {e}")) } } } }
pub fn shutdown() { for t in ALL.lock().unwrap().values() { kill(t) } }
