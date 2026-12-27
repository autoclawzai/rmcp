// Agent isolation: each connected agent gets its own processes, searches, cwd and history.
// This keeps agents from stepping on each other; it is not a security boundary (one token).
use crate::json::J;
use crate::{obj, proc, sys};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

thread_local! { static CUR: RefCell<(String, String)> = RefCell::new(("default".into(), String::new())); }
static ALIAS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
static LOCK: Mutex<()> = Mutex::new(());

static SHARED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// `--no-isolation` for this run, or `rmcp isolation off` (takes effect immediately).
pub fn set_shared(v: bool) { SHARED.store(v, std::sync::atomic::Ordering::SeqCst) }
pub fn shared() -> bool { SHARED.load(std::sync::atomic::Ordering::SeqCst) || sys::config().str("isolation") == Some("off") }
pub fn may_access(owner: &str) -> bool { shared() || owner == current() }
fn workspace() -> String { if shared() { "shared".into() } else { current() } }

pub fn clean(s: &str) -> String { s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(40).collect() }

/// Priority: explicit ?agent= / X-Agent name, else the MCP session id (which agent_resume can remap).
pub fn enter(name: Option<&str>, session: Option<&str>) {
    let session = session.map(clean).unwrap_or_default();
    let name = name.map(clean).filter(|n| !n.is_empty()).unwrap_or_else(|| {
        if session.is_empty() { return "default".into() }
        ALIAS.lock().unwrap().get(&session).cloned().unwrap_or_else(|| format!("s-{}", &session[..session.len().min(8)]))
    });
    CUR.with(|c| *c.borrow_mut() = (name, session));
}
pub fn current() -> String { CUR.with(|c| c.borrow().0.clone()) }

fn file(name: &str) -> PathBuf {
    let d = sys::dir().join("agents");
    let _ = fs::create_dir_all(&d);
    d.join(format!("{name}.json"))
}
pub fn state(name: &str) -> J { fs::read_to_string(file(name)).ok().and_then(|s| J::parse(&s)).unwrap_or(J::Obj(vec![])) }

fn update(name: String, f: impl FnOnce(&mut Vec<(String, J)>)) {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let J::Obj(mut o) = state(&name) else { return };
    f(&mut o);
    o.retain(|(k, _)| k != "last_seen");
    o.push(("last_seen".into(), J::from(sys::iso(sys::now()))));
    let tmp = file(&name).with_extension("tmp");
    if fs::write(&tmp, J::Obj(o).dump()).is_ok() { let _ = fs::rename(&tmp, file(&name)); }
}
fn set(o: &mut Vec<(String, J)>, k: &str, v: J) { o.retain(|(n, _)| n != k); o.push((k.into(), v)); }
fn push(k: &str, v: String) {
    update(current(), |o| {
        let mut a = match o.iter().find(|(n, _)| n == k) { Some((_, J::Arr(a))) => a.clone(), _ => Vec::new() };
        a.push(J::from(v));
        let n = a.len().saturating_sub(50);
        set(o, k, J::Arr(a.split_off(n)));
    })
}

pub fn cwd() -> PathBuf { state(&workspace()).str("cwd").map(PathBuf::from).filter(|p| p.is_dir()).unwrap_or_else(sys::home) }
/// Relative paths resolve against the calling agent's working directory.
pub fn path(p: &str) -> PathBuf { let x = sys::expand(p); if x.is_absolute() { x } else { cwd().join(x) } }
pub fn set_cwd(p: &str) -> Result<String, String> {
    let d = path(p);
    if !d.is_dir() { return Err(format!("not a directory: {}", d.display())) }
    let s = d.display().to_string();
    update(workspace(), |o| set(o, "cwd", J::from(s.clone())));
    Ok(s)
}
pub fn record(cmd: &str, pid: u32) { push("history", format!("{} pid {pid}: {}", sys::iso(sys::now()), cmd.chars().take(300).collect::<String>())) }
pub fn note(text: &str) { push("notes", text.chars().take(2000).collect()) }

pub fn list() -> String {
    let mut names: Vec<String> = fs::read_dir(sys::dir().join("agents")).into_iter().flatten().flatten()
        .filter_map(|e| e.file_name().to_string_lossy().strip_suffix(".json").map(String::from)).collect();
    names.extend(proc::all().iter().map(|s| s.owner.clone()));
    names.push(current());
    names.sort();
    names.dedup();
    names.iter().map(|n| {
        let st = state(n);
        let running = proc::all().iter().filter(|s| &s.owner == n && s.running()).count();
        format!("{n}{} | running processes: {running} | last seen {} | cwd {}", if *n == current() { " (you)" } else { "" }, st.str("last_seen").unwrap_or("-"), st.str("cwd").unwrap_or("~"))
    }).collect::<Vec<_>>().join("\n")
}

pub fn resume(name: &str) -> Result<J, String> {
    let name = clean(name);
    if name.is_empty() { return Err("name required".into()) }
    let session = CUR.with(|c| c.borrow().1.clone());
    if name != current() {
        if session.is_empty() { return Err(format!("this client sends no MCP session id; add ?agent={name} to the connector URL instead")) }
        ALIAS.lock().unwrap().insert(session.clone(), name.clone());
        CUR.with(|c| c.borrow_mut().0 = name.clone());
    }
    let procs: Vec<J> = proc::all().iter().filter(|s| s.owner == name).map(|s| J::from(format!("pid {} | {} | {}", s.pid, s.status(), s.cmd))).collect();
    Ok(obj! {"agent" => name.as_str(), "processes" => procs, "saved_state" => state(&name)})
}
