// Other MCP servers plugged in as modules: their tools appear here as <module>__<tool>
use crate::json::J;
use crate::{obj, sys};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const EXAMPLES: &str = "Modules add another MCP server's tools to rmcp as <name>__<tool>.
The module itself may need its own runtime (Node, uv); rmcp does not.

  files   read/search one folder       rmcp module add files -- npx -y @modelcontextprotocol/server-filesystem /path/to/dir
  memory  knowledge-graph memory       rmcp module add memory -- npx -y @modelcontextprotocol/server-memory
  fetch   web page to markdown         rmcp module add fetch -- uvx mcp-server-fetch
  git     inspect a repository         rmcp module add git -- uvx mcp-server-git --repository /path/to/repo
  browser drive a browser              rmcp module add browser -- npx -y @playwright/mcp@latest
  remote  any HTTP MCP server          rmcp module add other --url https://host/mcp/TOKEN

Manage: rmcp module list | rmcp module remove <name>
A module runs as the same user as rmcp: add only servers you trust.";

struct Stdio_ { child: Child, stdin: ChildStdin, rx: Receiver<String> }
struct Module { spec: J, conn: Option<Stdio_>, session: String, next_id: u64, tools: Option<Vec<J>>, failed: Option<Instant> }
/// last known tools, so tools/list never waits behind a long module call
static SEEN: Mutex<BTreeMap<String, Vec<J>>> = Mutex::new(BTreeMap::new());
static LIVE: Mutex<BTreeMap<String, Arc<Mutex<Module>>>> = Mutex::new(BTreeMap::new());

pub fn config() -> Vec<(String, J)> {
    match sys::read_trim("modules.json").and_then(|s| J::parse(&s)) { Some(J::Obj(o)) => o, _ => Vec::new() }
}
fn save(c: Vec<(String, J)>) { sys::write_private("modules.json", &J::Obj(c).dump()) }

pub fn add(name: &str, command: &[String], url: Option<&str>) -> Result<String, String> {
    if name.is_empty() || name.contains("__") || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') { return Err("name: letters, digits, - or _".into()) }
    let spec = match url {
        Some(u) if u.starts_with("http://") || u.starts_with("https://") => obj! {"url" => u},
        Some(_) => return Err("url must be http(s)".into()),
        None if !command.is_empty() => obj! {"command" => command.iter().map(|s| J::from(s.as_str())).collect::<Vec<_>>()},
        None => return Err("give a command after -- or use --url".into()),
    };
    let mut c = config();
    c.retain(|(n, _)| n != name);
    c.push((name.into(), spec));
    save(c);
    Ok(format!("module '{name}' added; its tools show up on the next tools/list"))
}
pub fn remove(name: &str) -> Result<String, String> {
    let mut c = config();
    let n = c.len();
    c.retain(|(k, _)| k != name);
    if c.len() == n { return Err("no such module".into()) }
    save(c);
    if let Some(m) = LIVE.lock().unwrap().remove(name) { m.lock().unwrap_or_else(|e| e.into_inner()).stop() }
    Ok(format!("module '{name}' removed"))
}
pub fn list() -> String {
    let c = config();
    if c.is_empty() { return "no modules. See: rmcp module examples".into() }
    c.iter().map(|(n, s)| format!("{n}: {}", s.dump())).collect::<Vec<_>>().join("\n")
}
pub fn shutdown() { for m in LIVE.lock().unwrap().values() { if let Ok(mut m) = m.try_lock() { m.stop() } else { } } }

impl Module {
    fn stop(&mut self) {
        if let Some(mut c) = self.conn.take() { sys::kill_tree(c.child.id(), true); let _ = c.child.kill(); let _ = c.child.wait(); }
        self.tools = None;
    }

    fn start(&mut self) -> Result<(), String> {
        if self.spec.str("url").is_none() {
            if let Some(c) = &mut self.conn { if matches!(c.child.try_wait(), Ok(None)) { return Ok(()) } self.stop(); }
            let Some(J::Arr(a)) = self.spec.get("command") else { return Err("bad module spec".into()) };
            let argv: Vec<String> = a.iter().filter_map(|x| if let J::Str(s) = x { Some(s.clone()) } else { None }).collect();
            let first = argv.first().ok_or("empty command")?;
            // npx, uvx and friends are .cmd files on Windows
            let mut cmd = if cfg!(windows) && !first.to_lowercase().ends_with(".exe") { let mut c = Command::new("cmd"); c.arg("/C").args(&argv); c }
                else { let mut c = Command::new(first); c.args(&argv[1..]); c };
            cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).current_dir(sys::home());
            #[cfg(unix)]
            { use std::os::unix::process::CommandExt; cmd.process_group(0); }
            let mut child = cmd.spawn().map_err(|e| format!("start {first}: {e}"))?;
            let stdin = child.stdin.take().ok_or("no stdin")?;
            let stdout = child.stdout.take().ok_or("no stdout")?;
            let (tx, rx) = channel();
            std::thread::spawn(move || { for l in BufReader::new(stdout).lines() { let Ok(l) = l else { break }; if tx.send(l).is_err() { break } } });
            self.conn = Some(Stdio_ { child, stdin, rx });
        } else if !self.session.is_empty() || self.tools.is_some() {
            return Ok(());
        }
        let init = obj! {"protocolVersion" => "2025-06-18", "capabilities" => obj!{}, "clientInfo" => obj!{"name" => "rmcp", "version" => env!("CARGO_PKG_VERSION")}};
        self.request("initialize", init, 90)?;
        self.send(&obj! {"jsonrpc" => "2.0", "method" => "notifications/initialized"}, 0.0, 30)?;
        Ok(())
    }

    fn request(&mut self, method: &str, params: J, secs: u64) -> Result<J, String> {
        self.next_id += 1;
        let id = self.next_id as f64;
        let msg = obj! {"jsonrpc" => "2.0", "id" => self.next_id, "method" => method, "params" => params};
        let reply = self.send(&msg, id, secs)?.ok_or("no reply")?;
        if let Some(e) = reply.get("error") { return Err(e.str("message").unwrap_or("module error").to_string()) }
        reply.get("result").cloned().ok_or_else(|| "no result".into())
    }

    /// Send one message; `id` 0 means notification.
    fn send(&mut self, msg: &J, id: f64, secs: u64) -> Result<Option<J>, String> {
        let matches = |line: &str| J::parse(line.trim()).filter(|j| j.num("id") == Some(id) && j.get("method").is_none());
        if let Some(url) = self.spec.str("url").map(String::from) {
            // HTTPS through the curl that ships with the OS; the URL goes through stdin so tokens stay out of the process list
            let mut c = Command::new("curl");
            c.args(["-sS", "-i", "-H", "X-Rmcp-Hop: 1", "-m", &secs.to_string(), "-X", "POST", "-H", "Content-Type: application/json", "-H", "Accept: application/json, text/event-stream"]);
            if !self.session.is_empty() { c.arg("-H").arg(format!("Mcp-Session-Id: {}", self.session)); }
            let body = sys::dir().join(format!("mod-{}.tmp", &sys::new_token()[..12]));
            std::fs::write(&body, msg.dump()).map_err(|e| e.to_string())?;
            c.arg("--data-binary").arg(format!("@{}", body.display())).args(["-K", "-"]);
            let out = sys::run_input(c, &format!("url = \"{}\"\n", url.replace(['"', '\\', '\n'], "")), Duration::from_secs(secs + 5));
            let _ = std::fs::remove_file(body);
            let (ok, o) = out?;
            if !ok { return Err(format!("http module: {}", o.trim())) }
            for l in o.lines() {
                if let Some((k, v)) = l.split_once(':') { if k.eq_ignore_ascii_case("mcp-session-id") { self.session = v.trim().to_string() } }
                if id != 0.0 { if let Some(j) = matches(l.strip_prefix("data:").unwrap_or(l)) { return Ok(Some(j)) } }
            }
            return if id == 0.0 { Ok(None) } else { Err(format!("http module: unexpected reply: {}", o.chars().take(200).collect::<String>())) };
        }
        let c = self.conn.as_mut().ok_or("module not running")?;
        writeln!(c.stdin, "{}", msg.dump()).and_then(|_| c.stdin.flush()).map_err(|e| format!("module stdin: {e}"))?;
        if id == 0.0 { return Ok(None) }
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            match c.rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(l) => if let Some(j) = matches(&l) { return Ok(Some(j)) },
                Err(e) => { let why = format!("module did not answer ({e})"); self.stop(); return Err(why) }
            }
        }
    }
}

fn module(name: &str, spec: &J) -> Arc<Mutex<Module>> {
    let mut live = LIVE.lock().unwrap();
    let m = live.entry(name.to_string()).or_insert_with(|| Arc::new(Mutex::new(Module { spec: spec.clone(), conn: None, session: String::new(), next_id: 0, tools: None, failed: None }))).clone();
    drop(live);
    if let Ok(mut x) = m.try_lock() {
        if x.spec.dump() != spec.dump() { x.stop(); x.spec = spec.clone(); x.session.clear(); x.failed = None; }
    }
    m
}

thread_local! { static NESTED: std::cell::Cell<bool> = std::cell::Cell::new(false); }
pub fn set_nested(v: bool) { NESTED.with(|n| n.set(v)) }

pub fn tools() -> Vec<J> {
    let mut all = Vec::new();
    if NESTED.with(|n| n.get()) { return all }
    for (name, spec) in config() {
        let m = module(&name, &spec);
        let Ok(mut m) = m.try_lock() else {
            all.extend(SEEN.lock().unwrap().get(&name).cloned().unwrap_or_default().into_iter());
            continue;
        };
        if m.tools.is_none() {
            // a broken module must not stall every tools/list
            if m.failed.map(|t| t.elapsed() < Duration::from_secs(60)).unwrap_or(false) { continue }
            let got = m.start().and_then(|_| m.request("tools/list", obj! {}, 60));
            match got {
                Ok(r) => if let Some(J::Arr(v)) = r.get("tools") { m.tools = Some(v.clone()); m.failed = None },
                Err(e) => { sys::log(&format!("module {name}: {e}")); m.stop(); m.failed = Some(Instant::now()) }
            }
        }
        let mut mine = Vec::new();
        for t in m.tools.iter().flatten() {
            let J::Obj(mut o) = t.clone() else { continue };
            for (k, v) in o.iter_mut() { if k == "name" { if let J::Str(s) = v { *s = format!("{name}__{s}") } } }
            mine.push(J::Obj(o));
        }
        SEEN.lock().unwrap().insert(name.clone(), mine.clone());
        all.extend(mine);
    }
    all
}

/// Some(result) when `tool` belongs to a module.
pub fn call(tool: &str, args: &J) -> Option<Result<Vec<J>, String>> {
    let (name, real) = tool.split_once("__")?;
    let spec = config().into_iter().find(|(n, _)| n == name)?.1;
    let m = module(name, &spec);
    let mut m = m.lock().unwrap_or_else(|e| e.into_inner());
    let r = m.start().and_then(|_| m.request("tools/call", obj! {"name" => real, "arguments" => args.clone()}, 120));
    // an expired HTTP session is re-initialized on the next call
    if r.is_err() && spec.str("url").is_some() { m.session.clear(); m.tools = None; }
    Some(r.and_then(|r| {
        let content = match r.get("content") { Some(J::Arr(v)) => v.clone(), _ => vec![obj! {"type" => "text", "text" => r.dump()}] };
        if r.flag("isError") { Err(content.iter().filter_map(|c| c.str("text")).collect::<Vec<_>>().join("\n")) } else { Ok(content) }
    }))
}
