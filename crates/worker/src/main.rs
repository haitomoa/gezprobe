//! gezprobe — работник: манифест → подписка → xray → проверки → отчёты.
//!   gezprobe            бесконечный цикл (так его запускает сторож)
//!   gezprobe --once     один цикл и выход (отладка, установщик)
use anyhow::{anyhow, bail, Context, Result};
use gezprobe_common::{self as c, Config, Log};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- манифест

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Checks {
    #[serde(default = "d_dl_url")]
    download_url: String,
    #[serde(default = "d_dl_bytes")]
    download_bytes: u64,
    #[serde(default = "d_series_url")]
    series_url: String,
    #[serde(default = "d_series")]
    series: u32,
    #[serde(default = "d_timeout")]
    timeout_sec: u64,
    /// Ниже этой скорости (КБ/с) скачивание считается задушенным.
    #[serde(default = "d_min_kbps")]
    min_kbps: u64,
}
fn d_dl_url() -> String {
    "https://speed.cloudflare.com/__down?bytes=1000000".into()
}
fn d_dl_bytes() -> u64 {
    1_000_000
}
fn d_series_url() -> String {
    "https://www.gstatic.com/generate_204".into()
}
fn d_series() -> u32 {
    5
}
fn d_timeout() -> u64 {
    30
}
fn d_min_kbps() -> u64 {
    32
}
impl Default for Checks {
    fn default() -> Self {
        serde_json::from_value(json!({})).unwrap()
    }
}

/// Дополнительная цель: TLS до host:port с SNI (MTProto fake-TLS маскируется под этот домен).
#[derive(Debug, Clone, Deserialize, Serialize)]
struct Extra {
    name: String,
    host: String,
    port: u16,
    sni: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Manifest {
    seq: u64,
    #[serde(default)]
    manifest_urls: Vec<String>,
    #[serde(default)]
    report_urls: Vec<String>,
    #[serde(default)]
    update_urls: Vec<String>,
    #[serde(default = "d_interval")]
    interval_sec: u64,
    #[serde(default)]
    checks: Checks,
    /// Хосты подписки, чьё имя содержит одну из строк, не проверяются (балансировщики и т. п.).
    #[serde(default = "d_skip")]
    skip_remarks: Vec<String>,
    #[serde(default)]
    extra: Vec<Extra>,
}
fn d_interval() -> u64 {
    600
}
fn d_skip() -> Vec<String> {
    vec!["Авто".into()]
}

fn default_manifest() -> Manifest {
    serde_json::from_value(json!({"seq": 0})).unwrap()
}

/// Сохранённый манифест + попытка обновить. Принимается только подписанный и с seq ≥ текущего.
fn refresh_manifest(cfg: &Config, log: &Log) -> Manifest {
    let path = c::home().join("manifest.json");
    let cached: Option<Manifest> = fs::read(&path).ok().and_then(|raw| c::open_envelope(&raw).ok());
    let boot: c::Bootstrap = fs::read(c::home().join("bootstrap.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let cached_urls = cached.as_ref().map(|m| m.manifest_urls.clone()).unwrap_or_default();
    let urls = c::merge_urls(&[&cached_urls, &boot.manifest_urls, &cfg.manifest_urls]);
    match c::fetch_first(&urls).and_then(|(u, raw)| Ok((u, c::open_envelope::<Manifest>(&raw)?, raw))) {
        Ok((u, m, raw)) => {
            let cur = cached.as_ref().map(|m| m.seq).unwrap_or(0);
            if m.seq >= cur {
                if m.seq > cur {
                    log.line(&format!("манифест seq {} (было {cur}) с {u}", m.seq));
                }
                let _ = c::write_atomic(&path, &raw);
                return m;
            }
            log.line(&format!("манифест с {u} старее сохранённого ({} < {cur}) — игнор", m.seq));
        }
        Err(e) => log.line(&format!("манифест не обновлён: {e:#}")),
    }
    cached.unwrap_or_else(default_manifest)
}

// ---------------------------------------------------------------- подписка → цели

struct Target {
    name: String,
    proto: String,
    /// host:port входа (для прямой TCP-проверки; None — UDP-протокол).
    tcp_entry: Option<(String, u16)>,
    entry: String,
    outbounds: Vec<Value>,
    main_tag: String,
}

fn rename_tags(v: &mut Value, map: &std::collections::HashMap<String, String>) {
    match v {
        Value::Object(o) => {
            for (k, val) in o.iter_mut() {
                if (k == "tag" || k == "dialerProxy") && val.is_string() {
                    if let Some(n) = map.get(val.as_str().unwrap()) {
                        *val = Value::String(n.clone());
                    }
                } else {
                    rename_tags(val, map);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| rename_tags(x, map)),
        _ => {}
    }
}

fn targets_from_sub(sub: &Value, m: &Manifest) -> Vec<Target> {
    let mut out = vec![];
    let Some(arr) = sub.as_array() else { return out };
    for (i, cfg) in arr.iter().enumerate() {
        let name = cfg["remarks"].as_str().unwrap_or("?").to_string();
        if m.skip_remarks.iter().any(|s| name.contains(s.as_str())) {
            continue;
        }
        if cfg["routing"].get("balancers").is_some() {
            continue;
        }
        let obs: Vec<Value> = cfg["outbounds"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|o| !matches!(o["protocol"].as_str(), Some("freedom") | Some("blackhole") | Some("dns")))
            .collect();
        let Some(main) = obs.iter().find(|o| o["tag"] == "proxy").or(obs.first()) else { continue };
        let main_old = main["tag"].as_str().unwrap_or("proxy").to_string();
        let proto = main["protocol"].as_str().unwrap_or("?").to_string();
        let s = &main["settings"];
        let (addr, port) = if let Some(v) = s["vnext"].get(0) {
            (v["address"].as_str().unwrap_or("").to_string(), v["port"].as_u64().unwrap_or(0) as u16)
        } else if let Some(v) = s["servers"].get(0) {
            (v["address"].as_str().unwrap_or("").to_string(), v["port"].as_u64().unwrap_or(0) as u16)
        } else {
            (s["address"].as_str().unwrap_or("").to_string(), s["port"].as_u64().unwrap_or(0) as u16)
        };
        let net = main["streamSettings"]["network"].as_str().unwrap_or("tcp");
        let udp = matches!(net, "hysteria" | "kcp" | "quic") || proto == "hysteria" || proto == "wireguard";
        let mut map = std::collections::HashMap::new();
        for o in &obs {
            if let Some(t) = o["tag"].as_str() {
                map.insert(t.to_string(), format!("h{i}-{t}"));
            }
        }
        let mut obs2 = obs.clone();
        obs2.iter_mut().for_each(|o| rename_tags(o, &map));
        out.push(Target {
            name,
            proto: format!("{proto}/{net}"),
            tcp_entry: if udp { None } else { Some((addr.clone(), port)) },
            entry: format!("{addr}:{port}"),
            outbounds: obs2,
            main_tag: map[&main_old].clone(),
        });
    }
    out
}

// ---------------------------------------------------------------- xray

fn free_port() -> Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

struct Xray {
    child: Child,
}
impl Drop for Xray {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(c::home().join("run").join("xray.pid"));
    }
}

/// xray, оставшийся от прерванного цикла (сторож убил работника посреди проверки), — добить.
fn kill_stale_xray(run: &std::path::Path) {
    let pidf = run.join("xray.pid");
    if let Ok(pid) = fs::read_to_string(&pidf) {
        let pid = pid.trim().to_string();
        #[cfg(windows)]
        let _ = Command::new("taskkill").args(["/F", "/PID", &pid]).output();
        #[cfg(not(windows))]
        let _ = Command::new("kill").args(["-9", &pid]).output();
        let _ = fs::remove_file(&pidf);
    }
}

fn xray_path() -> PathBuf {
    if let Ok(p) = std::env::var("GEZPROBE_XRAY") {
        return p.into();
    }
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join(c::exe("xray"))))
        .unwrap_or_else(|| c::exe("xray").into())
}

fn start_xray(targets: &[Target]) -> Result<(Xray, Vec<u16>)> {
    let mut inbounds = vec![];
    let mut outbounds = vec![];
    let mut rules = vec![];
    let mut ports = vec![];
    for (i, t) in targets.iter().enumerate() {
        let p = free_port()?;
        ports.push(p);
        inbounds.push(json!({"tag": format!("in-{i}"), "listen": "127.0.0.1", "port": p,
                             "protocol": "socks", "settings": {"udp": false}}));
        outbounds.extend(t.outbounds.iter().cloned());
        rules.push(json!({"type": "field", "inboundTag": [format!("in-{i}")], "outboundTag": t.main_tag}));
    }
    outbounds.push(json!({"tag": "direct", "protocol": "freedom"}));
    let cfg = json!({"log": {"loglevel": "warning"}, "inbounds": inbounds, "outbounds": outbounds,
                     "routing": {"rules": rules}});
    let run = c::home().join("run");
    fs::create_dir_all(&run)?;
    kill_stale_xray(&run);
    let path = run.join("xray.json");
    fs::write(&path, serde_json::to_vec_pretty(&cfg)?)?;
    let xlog = fs::File::create(c::home().join("log").join("xray.log"))?;
    let mut cmd = Command::new(xray_path());
    cmd.arg("run").arg("-c").arg(&path).stdout(Stdio::from(xlog.try_clone()?)).stderr(Stdio::from(xlog));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let child = cmd.spawn().with_context(|| format!("не запустился {}", xray_path().display()))?;
    let _ = fs::write(run.join("xray.pid"), child.id().to_string());
    let mut x = Xray { child };
    let t0 = Instant::now();
    for p in &ports {
        loop {
            if TcpStream::connect(("127.0.0.1", *p)).is_ok() {
                break;
            }
            if let Ok(Some(st)) = x.child.try_wait() {
                bail!("xray завершился: {st} (см. log/xray.log)");
            }
            if t0.elapsed() > Duration::from_secs(15) {
                bail!("xray не открыл порты за 15 с");
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    let _ = &mut x;
    Ok((x, ports))
}

// ---------------------------------------------------------------- проверки

#[derive(Serialize, Default, Debug)]
struct Res {
    name: String,
    kind: String,
    proto: String,
    entry: String,
    outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttfb_ms: Option<u64>,
    bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    dl_ms: Option<u64>,
    kbps: u64,
    series_ok: u32,
    series_n: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    err: String,
}

fn tcp_check(host: &str, port: u16) -> Result<u64> {
    let t = Instant::now();
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    let a = addrs.first().ok_or_else(|| anyhow!("DNS: нет адреса"))?;
    TcpStream::connect_timeout(a, Duration::from_secs(5))?;
    Ok(t.elapsed().as_millis() as u64)
}

fn client_via(port: u16, timeout: u64) -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))?)
        .timeout(Duration::from_secs(timeout))
        .connect_timeout(Duration::from_secs(15))
        .user_agent("Mozilla/5.0")
        .build()?)
}

/// Скачать через туннель: (ttfb, байты, мс, ошибка).
fn download(cl: &reqwest::blocking::Client, url: &str) -> (Option<u64>, u64, u64, String) {
    let t = Instant::now();
    let mut resp = match cl.get(url).send() {
        Ok(r) => r,
        Err(e) => return (None, 0, t.elapsed().as_millis() as u64, short(&e)),
    };
    let ttfb = t.elapsed().as_millis() as u64;
    let mut buf = [0u8; 16384];
    let mut total = 0u64;
    let mut err = String::new();
    loop {
        match resp.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => total += n as u64,
            Err(e) => {
                err = format!("оборвалось: {e}");
                break;
            }
        }
    }
    (Some(ttfb), total, t.elapsed().as_millis() as u64, err)
}

fn short(e: &dyn std::fmt::Display) -> String {
    let s = format!("{e:#}");
    s.chars().take(300).collect()
}

fn check_target(t: &Target, port: u16, ck: &Checks) -> Res {
    let mut r = Res { name: t.name.clone(), kind: "xray".into(), proto: t.proto.clone(), entry: t.entry.clone(),
                      series_n: ck.series, ..Default::default() };
    if let Some((h, p)) = &t.tcp_entry {
        match tcp_check(h, *p) {
            Ok(ms) => r.tcp_ms = Some(ms),
            Err(e) => {
                r.outcome = "no_tcp".into();
                r.err = short(&e);
                return r;
            }
        }
    }
    let cl = match client_via(port, ck.timeout_sec) {
        Ok(c) => c,
        Err(e) => {
            r.outcome = "error".into();
            r.err = short(&e);
            return r;
        }
    };
    let (ttfb, bytes, ms, err) = download(&cl, &ck.download_url);
    r.ttfb_ms = ttfb;
    r.bytes = bytes;
    r.dl_ms = Some(ms);
    r.kbps = if ms > 0 { bytes * 1000 / ms / 1024 } else { 0 };
    r.err = err;
    if let Ok(sc) = client_via(port, 10) {
        for _ in 0..ck.series {
            if sc.get(&ck.series_url).send().map(|x| x.status().as_u16() < 500).unwrap_or(false) {
                r.series_ok += 1;
            }
        }
    }
    r.outcome = if bytes == 0 {
        "tunnel_fail"
    } else if bytes < ck.download_bytes * 95 / 100 || r.kbps < ck.min_kbps {
        "throttled"
    } else if r.series_ok < ck.series {
        "flaky"
    } else {
        "ok"
    }
    .into();
    r
}

/// MTProto fake-TLS и прочие TLS-входы: дойдёт ли TLS-сессия с SNI маскировки до ответа.
fn check_extra(e: &Extra, ck: &Checks) -> Res {
    let mut r = Res { name: e.name.clone(), kind: "tls".into(), proto: "tls-sni".into(),
                      entry: format!("{}:{}", e.host, e.port), ..Default::default() };
    match tcp_check(&e.host, e.port) {
        Ok(ms) => r.tcp_ms = Some(ms),
        Err(err) => {
            r.outcome = "no_tcp".into();
            r.err = short(&err);
            return r;
        }
    }
    let addr = match (e.host.as_str(), e.port).to_socket_addrs().ok().and_then(|mut a| a.next()) {
        Some(a) => a,
        None => {
            r.outcome = "error".into();
            return r;
        }
    };
    let cl = reqwest::blocking::Client::builder()
        .resolve(&e.sni, addr)
        .timeout(Duration::from_secs(ck.timeout_sec.min(20)))
        .danger_accept_invalid_certs(true)
        .user_agent("Mozilla/5.0")
        .build();
    let t = Instant::now();
    match cl.map_err(anyhow::Error::from).and_then(|c| Ok(c.get(format!("https://{}:{}/", e.sni, e.port)).send()?)) {
        Ok(resp) => {
            r.ttfb_ms = Some(t.elapsed().as_millis() as u64);
            r.outcome = "ok".into();
            r.err = format!("HTTP {}", resp.status().as_u16());
        }
        Err(err) => {
            r.outcome = "tunnel_fail".into();
            r.err = short(&err);
        }
    }
    r
}

// ---------------------------------------------------------------- отчёты

fn spool_dir() -> PathBuf {
    c::home().join("spool")
}

#[derive(PartialEq, Debug)]
enum Delivery {
    /// Хоть один отчёт принят.
    Delivered,
    /// Ни один адрес не ответил (нет сети/все заблокированы) — версия не виновата.
    NetworkDown,
    /// Приёмник ответил отказом (4xx/5xx) — возможно, виновата версия.
    Rejected,
    /// Очередь пуста.
    Nothing,
}

fn deliver(cfg: &Config, m: &Manifest, log: &Log) -> Delivery {
    let dir = spool_dir();
    let mut files: Vec<_> = fs::read_dir(&dir).map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    files.sort();
    let boot: c::Bootstrap = fs::read(c::home().join("bootstrap.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let urls = c::merge_urls(&[&m.report_urls, &boot.report_urls, &cfg.report_urls]);
    let http = c::http();
    let mut delivered = false;
    let mut rejected = false;
    let mut tried = false;
    for f in files {
        let age = fs::metadata(&f).and_then(|x| x.modified()).ok().and_then(|t| t.elapsed().ok());
        if age.map(|a| a > Duration::from_secs(7 * 86400)).unwrap_or(false) {
            let _ = fs::remove_file(&f);
            continue;
        }
        let Ok(body) = fs::read(&f) else { continue };
        let mut sent = false;
        tried = true;
        for u in &urls {
            let r = http.post(u).bearer_auth(&cfg.token).header("Content-Type", "application/json").body(body.clone()).send();
            match r {
                Ok(x) if x.status().is_success() => {
                    sent = true;
                    break;
                }
                Ok(x) => {
                    rejected = true;
                    log.line(&format!("отчёт → {u}: HTTP {}", x.status()))
                }
                Err(e) => log.line(&format!("отчёт → {u}: {}", short(&e))),
            }
        }
        if !sent {
            break; // связи нет — остальное позже, порядок сохраняем
        }
        let _ = fs::remove_file(&f);
        delivered = true;
    }
    match (delivered, rejected, tried) {
        (true, _, _) => Delivery::Delivered,
        (false, true, _) => Delivery::Rejected,
        (false, false, true) => Delivery::NetworkDown,
        _ => Delivery::Nothing,
    }
}

#[cfg(windows)]
fn defender_state() -> Value {
    let home = c::home().display().to_string();
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", "(Get-MpPreference).ExclusionPath -join ';'; (Get-MpComputerStatus).RealTimeProtectionEnabled"])
        .output();
    match out {
        Ok(o) => {
            let s = String::from_utf8_lossy(&o.stdout).to_string();
            json!({"exclusion": s.to_lowercase().contains(&home.to_lowercase()), "raw": s.trim()})
        }
        Err(e) => json!({"error": e.to_string()}),
    }
}
#[cfg(not(windows))]
fn defender_state() -> Value {
    Value::Null
}

// ---------------------------------------------------------------- цикл

fn cycle(cfg: &Config, log: &Log) -> Result<Manifest> {
    let m = refresh_manifest(cfg, log);
    let t0 = Instant::now();
    let sub_url = format!("{}/json", cfg.subscription_url.trim_end_matches('/'));
    let mut sub_err = String::new();
    let sub: Option<Value> = match c::http().get(&sub_url).send().and_then(|r| r.error_for_status()).and_then(|r| r.json()) {
        Ok(v) => Some(v),
        Err(e) => {
            sub_err = short(&e);
            None
        }
    };
    let sub_ms = t0.elapsed().as_millis() as u64;
    let targets = sub.as_ref().map(|s| targets_from_sub(s, &m)).unwrap_or_default();
    let mut results = vec![];
    if !targets.is_empty() {
        match start_xray(&targets) {
            Ok((_x, ports)) => {
                for (t, p) in targets.iter().zip(ports) {
                    let r = check_target(t, p, &m.checks);
                    log.line(&format!("{} [{}] {} {} КБ/с серия {}/{} {}", r.name, r.proto, r.outcome, r.kbps,
                                      r.series_ok, r.series_n, r.err));
                    results.push(r);
                }
            }
            Err(e) => log.line(&format!("xray: {e:#}")),
        }
    }
    for e in &m.extra {
        let r = check_extra(e, &m.checks);
        log.line(&format!("{} [tls] {} {}", r.name, r.outcome, r.err));
        results.push(r);
    }
    let report = json!({
        "probe_id": cfg.probe_id, "version": c::VERSION, "platform": c::platform(), "ts": c::now(),
        "manifest_seq": m.seq,
        "sub": {"ok": sub.is_some(), "ms": sub_ms, "err": sub_err, "hosts": targets.len()},
        "results": results, "defender": defender_state(), "log_tail": log.tail(3000),
    });
    fs::create_dir_all(spool_dir())?;
    c::write_atomic(&spool_dir().join(format!("{}.json", c::now())), &serde_json::to_vec(&report)?)?;
    let d = deliver(cfg, &m, log);
    // Отметка для сторожа: цикл дошёл до конца, и отчёт либо принят, либо не ушёл из-за сети (версия не виновата).
    // Отказ приёмника (Rejected) отметку не даёт — тогда новая версия откатится.
    if matches!(d, Delivery::Delivered | Delivery::NetworkDown) {
        let _ = fs::write(c::home().join(format!("healthy-{}", c::VERSION)), c::now().to_string());
    } else {
        log.line(&format!("отчёт: {d:?}"));
    }
    Ok(m)
}

fn main() {
    let once = std::env::args().any(|a| a == "--once");
    if std::env::args().any(|a| a == "--version") {
        println!("{}", c::VERSION);
        return;
    }
    let log = Log::new("worker");
    log.line(&format!("старт gezprobe {} ({})", c::VERSION, c::platform()));
    loop {
        let mut interval = 600;
        match Config::load() {
            Ok(cfg) => match std::panic::catch_unwind(|| cycle(&cfg, &log)) {
                Ok(Ok(m)) => interval = m.interval_sec.clamp(60, 86400),
                Ok(Err(e)) => log.line(&format!("цикл: {e:#}")),
                Err(_) => log.line("цикл: паника"),
            },
            Err(e) => log.line(&format!("конфиг: {e:#}")),
        }
        if once {
            break;
        }
        std::thread::sleep(Duration::from_secs(interval));
    }
}
