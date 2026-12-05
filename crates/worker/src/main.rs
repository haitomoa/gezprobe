//! gezprobe — работник: манифест → подписка → xray → проверки → отчёты.
//!   gezprobe            бесконечный цикл (так его запускает сторож)
//!   gezprobe --once     один цикл и выход (отладка)
use anyhow::{anyhow, bail, Context, Result};
use gezprobe_common::{self as c, Config, Log};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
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
    /// Потолок длительности всех проверок цикла; не успевшие цели — outcome "skipped".
    #[serde(default = "d_budget")]
    cycle_budget_sec: u64,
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
fn d_budget() -> u64 {
    720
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

/// Решение по манифесту: (что использовать, сохранить ли полученный). Старее сохранённого — не принимается.
fn choose_manifest(cached: Option<Manifest>, fetched: Option<Manifest>) -> (Manifest, bool) {
    match (cached, fetched) {
        (Some(c), Some(f)) if f.seq < c.seq => (c, false),
        (_, Some(f)) => (f, true),
        (Some(c), None) => (c, false),
        (None, None) => (default_manifest(), false),
    }
}

fn refresh_manifest(cfg: &Config, log: &Log) -> Manifest {
    let path = c::home().join("manifest.json");
    let cached: Option<Manifest> = fs::read(&path).ok().and_then(|raw| c::open_envelope(&raw, "manifest").ok());
    let boot = c::load_bootstrap();
    let cached_urls = cached.as_ref().map(|m| m.manifest_urls.clone()).unwrap_or_default();
    let urls = c::merge_urls(&[&cached_urls, &boot.manifest_urls, &cfg.manifest_urls]);
    let cur = cached.as_ref().map(|m| m.seq).unwrap_or(0);
    let fetched = match c::fetch_first(&urls).and_then(|(u, raw)| Ok((u, c::open_envelope::<Manifest>(&raw, "manifest")?, raw))) {
        Ok((u, m, raw)) => {
            if m.seq > cur {
                log.line(&format!("манифест seq {} (было {cur}) с {u}", m.seq));
            } else if m.seq < cur {
                log.line(&format!("манифест с {u} старее сохранённого ({} < {cur}) — игнор", m.seq));
            }
            Some((m, raw))
        }
        Err(e) => {
            log.line(&format!("манифест не обновлён: {e:#}"));
            None
        }
    };
    let raw = fetched.as_ref().map(|(_, r)| r.clone());
    let (m, persist) = choose_manifest(cached, fetched.map(|(m, _)| m));
    if persist {
        if let Some(raw) = raw {
            let _ = c::write_atomic(&path, &raw);
        }
    }
    m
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

fn rename_tags(v: &mut Value, map: &HashMap<String, String>) {
    match v {
        Value::Object(o) => {
            for (k, val) in o.iter_mut() {
                if (k == "tag" || k == "dialerProxy") && val.is_string() {
                    if let Some(n) = map.get(val.as_str().unwrap_or_default()) {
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
        if m.skip_remarks.iter().any(|s| name.contains(s.as_str())) || cfg["routing"].get("balancers").is_some() {
            continue;
        }
        let mut obs: Vec<Value> = cfg["outbounds"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|o| !matches!(o["protocol"].as_str(), Some("freedom") | Some("blackhole") | Some("dns")))
            .collect();
        // у исходящего без tag — выдать свой, чтобы на него можно было сослаться
        for (j, o) in obs.iter_mut().enumerate() {
            if o.is_object() && !o["tag"].is_string() {
                o["tag"] = Value::String(format!("untagged-{j}"));
            }
        }
        let Some(main) = obs.iter().find(|o| o["tag"] == "proxy").or(obs.first()) else { continue };
        let main_old = main["tag"].as_str().unwrap_or_default().to_string();
        let proto = main["protocol"].as_str().unwrap_or("?").to_string();
        let s = &main["settings"];
        let ep = s["vnext"].get(0).or(s["servers"].get(0)).unwrap_or(s);
        let addr = ep["address"].as_str().unwrap_or("").to_string();
        let port = ep["port"].as_u64().unwrap_or(0) as u16;
        let net = main["streamSettings"]["network"].as_str().unwrap_or("tcp").to_string();
        let udp = matches!(net.as_str(), "hysteria" | "kcp" | "quic") || proto == "hysteria" || proto == "wireguard";
        let map: HashMap<String, String> = obs
            .iter()
            .filter_map(|o| o["tag"].as_str().map(|t| (t.to_string(), format!("h{i}-{t}"))))
            .collect();
        let Some(main_tag) = map.get(&main_old).cloned() else { continue };
        let mut obs2 = obs.clone();
        obs2.iter_mut().for_each(|o| rename_tags(o, &map));
        out.push(Target {
            name,
            proto: format!("{proto}/{net}"),
            tcp_entry: if udp || addr.is_empty() { None } else { Some((addr.clone(), port)) },
            entry: format!("{addr}:{port}"),
            outbounds: obs2,
            main_tag,
        });
    }
    out
}

// ---------------------------------------------------------------- xray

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
    // порты занимаем все сразу и держим до запуска — иначе два одинаковых или чужой процесс
    let listeners: Vec<TcpListener> = (0..targets.len()).map(|_| TcpListener::bind("127.0.0.1:0")).collect::<Result<_, _>>()?;
    let ports: Vec<u16> = listeners.iter().map(|l| l.local_addr().map(|a| a.port())).collect::<Result<_, _>>()?;
    let mut inbounds = vec![];
    let mut outbounds = vec![];
    let mut rules = vec![];
    for (i, (t, p)) in targets.iter().zip(&ports).enumerate() {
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
    c::kill_pidfile(&run.join("xray.pid"), "xray");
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
    drop(listeners);
    let child = cmd.spawn().with_context(|| format!("не запустился {}", xray_path().display()))?;
    let _ = fs::write(run.join("xray.pid"), child.id().to_string());
    let mut x = Xray { child };
    let t0 = Instant::now();
    for p in &ports {
        while TcpStream::connect(("127.0.0.1", *p)).is_err() {
            if let Ok(Some(st)) = x.child.try_wait() {
                bail!("xray завершился: {st} (см. log/xray.log)");
            }
            if t0.elapsed() > Duration::from_secs(15) {
                bail!("xray не открыл порты за 15 с");
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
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

/// Исходы, которые доказывают, что сеть и сама программа работают.
fn is_working(outcome: &str) -> bool {
    matches!(outcome, "ok" | "flaky" | "throttled" | "site_error")
}

fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let mut a: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    a.sort_by_key(|x| x.is_ipv6()); // IPv4 первым: у многих домашних сетей нет IPv6-маршрута
    if a.is_empty() {
        bail!("DNS: нет адреса");
    }
    Ok(a)
}

fn tcp_check(host: &str, port: u16) -> Result<u64> {
    let t = Instant::now();
    let mut last = anyhow!("нет адресов");
    for a in resolve(host, port)?.iter().take(3) {
        match TcpStream::connect_timeout(a, Duration::from_secs(5)) {
            Ok(_) => return Ok(t.elapsed().as_millis() as u64),
            Err(e) => last = anyhow!("{a}: {e}"),
        }
    }
    Err(last)
}

fn client_via(port: u16, timeout: u64) -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))?)
        .timeout(Duration::from_secs(timeout))
        .connect_timeout(Duration::from_secs(15))
        .user_agent("Mozilla/5.0")
        .build()?)
}

fn short(e: &dyn std::fmt::Display) -> String {
    format!("{e:#}").chars().take(300).collect()
}

struct Dl {
    ttfb: Option<u64>,
    bytes: u64,
    ms: u64,
    status: Option<u16>,
    err: String,
}

fn download(cl: &reqwest::blocking::Client, url: &str) -> Dl {
    let t = Instant::now();
    let mut resp = match cl.get(url).send() {
        Ok(r) => r,
        Err(e) => {
            return Dl { ttfb: None, bytes: 0, ms: t.elapsed().as_millis() as u64, status: None, err: short(&e.without_url()) }
        }
    };
    let ttfb = t.elapsed().as_millis() as u64;
    let status = resp.status().as_u16();
    if !resp.status().is_success() {
        return Dl { ttfb: Some(ttfb), bytes: 0, ms: ttfb, status: Some(status), err: format!("HTTP {status}") };
    }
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
    Dl { ttfb: Some(ttfb), bytes: total, ms: t.elapsed().as_millis() as u64, status: Some(status), err }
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
    let d = download(&cl, &ck.download_url);
    r.ttfb_ms = d.ttfb;
    r.bytes = d.bytes;
    r.dl_ms = Some(d.ms);
    r.kbps = if d.ms > 0 { d.bytes * 1000 / d.ms / 1024 } else { 0 };
    r.err = d.err;
    // туннель мёртв — серия ничего не добавит, а время цикла съест
    if d.bytes > 0 || d.status.is_some() {
        if let Ok(sc) = client_via(port, 10) {
            for _ in 0..ck.series {
                if sc.get(&ck.series_url).send().map(|x| x.status().as_u16() < 500).unwrap_or(false) {
                    r.series_ok += 1;
                }
            }
        }
    }
    r.outcome = if d.status.map(|s| !(200..300).contains(&s)).unwrap_or(false) {
        "site_error" // туннель работает, но тестовый сайт ответил ошибкой (429/403…)
    } else if d.bytes == 0 {
        "tunnel_fail"
    } else if d.bytes < ck.download_bytes * 95 / 100 || r.kbps < ck.min_kbps {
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
    let Some(addr) = resolve(&e.host, e.port).ok().and_then(|a| a.into_iter().next()) else {
        r.outcome = "error".into();
        return r;
    };
    let t = Instant::now();
    let res = reqwest::blocking::Client::builder()
        .no_proxy()
        .resolve(&e.sni, addr)
        .timeout(Duration::from_secs(ck.timeout_sec.min(20)))
        .danger_accept_invalid_certs(true)
        .user_agent("Mozilla/5.0")
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|cl| Ok(cl.get(format!("https://{}:{}/", e.sni, e.port)).send().map_err(|e| e.without_url())?));
    match res {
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

#[derive(PartialEq, Debug, Clone, Copy)]
enum Delivery {
    /// Хоть один отчёт принят.
    Delivered,
    /// Наш приёмник ни разу не ответил (нет сети, блокировка, Cloudflare 5xx) — версия не виновата.
    NetworkDown,
    /// Наш приёмник ответил 4xx — возможно, виновата версия.
    Rejected,
    /// Очередь пуста.
    Nothing,
}

fn classify(delivered: bool, rejected: bool, tried: bool) -> Delivery {
    match (delivered, rejected, tried) {
        (true, _, _) => Delivery::Delivered,
        (false, true, _) => Delivery::Rejected,
        (false, false, true) => Delivery::NetworkDown,
        _ => Delivery::Nothing,
    }
}

/// Можно ли считать версию здоровой по итогам цикла.
/// NetworkDown засчитывается, только если хоть одна проверка прошла — значит, сеть у самой программы работает.
fn marks_healthy(d: Delivery, any_working: bool) -> bool {
    match d {
        Delivery::Delivered => true,
        Delivery::NetworkDown => any_working,
        Delivery::Rejected | Delivery::Nothing => false,
    }
}

fn spool_dir() -> PathBuf {
    c::home().join("spool")
}

fn deliver(cfg: &Config, m: &Manifest, log: &Log) -> Delivery {
    let dir = spool_dir();
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .map(|d| d.flatten().map(|e| e.path()).filter(|p| p.extension().map(|x| x == "json").unwrap_or(false)).collect())
        .unwrap_or_default();
    files.sort();
    let boot = c::load_bootstrap();
    let urls = c::merge_urls(&[&m.report_urls, &boot.report_urls, &cfg.report_urls]);
    let http = c::http();
    let (mut delivered, mut rejected, mut tried) = (false, false, false);
    for f in files.into_iter().take(200) {
        let age = fs::metadata(&f).and_then(|x| x.modified()).ok().and_then(|t| t.elapsed().ok());
        if age.map(|a| a > Duration::from_secs(7 * 86400)).unwrap_or(false) {
            let _ = fs::remove_file(&f);
            continue;
        }
        let Ok(body) = fs::read(&f) else { continue };
        tried = true;
        let mut sent = false;
        let mut hub_refused = false;
        for u in &urls {
            match http.post(u).bearer_auth(&cfg.token).header("Content-Type", "application/json").body(body.clone()).send() {
                Ok(x) if x.status().is_success() => {
                    sent = true;
                    break;
                }
                Ok(x) => {
                    let ours = x.headers().contains_key(c::HUB_HEADER);
                    log.line(&format!("отчёт → {u}: HTTP {}{}", x.status(), if ours { "" } else { " (не приёмник)" }));
                    if ours && x.status().is_client_error() {
                        hub_refused = true;
                    }
                }
                Err(e) => log.line(&format!("отчёт → {u}: {}", short(&e.without_url()))),
            }
        }
        if sent {
            let _ = fs::remove_file(&f);
            delivered = true;
        } else if hub_refused {
            // приёмник отвергает именно этот файл — убрать с дороги, иначе встанет вся очередь
            rejected = true;
            let bad = dir.join("rejected");
            let _ = fs::create_dir_all(&bad);
            let _ = fs::rename(&f, bad.join(f.file_name().unwrap_or_default()));
        } else {
            break; // связи нет — остальное позже, порядок сохраняем
        }
    }
    classify(delivered, rejected, tried)
}

/// Пульс для сторожа: работник не завис (сторож перезапустит, если файл давно не обновлялся).
fn beat() {
    let run = c::home().join("run");
    let _ = fs::create_dir_all(&run);
    let _ = fs::write(run.join("heartbeat"), c::now().to_string());
}

/// Состояние сторожа (текущая/предыдущая/плохие версии) — в отчёт, чтобы видеть откаты.
fn guard_state() -> Value {
    fs::read(c::home().join("state.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
}

// ---------------------------------------------------------------- VPN на самом ПК

/// Признаки VPN-адаптера в имени/описании интерфейса, через который идёт маршрут в интернет.
const VPN_MARKS: &[&str] = &[
    "wintun", "tap-windows", "tap-", "wireguard", "tun", "vpn", "sing-box", "singbox", "xray", "v2ray", "happ", "hiddify",
    "amnezia", "outline", "openvpn", "clash", "mihomo", "nekobox", "nekoray", "karing", "throne", "tailscale", "zerotier",
    "warp", "cloudflare", "proton", "nord", "express", "surfshark", "kaspersky secure connection", "adguard",
];

#[derive(Serialize, Default, Debug)]
struct NetEnv {
    /// Маршрут в интернет идёт через VPN-адаптер.
    vpn: bool,
    iface: String,
    desc: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    err: String,
}

fn looks_like_vpn(iface: &str, desc: &str, linux_type: Option<u32>) -> bool {
    let hay = format!("{iface} {desc}").to_lowercase();
    // ARPHRD_NONE (65534): tun и wireguard в Linux
    linux_type == Some(65534) || VPN_MARKS.iter().any(|m| hay.contains(m))
}

#[cfg(not(windows))]
fn net_env() -> NetEnv {
    let out = Command::new("ip").args(["-j", "route", "get", "1.1.1.1"]).output();
    let dev = out
        .ok()
        .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .and_then(|v| v[0]["dev"].as_str().map(String::from))
        .unwrap_or_default();
    if dev.is_empty() {
        return NetEnv { err: "нет маршрута в интернет".into(), ..Default::default() };
    }
    let ty = fs::read_to_string(format!("/sys/class/net/{dev}/type")).ok().and_then(|s| s.trim().parse().ok());
    NetEnv { vpn: looks_like_vpn(&dev, "", ty), iface: dev, ..Default::default() }
}

#[cfg(windows)]
fn net_env() -> NetEnv {
    use std::os::windows::process::CommandExt;
    let ps = "$r = Find-NetRoute -RemoteIPAddress 1.1.1.1 -ErrorAction Stop | Where-Object InterfaceAlias | Select-Object -First 1; \
              $a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue; \
              [pscustomobject]@{iface=$r.InterfaceAlias; desc=$a.InterfaceDescription} | ConvertTo-Json -Compress";
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .creation_flags(0x0800_0000)
        .output();
    match out.ok().and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok()) {
        Some(v) => {
            let iface = v["iface"].as_str().unwrap_or_default().to_string();
            let desc = v["desc"].as_str().unwrap_or_default().to_string();
            NetEnv { vpn: looks_like_vpn(&iface, &desc, None), iface, desc, ..Default::default() }
        }
        None => NetEnv { err: "не удалось определить маршрут".into(), ..Default::default() },
    }
}

// ---------------------------------------------------------------- цикл

fn cycle(cfg: &Config, log: &Log) -> Result<Manifest> {
    beat();
    let m = refresh_manifest(cfg, log);
    let t0 = Instant::now();
    let sub_url = format!("{}/json", cfg.subscription_url.trim_end_matches('/'));
    let mut sub_err = String::new();
    let sub: Option<Value> = match c::http()
        .get(&sub_url)
        .send()
        .and_then(|r| r.error_for_status())
        .and_then(|r| r.json())
        .map_err(|e| e.without_url())
    {
        Ok(v) => Some(v),
        Err(e) => {
            sub_err = short(&e); // без URL: ссылка подписки — это учётные данные
            None
        }
    };
    let sub_ms = t0.elapsed().as_millis() as u64;
    let net = net_env();
    if net.vpn {
        log.line(&format!("на ПК включён VPN ({} {}) — проверки пропущены, они показали бы туннель, а не эту сеть", net.iface, net.desc));
    }
    let targets = if net.vpn { vec![] } else { sub.as_ref().map(|s| targets_from_sub(s, &m)).unwrap_or_default() };
    let budget = Duration::from_secs(m.checks.cycle_budget_sec);
    let mut results = vec![];
    if !targets.is_empty() {
        match start_xray(&targets) {
            Ok((_x, ports)) => {
                for (t, p) in targets.iter().zip(ports) {
                    beat();
                    let r = if t0.elapsed() > budget {
                        Res { name: t.name.clone(), kind: "xray".into(), proto: t.proto.clone(), entry: t.entry.clone(),
                              outcome: "skipped".into(), err: "не хватило времени цикла".into(), ..Default::default() }
                    } else {
                        check_target(t, p, &m.checks)
                    };
                    log.line(&format!("{} [{}] {} {} КБ/с серия {}/{} {}", r.name, r.proto, r.outcome, r.kbps,
                                      r.series_ok, r.series_n, r.err));
                    results.push(r);
                }
            }
            Err(e) => log.line(&format!("xray: {e:#}")),
        }
    }
    for e in m.extra.iter().filter(|_| !net.vpn) {
        beat();
        let r = check_extra(e, &m.checks);
        log.line(&format!("{} [tls] {} {}", r.name, r.outcome, r.err));
        results.push(r);
    }
    let any_working = results.iter().any(|r| is_working(&r.outcome)) || net.vpn;
    let report = json!({
        "probe_id": cfg.probe_id, "version": c::VERSION, "platform": c::platform(), "ts": c::now(),
        "manifest_seq": m.seq,
        "sub": {"ok": sub.is_some(), "ms": sub_ms, "err": sub_err, "hosts": targets.len()},
        "results": results, "net": net, "guard": guard_state(), "log_tail": log.tail(3000),
    });
    fs::create_dir_all(spool_dir())?;
    if let Err(e) = c::write_atomic(&spool_dir().join(format!("{}.json", c::now())), &serde_json::to_vec(&report)?) {
        log.line(&format!("очередь: не записать отчёт ({e:#})"));
    }
    let d = deliver(cfg, &m, log);
    if marks_healthy(d, any_working) {
        let _ = fs::write(c::home().join(format!("healthy-{}", c::VERSION)), c::now().to_string());
    } else {
        log.line(&format!("отметки «жива» нет: доставка {d:?}, рабочих проверок {any_working}"));
    }
    beat();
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
        // спим кусками, обновляя пульс: длинный interval не должен выглядеть как зависание
        let until = Instant::now() + Duration::from_secs(interval);
        while Instant::now() < until {
            beat();
            std::thread::sleep(Duration::from_secs(60).min(until.saturating_duration_since(Instant::now())));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn man(seq: u64) -> Manifest {
        serde_json::from_value(json!({"seq": seq})).unwrap()
    }

    #[test]
    fn manifest_anti_rollback() {
        let (m, p) = choose_manifest(Some(man(10)), Some(man(9)));
        assert_eq!((m.seq, p), (10, false));
        let (m, p) = choose_manifest(Some(man(10)), Some(man(10)));
        assert_eq!((m.seq, p), (10, true));
        let (m, p) = choose_manifest(Some(man(10)), Some(man(11)));
        assert_eq!((m.seq, p), (11, true));
        let (m, p) = choose_manifest(Some(man(10)), None);
        assert_eq!((m.seq, p), (10, false));
        let (m, p) = choose_manifest(None, None);
        assert_eq!((m.seq, m.interval_sec, m.skip_remarks.clone(), p), (0, 600, vec!["Авто".to_string()], false));
    }

    #[test]
    fn vpn_detection() {
        assert!(looks_like_vpn("Ethernet 3", "Wintun Userspace Tunnel", None));
        assert!(looks_like_vpn("Happ", "", None));
        assert!(looks_like_vpn("tun0", "", None));
        assert!(looks_like_vpn("wg-corp", "", Some(65534)));
        assert!(looks_like_vpn("Подключение по локальной сети", "TAP-Windows Adapter V9", None));
        assert!(!looks_like_vpn("Ethernet", "Realtek PCIe GbE Family Controller", None));
        assert!(!looks_like_vpn("Беспроводная сеть", "Intel(R) Wi-Fi 6 AX201 160MHz", None));
        assert!(!looks_like_vpn("enp3s0", "", Some(1)));
        assert!(!looks_like_vpn("wlan0", "", Some(1)));
    }

    #[test]
    fn delivery_and_health() {
        assert_eq!(classify(true, true, true), Delivery::Delivered);
        assert_eq!(classify(false, true, true), Delivery::Rejected);
        assert_eq!(classify(false, false, true), Delivery::NetworkDown);
        assert_eq!(classify(false, false, false), Delivery::Nothing);
        assert!(marks_healthy(Delivery::Delivered, false));
        assert!(marks_healthy(Delivery::NetworkDown, true));
        assert!(!marks_healthy(Delivery::NetworkDown, false)); // сломанная сеть у самой сборки
        assert!(!marks_healthy(Delivery::Rejected, true));
        assert!(!marks_healthy(Delivery::Nothing, true));
    }

    #[test]
    fn subscription_parsing_is_robust() {
        let sub = json!([
            {"remarks": "⚡ Авто", "routing": {"balancers": []}, "outbounds": [{"tag": "proxy", "protocol": "vless"}]},
            {"remarks": "ok", "outbounds": [
                {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "a.example", "port": 443}]},
                 "streamSettings": {"network": "xhttp", "sockopt": {"dialerProxy": "chain"}}},
                {"tag": "chain", "protocol": "vless"},
                {"tag": "direct", "protocol": "freedom"}]},
            {"remarks": "hy", "outbounds": [{"tag": "proxy", "protocol": "hysteria",
                 "settings": {"address": "b.example", "port": 24000}, "streamSettings": {"network": "hysteria"}}]},
            {"remarks": "без tag", "outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": "c", "port": 1}]}}]},
            {"remarks": "пусто", "outbounds": []},
            "мусор"
        ]);
        let t = targets_from_sub(&sub, &default_manifest());
        let names: Vec<&str> = t.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, vec!["ok", "hy", "без tag"]);
        assert_eq!(t[0].main_tag, "h1-proxy");
        assert_eq!(t[0].outbounds[0]["streamSettings"]["sockopt"]["dialerProxy"], "h1-chain");
        assert_eq!(t[0].tcp_entry, Some(("a.example".to_string(), 443)));
        assert_eq!(t[1].tcp_entry, None); // UDP
        assert_eq!(t[2].main_tag, "h3-untagged-0");
    }
}
