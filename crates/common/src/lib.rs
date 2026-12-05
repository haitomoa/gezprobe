//! Общее для сторожа и работника: пути, конфиг, подписи, документы, сеть, лог.
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Публичный ключ владельца (ed25519). Подменить можно только новой сборкой — конфиг его не переопределяет.
pub const PUBKEY_B64: &str = "+yOWin2P4DMphAP2C5kPzl3wLDbninu4g9rTLrlq9fk=";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Заголовок, которым отвечает только наш приёмник (отличить его 4xx от ошибок Cloudflare/сети).
pub const HUB_HEADER: &str = "x-gezprobe-hub";

pub fn platform() -> &'static str {
    if cfg!(windows) {
        "x86_64-windows"
    } else {
        "x86_64-linux"
    }
}

pub fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Каталог данных: GEZPROBE_HOME, иначе C:\ProgramData\gezprobe или /var/lib/gezprobe.
pub fn home() -> PathBuf {
    if let Ok(h) = std::env::var("GEZPROBE_HOME") {
        return PathBuf::from(h);
    }
    if cfg!(windows) {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        PathBuf::from(base).join("gezprobe")
    } else {
        PathBuf::from("/var/lib/gezprobe")
    }
}

// ---------------------------------------------------------------- конфиг установки

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub probe_id: String,
    /// Секрет пробы для приёмника отчётов (Authorization: Bearer).
    pub token: String,
    /// Сервисная ссылка подписки (без /json). В логи и отчёты не попадает.
    pub subscription_url: String,
    /// Стартовые адреса — пока не пришёл первый манифест.
    #[serde(default)]
    pub manifest_urls: Vec<String>,
    #[serde(default)]
    pub report_urls: Vec<String>,
    #[serde(default)]
    pub update_urls: Vec<String>,
}

impl Config {
    pub fn load() -> Result<Config> {
        let p = home().join("config.toml");
        let s = fs::read_to_string(&p).with_context(|| format!("нет {}", p.display()))?;
        Ok(toml::from_str(s.trim_start_matches('\u{feff}'))?)
    }
}

// ---------------------------------------------------------------- подписанные документы

#[derive(Deserialize, Serialize)]
pub struct Envelope {
    pub payload: String,
    pub sig: String,
}

/// Проверить конверт ключом `pubkey_b64`, сверить тип документа и вернуть payload.
pub fn open_envelope_with<T: DeserializeOwned>(raw: &[u8], pubkey_b64: &str, kind: &str) -> Result<T> {
    let env: Envelope = serde_json::from_slice(raw).context("конверт не JSON")?;
    let payload = B64.decode(env.payload.trim()).context("payload не base64")?;
    let sig = B64.decode(env.sig.trim()).context("sig не base64")?;
    let key: [u8; 32] = B64.decode(pubkey_b64)?.try_into().map_err(|_| anyhow!("длина ключа"))?;
    let vk = VerifyingKey::from_bytes(&key)?;
    let sig = Signature::from_slice(&sig).map_err(|_| anyhow!("ПОДПИСЬ НЕВЕРНА"))?;
    vk.verify(&payload, &sig).map_err(|_| anyhow!("ПОДПИСЬ НЕВЕРНА"))?;
    let v: serde_json::Value = serde_json::from_slice(&payload).context("payload не JSON")?;
    // тип документа: релиз нельзя подсунуть вместо манифеста и наоборот (старые документы без type — принимаются)
    if let Some(t) = v.get("type").and_then(|t| t.as_str()) {
        if t != kind {
            bail!("документ типа {t}, ожидался {kind}");
        }
    }
    Ok(serde_json::from_value(v).context("payload: поля")?)
}

pub fn open_envelope<T: DeserializeOwned>(raw: &[u8], kind: &str) -> Result<T> {
    open_envelope_with(raw, PUBKEY_B64, kind)
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Bootstrap {
    #[serde(default)]
    pub manifest_urls: Vec<String>,
    #[serde(default)]
    pub report_urls: Vec<String>,
    #[serde(default)]
    pub update_urls: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReleaseFile {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Release {
    pub version: String,
    /// Минимальная версия сторожа; если наш старее — работника не трогаем, просто сообщаем.
    #[serde(default)]
    pub min_guard: Option<String>,
    /// Файлы работника по платформам: "x86_64-linux" → [gezprobe, xray].
    pub files: BTreeMap<String, Vec<ReleaseFile>>,
    /// Сторож по платформам — для установщиков (сам сторож себя не обновляет).
    #[serde(default)]
    pub guard: BTreeMap<String, ReleaseFile>,
    #[serde(default)]
    pub bootstrap: Bootstrap,
}

/// Имена файлов работника, которые сторож вообще согласен класть на диск.
pub const WORKER_FILES: &[&str] = &["gezprobe", "gezprobe.exe", "xray", "xray.exe"];

pub fn valid_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()))
}

impl Release {
    /// Проверка содержимого после подписи: версия и имена файлов не должны уводить за пределы каталога.
    pub fn validate(&self) -> Result<()> {
        if !valid_version(&self.version) {
            bail!("недопустимая версия {:?}", self.version);
        }
        for files in self.files.values() {
            for f in files {
                if !WORKER_FILES.contains(&f.name.as_str()) {
                    bail!("недопустимое имя файла {:?}", f.name);
                }
                if f.sha256.len() != 64 || !f.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!("кривой sha256 у {}", f.name);
                }
            }
        }
        Ok(())
    }
}

fn ver_key(s: &str) -> Vec<u64> {
    s.split('.').map(|x| x.parse::<u64>().unwrap_or(0)).collect()
}

/// a > b для версий "a.b.c".
pub fn ver_gt(a: &str, b: &str) -> bool {
    ver_key(a) > ver_key(b)
}

pub fn ver_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    ver_key(a).cmp(&ver_key(b))
}

pub fn sha256_file(p: &Path) -> Result<String> {
    let mut f = fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Файл совпадает с описанием релиза (размер и sha256).
pub fn verify_file(p: &Path, f: &ReleaseFile) -> Result<()> {
    let len = fs::metadata(p).with_context(|| format!("нет {}", p.display()))?.len();
    if len != f.size {
        bail!("{}: размер {len}, ожидался {}", f.name, f.size);
    }
    let sum = sha256_file(p)?;
    if !sum.eq_ignore_ascii_case(&f.sha256) {
        bail!("{}: sha256 не сошёлся", f.name);
    }
    Ok(())
}

// ---------------------------------------------------------------- сеть

pub fn http() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .user_agent(format!("gezprobe/{VERSION}"))
        .no_proxy() // системный прокси (v2rayN «системный прокси») исказил бы проверки
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(10))
        .build()
        .expect("http client")
}

/// Скачать файл потоком в `dest` с ограничением размера (большие файлы на медленных линиях: общий таймаут 30 мин).
pub fn download_to(url: &str, dest: &Path, max: u64) -> Result<()> {
    let c = reqwest::blocking::Client::builder()
        .user_agent(format!("gezprobe/{VERSION}"))
        .no_proxy()
        .timeout(Duration::from_secs(1800))
        .connect_timeout(Duration::from_secs(15))
        .build()?;
    let mut r = c.get(url).send().map_err(|e| e.without_url())?.error_for_status().map_err(|e| e.without_url())?;
    let mut f = fs::File::create(dest)?;
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max {
            bail!("файл больше заявленного");
        }
        f.write_all(&buf[..n])?;
    }
    f.sync_all()?;
    Ok(())
}

/// GET по списку адресов, первый удачный. Возвращает (адрес, тело).
pub fn fetch_first(urls: &[String]) -> Result<(String, Vec<u8>)> {
    let c = http();
    let mut errs = vec![];
    for u in urls {
        match c.get(u).send().and_then(|r| r.error_for_status()).and_then(|r| r.bytes()) {
            Ok(b) => return Ok((u.clone(), b.to_vec())),
            Err(e) => errs.push(format!("{u}: {}", e.without_url())),
        }
    }
    if urls.is_empty() {
        bail!("нет адресов")
    }
    bail!("все адреса недоступны: {}", errs.join("; "))
}

/// Списки без повторов, порядок сохраняется (первые — приоритетнее).
pub fn merge_urls(lists: &[&[String]]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for l in lists {
        for u in l.iter() {
            if !u.is_empty() && !out.contains(u) {
                out.push(u.clone());
            }
        }
    }
    out
}

pub fn load_bootstrap() -> Bootstrap {
    fs::read(home().join("bootstrap.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

// ---------------------------------------------------------------- процессы

/// PID принадлежит процессу с этим именем файла (xray, gezprobe)? PID из файла мог достаться чужому после перезагрузки.
pub fn pid_is(pid: u32, image: &str) -> bool {
    #[cfg(not(windows))]
    {
        fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.file_name().map(|n| n == image).unwrap_or(false))
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_lowercase().starts_with(&format!("\"{}\"", exe(image))))
            .unwrap_or(false)
    }
}

/// Добить процесс из pid-файла, если это действительно `image`; файл удаляется в любом случае.
pub fn kill_pidfile(pidf: &Path, image: &str) {
    if let Some(pid) = fs::read_to_string(pidf).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
        if pid_is(pid, image) {
            #[cfg(windows)]
            let _ = std::process::Command::new("taskkill").args(["/F", "/PID", &pid.to_string()]).output();
            #[cfg(not(windows))]
            let _ = std::process::Command::new("kill").args(["-9", &pid.to_string()]).output();
        }
    }
    let _ = fs::remove_file(pidf);
}

// ---------------------------------------------------------------- лог

/// Простой лог в файл с ротацией по размеру (1 МБ, одна старая копия). Хвост уходит в отчёт.
pub struct Log {
    path: PathBuf,
}

impl Log {
    pub fn new(name: &str) -> Log {
        let dir = home().join("log");
        let _ = fs::create_dir_all(&dir);
        Log { path: dir.join(format!("{name}.log")) }
    }
    pub fn line(&self, msg: &str) {
        let line = format!("{} {}\n", now(), msg);
        eprint!("{line}");
        if fs::metadata(&self.path).map(|m| m.len() > 1_000_000).unwrap_or(false) {
            let _ = fs::rename(&self.path, self.path.with_extension("log.1"));
        }
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = f.write_all(line.as_bytes());
        }
    }
    pub fn tail(&self, bytes: usize) -> String {
        let s = fs::read(&self.path).unwrap_or_default();
        let start = s.len().saturating_sub(bytes);
        String::from_utf8_lossy(&s[start..]).into_owned()
    }
}

/// Атомарная запись: временный файл рядом (скрытое имя, не *.json), fsync, rename, fsync каталога.
pub fn write_atomic(p: &Path, data: &[u8]) -> Result<()> {
    let dir = p.parent().unwrap_or(Path::new("."));
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("f");
    let tmp = dir.join(format!(".{name}.part"));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, p)?;
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn sign(k: &SigningKey, payload: &[u8]) -> Vec<u8> {
        serde_json::json!({"payload": B64.encode(payload), "sig": B64.encode(k.sign(payload).to_bytes())})
            .to_string()
            .into_bytes()
    }
    fn key() -> (SigningKey, String) {
        let k = SigningKey::from_bytes(&[7u8; 32]);
        let p = B64.encode(k.verifying_key().to_bytes());
        (k, p)
    }

    #[test]
    fn versions() {
        assert!(ver_gt("0.1.10", "0.1.9"));
        assert!(!ver_gt("0.1.0", "0.1.0"));
        assert!(ver_gt("1.0.0", "0.9.9"));
        assert!(valid_version("0.1.2") && !valid_version("../x") && !valid_version("1.2") && !valid_version("1.2.a"));
    }

    #[test]
    fn good_signature_accepted() {
        let (k, p) = key();
        let v: serde_json::Value = open_envelope_with(&sign(&k, br#"{"seq":5}"#), &p, "manifest").unwrap();
        assert_eq!(v["seq"], 5);
    }

    #[test]
    fn tampered_payload_rejected() {
        let (k, p) = key();
        let mut env: serde_json::Value = serde_json::from_slice(&sign(&k, br#"{"seq":5}"#)).unwrap();
        env["payload"] = B64.encode(br#"{"seq":6}"#).into();
        let e = open_envelope_with::<serde_json::Value>(env.to_string().as_bytes(), &p, "manifest").unwrap_err();
        assert!(e.to_string().contains("ПОДПИСЬ НЕВЕРНА"), "{e}");
    }

    #[test]
    fn other_key_rejected() {
        let (_, p) = key();
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert!(open_envelope_with::<serde_json::Value>(&sign(&other, b"{}"), &p, "manifest").is_err());
    }

    #[test]
    fn wrong_type_rejected() {
        let (k, p) = key();
        let raw = sign(&k, br#"{"type":"release","seq":1}"#);
        assert!(open_envelope_with::<serde_json::Value>(&raw, &p, "manifest").is_err());
        assert!(open_envelope_with::<serde_json::Value>(&raw, &p, "release").is_ok());
    }

    /// Конверт, подписанный tools/gpsign-совместимым Python-кодом (cryptography) тем же тестовым ключом [7;32]:
    /// фиксирует совместимость форматов Python ↔ Rust.
    #[test]
    fn python_signed_fixture() {
        let (_, p) = key();
        assert_eq!(p, "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=");
        let raw = br#"{"payload": "eyJ0eXBlIjogIm1hbmlmZXN0IiwgInNlcSI6IDUsICJub3RlIjogItGE0LjQutGB0YLRg9GA0LAifQ==", "sig": "GZYPMyEUxcIpk9IOES1Ovm+Eiu2fI5D3v4v2ytfpmBptt+nVCNnArUilL7s+H+lsjv+ekCXsjib2SmqQ3TAvBw=="}"#;
        let v: serde_json::Value = open_envelope_with(raw, &p, "manifest").unwrap();
        assert_eq!(v["seq"], 5);
    }

    #[test]
    fn production_key_parses() {
        let k: [u8; 32] = B64.decode(PUBKEY_B64).unwrap().try_into().unwrap();
        VerifyingKey::from_bytes(&k).unwrap();
    }

    #[test]
    fn release_validation() {
        let mk = |ver: &str, name: &str| Release {
            version: ver.into(),
            min_guard: None,
            files: [("x86_64-linux".to_string(), vec![ReleaseFile { name: name.into(), sha256: "a".repeat(64), size: 1 }])]
                .into(),
            guard: Default::default(),
            bootstrap: Default::default(),
        };
        assert!(mk("0.1.0", "xray").validate().is_ok());
        assert!(mk("0.1.0", "../../evil").validate().is_err());
        assert!(mk("0.1.0", r"C:\Windows\x.exe").validate().is_err());
        assert!(mk("../0.1.0", "xray").validate().is_err());
    }

    #[test]
    fn verify_file_checks_size_and_hash() {
        let d = std::env::temp_dir().join(format!("gpt-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let p = d.join("f");
        fs::write(&p, b"hello").unwrap();
        let good = ReleaseFile { name: "f".into(), sha256: hex::encode(Sha256::digest(b"hello")), size: 5 };
        assert!(verify_file(&p, &good).is_ok());
        assert!(verify_file(&p, &ReleaseFile { size: 6, ..good.clone() }).is_err());
        fs::write(&p, b"hellO").unwrap();
        assert!(verify_file(&p, &good).is_err());
        let _ = fs::remove_dir_all(&d);
    }
}
