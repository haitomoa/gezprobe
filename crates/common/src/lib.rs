//! Общее для сторожа и работника: пути, конфиг, подписи, документы, лог.
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Публичный ключ владельца (ed25519). Подменить можно только новой сборкой — конфиг его не переопределяет.
pub const PUBKEY_B64: &str = "+yOWin2P4DMphAP2C5kPzl3wLDbninu4g9rTLrlq9fk=";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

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
    /// Сервисная ссылка подписки (без /json).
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
        Ok(toml::from_str(&s)?)
    }
}

// ---------------------------------------------------------------- подписанные документы

#[derive(Deserialize, Serialize)]
pub struct Envelope {
    pub payload: String,
    pub sig: String,
}

/// Проверить конверт и вернуть разобранный payload.
pub fn open_envelope<T: DeserializeOwned>(raw: &[u8]) -> Result<T> {
    let env: Envelope = serde_json::from_slice(raw).context("конверт не JSON")?;
    let payload = B64.decode(env.payload.trim())?;
    let sig = B64.decode(env.sig.trim())?;
    let key: [u8; 32] = B64.decode(PUBKEY_B64)?.try_into().map_err(|_| anyhow!("ключ"))?;
    let vk = VerifyingKey::from_bytes(&key)?;
    let sig = Signature::from_slice(&sig)?;
    vk.verify(&payload, &sig).map_err(|_| anyhow!("ПОДПИСЬ НЕВЕРНА"))?;
    Ok(serde_json::from_slice(&payload).context("payload")?)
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
    /// Файлы по платформам: "x86_64-linux" → [gezprobe, xray].
    pub files: std::collections::BTreeMap<String, Vec<ReleaseFile>>,
    #[serde(default)]
    pub bootstrap: Bootstrap,
}

/// Сравнение версий "a.b.c".
pub fn ver_gt(a: &str, b: &str) -> bool {
    let p = |s: &str| s.split('.').map(|x| x.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    p(a) > p(b)
}

pub fn sha256_file(p: &Path) -> Result<String> {
    Ok(hex::encode(Sha256::digest(fs::read(p)?)))
}

// ---------------------------------------------------------------- сеть

pub fn http() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .user_agent(format!("gezprobe/{VERSION}"))
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(10))
        .build()
        .expect("http client")
}

/// GET по списку адресов, первый удачный. Возвращает (адрес, тело).
pub fn fetch_first(urls: &[String]) -> Result<(String, Vec<u8>)> {
    let c = http();
    let mut errs = vec![];
    for u in urls {
        match c.get(u).send().and_then(|r| r.error_for_status()).and_then(|r| r.bytes()) {
            Ok(b) => return Ok((u.clone(), b.to_vec())),
            Err(e) => errs.push(format!("{u}: {e}")),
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

/// Атомарная запись файла.
pub fn write_atomic(p: &Path, data: &[u8]) -> Result<()> {
    let tmp = p.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, p)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions() {
        assert!(ver_gt("0.1.10", "0.1.9"));
        assert!(!ver_gt("0.1.0", "0.1.0"));
        assert!(ver_gt("1.0.0", "0.9.9"));
    }
    #[test]
    fn bad_signature_rejected() {
        let env = serde_json::json!({"payload": B64.encode(b"{}"), "sig": B64.encode([0u8; 64])});
        let r: Result<serde_json::Value> = open_envelope(env.to_string().as_bytes());
        assert!(r.is_err());
    }
}
