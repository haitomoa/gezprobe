//! gezprobe-guard — сторож. Держит работника запущенным, обновляет его по подписанному release.json, откатывает.
//!   gezprobe-guard run         цикл в консоли (Linux: так запускает systemd)
//!   gezprobe-guard check       одна проверка обновлений и выход
//!   gezprobe-guard install     (Windows) зарегистрировать службу с автозапуском и перезапуском
//!   gezprobe-guard uninstall   (Windows) удалить службу
//!   gezprobe-guard service     (Windows) точка входа службы — вызывает SCM
use anyhow::{bail, Context, Result};
use gezprobe_common::{self as c, Log, Release};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Сколько ждать отметки «жива» от новой версии, прежде чем откатить (GEZPROBE_HEALTH_DEADLINE — для тестов).
fn health_deadline() -> u64 {
    std::env::var("GEZPROBE_HEALTH_DEADLINE").ok().and_then(|s| s.parse().ok()).unwrap_or(20 * 60)
}
/// Как часто проверять обновления (GEZPROBE_UPDATE_EVERY — для тестов).
fn update_every() -> Duration {
    Duration::from_secs(std::env::var("GEZPROBE_UPDATE_EVERY").ok().and_then(|s| s.parse().ok()).unwrap_or(3600))
}

#[derive(Default, Serialize, Deserialize, Debug)]
struct State {
    current: Option<String>,
    previous: Option<String>,
    /// Версия, ждущая подтверждения, и когда её включили.
    pending: Option<(String, u64)>,
    #[serde(default)]
    bad: Vec<String>,
}

fn state_path() -> PathBuf {
    c::home().join("state.json")
}
fn load_state() -> State {
    let mut s: State = fs::read(state_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    if s.current.is_none() {
        // первая установка: берём старшую версию из versions/
        let mut vs: Vec<String> = fs::read_dir(c::home().join("versions"))
            .map(|d| d.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| !n.ends_with(".tmp")).collect())
            .unwrap_or_default();
        vs.sort_by(|a, b| if c::ver_gt(a, b) { std::cmp::Ordering::Greater } else { std::cmp::Ordering::Less });
        s.current = vs.pop();
    }
    s
}
fn save_state(s: &State) {
    let _ = c::write_atomic(&state_path(), &serde_json::to_vec_pretty(s).unwrap());
}

fn worker_exe(ver: &str) -> PathBuf {
    c::home().join("versions").join(ver).join(c::exe("gezprobe"))
}

struct Guard {
    log: Log,
    state: State,
    child: Option<Child>,
    backoff: u64,
    next_start: Instant,
    last_update: Option<Instant>,
    started: Instant,
}

impl Guard {
    fn new() -> Guard {
        Guard { log: Log::new("guard"), state: load_state(), child: None, backoff: 10, next_start: Instant::now(),
                last_update: None, started: Instant::now() }
    }

    fn stop_worker(&mut self) {
        if let Some(mut ch) = self.child.take() {
            let _ = ch.kill();
            let _ = ch.wait();
        }
    }

    fn ensure_worker(&mut self) {
        if let Some(ch) = self.child.as_mut() {
            match ch.try_wait() {
                Ok(None) => return,
                Ok(Some(st)) => {
                    if self.started.elapsed() > Duration::from_secs(3600) {
                        self.backoff = 10; // долго жил — это не цикл падений
                    }
                    self.log.line(&format!("работник вышел: {st}; перезапуск через {} с", self.backoff));
                    self.child = None;
                    self.next_start = Instant::now() + Duration::from_secs(self.backoff);
                    self.backoff = (self.backoff * 2).min(600);
                    return;
                }
                Err(_) => self.child = None,
            }
        }
        if Instant::now() < self.next_start {
            return;
        }
        let Some(ver) = self.state.current.clone() else {
            return; // ставить нечего — ждём обновления
        };
        let exe = worker_exe(&ver);
        let mut cmd = Command::new(&exe);
        cmd.current_dir(exe.parent().unwrap());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        match cmd.spawn() {
            Ok(ch) => {
                self.log.line(&format!("запущен работник {ver} (pid {})", ch.id()));
                self.child = Some(ch);
                self.started = Instant::now();
            }
            Err(e) => {
                self.log.line(&format!("не запускается {}: {e}", exe.display()));
                self.next_start = Instant::now() + Duration::from_secs(self.backoff);
                self.backoff = (self.backoff * 2).min(600);
            }
        }
    }

    /// Новая версия прислала «жива» — фиксируем; не прислала за отведённое время — откат.
    fn watch_pending(&mut self) {
        let Some((ver, since)) = self.state.pending.clone() else { return };
        if c::home().join(format!("healthy-{ver}")).exists() {
            self.log.line(&format!("версия {ver} подтвердилась"));
            self.state.pending = None;
            save_state(&self.state);
            return;
        }
        if c::now().saturating_sub(since) > health_deadline() {
            let prev = self.state.previous.clone();
            self.log.line(&format!("версия {ver} не отметилась за {} мин — откат на {:?}", health_deadline() / 60, prev));
            self.state.bad.push(ver);
            self.state.current = prev;
            self.state.previous = None;
            self.state.pending = None;
            save_state(&self.state);
            self.prune();
            self.stop_worker();
            self.backoff = 10;
            self.next_start = Instant::now();
        }
    }

    fn update_urls(&self) -> Vec<String> {
        let cfg_urls = c::Config::load().map(|c| c.update_urls).unwrap_or_default();
        let boot: c::Bootstrap = fs::read(c::home().join("bootstrap.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        // адреса из манифеста (если работник его уже получил)
        let man_urls: Vec<String> = fs::read(c::home().join("manifest.json"))
            .ok()
            .and_then(|raw| c::open_envelope::<serde_json::Value>(&raw).ok())
            .and_then(|m| serde_json::from_value(m["update_urls"].clone()).ok())
            .unwrap_or_default();
        c::merge_urls(&[&man_urls, &boot.update_urls, &cfg_urls])
    }

    fn check_update(&mut self) -> Result<()> {
        let urls = self.update_urls();
        let (url, raw) = c::fetch_first(&urls)?;
        let rel: Release = c::open_envelope(&raw).with_context(|| format!("release.json с {url}"))?;
        let _ = c::write_atomic(&c::home().join("bootstrap.json"), &serde_json::to_vec(&rel.bootstrap)?);
        if let Some(mg) = &rel.min_guard {
            if c::ver_gt(mg, c::VERSION) {
                self.log.line(&format!("релиз {} требует сторожа ≥ {mg}, у нас {} — нужна переустановка", rel.version, c::VERSION));
                return Ok(());
            }
        }
        let cur = self.state.current.clone().unwrap_or_else(|| "0.0.0".into());
        if !c::ver_gt(&rel.version, &cur) || self.state.bad.contains(&rel.version) || self.state.pending.is_some() {
            return Ok(());
        }
        let files = rel.files.get(c::platform()).context("в релизе нет нашей платформы")?;
        let base = &url[..url.rfind('/').map(|i| i + 1).unwrap_or(0)];
        let dir = c::home().join("versions").join(&rel.version);
        let tmp = c::home().join("versions").join(format!("{}.tmp", rel.version));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;
        let http = c::http();
        for f in files {
            let body = http.get(format!("{base}{}", f.name)).send()?.error_for_status()?.bytes()?;
            let p = tmp.join(&f.name);
            fs::write(&p, &body)?;
            let sum = c::sha256_file(&p)?;
            if sum != f.sha256 || body.len() as u64 != f.size {
                bail!("{}: sha256/размер не сошлись — релиз отклонён", f.name);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755))?;
            }
        }
        let _ = fs::remove_dir_all(&dir);
        fs::rename(&tmp, &dir)?;
        self.log.line(&format!("обновление {cur} → {} (с {url})", rel.version));
        self.state.previous = self.state.current.clone();
        self.state.current = Some(rel.version.clone());
        self.state.pending = Some((rel.version, c::now()));
        save_state(&self.state);
        self.stop_worker();
        self.backoff = 10;
        self.next_start = Instant::now();
        self.prune();
        Ok(())
    }

    /// Хранить только текущую и предыдущую версии.
    fn prune(&self) {
        let keep = [self.state.current.clone(), self.state.previous.clone()];
        if let Ok(d) = fs::read_dir(c::home().join("versions")) {
            for e in d.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if !keep.iter().flatten().any(|k| *k == n) {
                    let _ = fs::remove_dir_all(e.path());
                }
            }
        }
    }

    fn tick(&mut self) {
        self.watch_pending();
        if self.last_update.map(|t| t.elapsed() >= update_every()).unwrap_or(true) {
            self.last_update = Some(Instant::now());
            if let Err(e) = self.check_update() {
                self.log.line(&format!("обновление: {e:#}"));
            }
        }
        self.ensure_worker();
    }

    fn run(&mut self, stop: Arc<AtomicBool>) {
        self.log.line(&format!("сторож {} старт, работник {:?}", c::VERSION, self.state.current));
        while !stop.load(Ordering::SeqCst) {
            self.tick();
            for _ in 0..30 {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        self.stop_worker();
        self.log.line("сторож остановлен");
    }
}

fn main() -> Result<()> {
    let cmd = std::env::args().nth(1).unwrap_or_else(|| "run".into());
    match cmd.as_str() {
        "run" => {
            let stop = Arc::new(AtomicBool::new(false));
            Guard::new().run(stop);
        }
        "check" => {
            let mut g = Guard::new();
            g.check_update()?;
            println!("{:?}", g.state);
        }
        "--version" => println!("{}", c::VERSION),
        #[cfg(windows)]
        "service" => win::run_service()?,
        #[cfg(windows)]
        "install" => win::install()?,
        #[cfg(windows)]
        "uninstall" => win::uninstall()?,
        _ => bail!("команды: run | check | --version | (Windows) install | uninstall | service"),
    }
    Ok(())
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::OsString;
    use windows_service::service::*;
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    const NAME: &str = "gezprobe";

    define_windows_service!(ffi_service_main, service_main);

    pub fn run_service() -> Result<()> {
        service_dispatcher::start(NAME, ffi_service_main)?;
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let handler = move |ev| match ev {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                s2.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let Ok(h) = service_control_handler::register(NAME, handler) else { return };
        let status = |st: ServiceState| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: st,
            controls_accepted: if st == ServiceState::Running { ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN } else { ServiceControlAccept::empty() },
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        };
        let _ = h.set_service_status(status(ServiceState::Running));
        Guard::new().run(stop);
        let _ = h.set_service_status(status(ServiceState::Stopped));
    }

    pub fn install() -> Result<()> {
        let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
        let exe = std::env::current_exe()?;
        let info = ServiceInfo {
            name: NAME.into(),
            display_name: "gezprobe — проверка доступности VPN".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe,
            launch_arguments: vec!["service".into()],
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        let svc = m.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)?;
        let _ = svc.set_description("Раз в несколько минут проверяет, работают ли VPN-входы из этой сети, и отправляет результат владельцу.");
        let actions = ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(30) },
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(60) },
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(300) },
            ]),
        };
        svc.update_failure_actions(actions)?;
        svc.start::<&str>(&[])?;
        println!("служба {NAME} установлена и запущена");
        Ok(())
    }

    pub fn uninstall() -> Result<()> {
        let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let svc = m.open_service(NAME, ServiceAccess::STOP | ServiceAccess::DELETE)?;
        let _ = svc.stop();
        svc.delete()?;
        println!("служба {NAME} удалена");
        Ok(())
    }
}
