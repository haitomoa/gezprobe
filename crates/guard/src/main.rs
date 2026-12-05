//! gezprobe-guard — сторож. Держит работника запущенным, обновляет его по подписанному release.json, откатывает.
//!   gezprobe-guard run         цикл в консоли (Linux: так запускает systemd)
//!   gezprobe-guard check       одна проверка обновлений и выход
//!   gezprobe-guard install     (Windows) зарегистрировать службу (автозапуск, перезапуск); запуск — установщик
//!   gezprobe-guard uninstall   (Windows) удалить службу (ждёт остановки)
//!   gezprobe-guard service     (Windows) точка входа службы — вызывает SCM
use anyhow::{anyhow, bail, Context, Result};
use gezprobe_common::{self as c, Log, Release, ReleaseFile};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Сколько секунд РАБОТЫ работника ждать отметки «жива», прежде чем откатить.
/// Считается время, пока работник запущен (сон/выключение ПК не в счёт). GEZPROBE_HEALTH_DEADLINE — для тестов.
fn health_deadline() -> u64 {
    std::env::var("GEZPROBE_HEALTH_DEADLINE").ok().and_then(|s| s.parse().ok()).unwrap_or(45 * 60)
}
/// Как часто проверять обновления (GEZPROBE_UPDATE_EVERY — для тестов).
fn update_every() -> Duration {
    Duration::from_secs(std::env::var("GEZPROBE_UPDATE_EVERY").ok().and_then(|s| s.parse().ok()).unwrap_or(3600))
}
/// Работник без пульса дольше этого — завис, перезапускаем.
const HEARTBEAT_STALE: Duration = Duration::from_secs(20 * 60);
/// Плохая версия не ставится повторно столько секунд (потом — ещё попытка).
const BAD_FOR: u64 = 7 * 86400;
/// Пока нет рабочей версии — пробовать скачать так часто.
const RETRY_EMPTY: Duration = Duration::from_secs(60);

#[derive(Default, Serialize, Deserialize, Debug, Clone)]
struct State {
    current: Option<String>,
    previous: Option<String>,
    /// Версия, ждущая подтверждения.
    #[serde(default)]
    pending_ver: Option<String>,
    /// Сколько секунд работник этой версии уже проработал без отметки.
    #[serde(default)]
    pending_run: u64,
    /// Плохие версии → до какого времени (unix) их не ставить.
    #[serde(default)]
    bad_until: BTreeMap<String, u64>,
    /// Версия релиза, из которого записан bootstrap.json (старый релиз с зеркала его не перезапишет).
    #[serde(default)]
    bootstrap_ver: Option<String>,
}

impl State {
    fn is_bad(&self, v: &str) -> bool {
        self.bad_until.get(v).map(|&t| t > c::now()).unwrap_or(false)
    }
}

fn state_path() -> PathBuf {
    c::home().join("state.json")
}
fn versions_dir() -> PathBuf {
    c::home().join("versions")
}
fn version_dir(ver: &str) -> PathBuf {
    versions_dir().join(ver)
}
fn worker_exe(ver: &str) -> PathBuf {
    version_dir(ver).join(c::exe("gezprobe"))
}
/// Опись файлов версии из подписанного релиза — сверяется перед каждым запуском.
fn files_list(ver: &str) -> PathBuf {
    version_dir(ver).join("files.json")
}

/// Версия на диске целая: есть опись, все файлы совпадают с ней по размеру и sha256.
fn verify_version(ver: &str) -> Result<()> {
    if !c::valid_version(ver) {
        bail!("кривое имя версии");
    }
    let files: Vec<ReleaseFile> = serde_json::from_slice(&fs::read(files_list(ver)).context("нет описи")?)?;
    if !files.iter().any(|f| f.name == c::exe("gezprobe")) {
        bail!("в описи нет работника");
    }
    for f in &files {
        c::verify_file(&version_dir(ver).join(&f.name), f)?;
    }
    Ok(())
}

fn load_state() -> State {
    let raw = fs::read(state_path()).ok();
    let mut s: State = raw.as_deref().and_then(|b| serde_json::from_slice(b).ok()).unwrap_or_else(|| {
        // state.json потерян или битый — из резервной копии
        fs::read(state_path().with_extension("json.bak")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    });
    if s.current.is_none() {
        // состояния нет: старшая ЦЕЛАЯ версия из versions/
        let mut vs: Vec<String> = fs::read_dir(versions_dir())
            .map(|d| d.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| verify_version(n).is_ok()).collect())
            .unwrap_or_default();
        vs.sort_by(|a, b| c::ver_cmp(a, b));
        s.current = vs.pop();
    }
    s
}

fn save_state(s: &State) {
    let data = serde_json::to_vec_pretty(s).unwrap_or_default();
    let _ = c::write_atomic(&state_path(), &data);
    let _ = c::write_atomic(&state_path().with_extension("json.bak"), &data);
}

/// Чисто логика: что делать с ожидающей версией. Отдельно — чтобы покрыть тестами.
#[derive(Debug, PartialEq)]
enum PendingVerdict {
    None,
    Confirmed,
    Wait,
    /// Откат на предыдущую.
    Rollback,
    /// Первая установка — откатывать некуда: оставляем, но перестаём ждать (новая версия заменит).
    GiveUp,
}

fn pending_verdict(s: &State, healthy: bool, deadline: u64) -> PendingVerdict {
    if s.pending_ver.is_none() {
        return PendingVerdict::None;
    }
    if healthy {
        return PendingVerdict::Confirmed;
    }
    if s.pending_run <= deadline {
        return PendingVerdict::Wait;
    }
    match &s.previous {
        Some(p) if verify_version(p).is_ok() => PendingVerdict::Rollback,
        _ => PendingVerdict::GiveUp,
    }
}

/// Применить вердикт к состоянию.
fn apply_verdict(s: &mut State, v: &PendingVerdict) {
    match v {
        PendingVerdict::Confirmed | PendingVerdict::GiveUp => {
            s.pending_ver = None;
            s.pending_run = 0;
        }
        PendingVerdict::Rollback => {
            if let Some(bad) = s.pending_ver.take() {
                s.bad_until.insert(bad, c::now() + BAD_FOR);
            }
            s.current = s.previous.take();
            s.pending_run = 0;
        }
        PendingVerdict::None | PendingVerdict::Wait => {}
    }
    let now = c::now();
    s.bad_until.retain(|_, t| *t > now);
}

/// Единственный экземпляр сторожа: файл-замок держится открытым всё время работы.
fn take_lock() -> Result<fs::File> {
    let run = c::home().join("run");
    fs::create_dir_all(&run)?;
    let f = fs::OpenOptions::new().create(true).truncate(false).write(true).open(run.join("guard.lock"))?;
    f.try_lock().map_err(|_| anyhow!("сторож уже запущен"))?;
    Ok(f)
}

/// Опросить ВСЕ источники и взять старшую версию с верной подписью: устаревший или заблокированный источник
/// (например, GitHub недоступен или отстаёт от зеркала) не мешает обновлению.
fn newest_release(urls: &[String]) -> Result<(String, Release)> {
    let http = c::http();
    let mut best: Option<(String, Release)> = None;
    let mut errs = vec![];
    for u in urls {
        let got = http
            .get(u)
            .send()
            .and_then(|r| r.error_for_status())
            .and_then(|r| r.bytes())
            .map_err(|e| anyhow!("{}", e.without_url()))
            .and_then(|raw| c::open_envelope::<Release>(&raw, "release"))
            .and_then(|r| r.validate().map(|_| r));
        match got {
            Ok(r) => {
                if best.as_ref().map(|(_, b)| c::ver_gt(&r.version, &b.version)).unwrap_or(true) {
                    best = Some((u.clone(), r));
                }
            }
            Err(e) => errs.push(format!("{u}: {e:#}")),
        }
    }
    best.ok_or_else(|| anyhow!("ни один источник обновлений не ответил: {}", errs.join("; ")))
}

struct Guard {
    log: Log,
    state: State,
    child: Option<Child>,
    backoff: u64,
    next_start: Instant,
    next_update: Instant,
    started: Instant,
    last_tick: Instant,
    /// Последнее увиденное содержимое пульса и когда оно поменялось.
    beat: (String, Instant),
}

impl Guard {
    fn new() -> Guard {
        let now = Instant::now();
        Guard { log: Log::new("guard"), state: load_state(), child: None, backoff: 10, next_start: now,
                next_update: now, started: now, last_tick: now, beat: (String::new(), now) }
    }

    fn run_dir(&self) -> PathBuf {
        c::home().join("run")
    }

    fn stop_worker(&mut self) {
        if let Some(mut ch) = self.child.take() {
            let _ = ch.kill();
            let _ = ch.wait();
        }
        let _ = fs::remove_file(self.run_dir().join("worker.pid"));
        // xray работника — тоже (иначе останется висеть после остановки/удаления службы)
        c::kill_pidfile(&self.run_dir().join("xray.pid"), "xray");
    }

    fn schedule_restart(&mut self) {
        self.next_start = Instant::now() + Duration::from_secs(self.backoff);
        self.backoff = (self.backoff * 2).min(600);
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
                    c::kill_pidfile(&self.run_dir().join("xray.pid"), "xray");
                    self.schedule_restart();
                    return;
                }
                Err(_) => self.child = None,
            }
        }
        if Instant::now() < self.next_start {
            return;
        }
        let Some(ver) = self.state.current.clone() else {
            return; // ставить нечего — ждём обновления (повтор раз в минуту)
        };
        if let Err(e) = verify_version(&ver) {
            // подменили/удалили (антивирус, руками) — не запускаем; переустановка придёт с проверкой обновлений
            self.log.line(&format!("версия {ver} повреждена ({e:#}) — не запускаю"));
            self.handle_broken_current(&ver);
            return;
        }
        let exe = worker_exe(&ver);
        let mut cmd = Command::new(&exe);
        cmd.current_dir(version_dir(&ver));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        match cmd.spawn() {
            Ok(ch) => {
                self.log.line(&format!("запущен работник {ver} (pid {})", ch.id()));
                let _ = fs::write(self.run_dir().join("worker.pid"), ch.id().to_string());
                self.child = Some(ch);
                self.started = Instant::now();
                self.beat = (String::new(), Instant::now());
            }
            Err(e) => {
                self.log.line(&format!("не запускается {}: {e}", exe.display()));
                self.handle_broken_current(&ver);
            }
        }
    }

    /// Текущая версия не запускается: откат на целую предыдущую, иначе — ждать переустановки.
    fn handle_broken_current(&mut self, ver: &str) {
        if let Some(p) = self.state.previous.clone().filter(|p| verify_version(p).is_ok()) {
            self.log.line(&format!("откат на {p}"));
            self.state.current = Some(p);
            self.state.previous = None;
            self.state.pending_ver = None;
            self.state.pending_run = 0;
            save_state(&self.state);
            self.next_start = Instant::now();
        } else {
            let _ = ver;
            self.next_update = Instant::now(); // переустановить ту же версию
            self.schedule_restart();
        }
    }

    /// Пульс работника: если не меняется дольше HEARTBEAT_STALE, работник завис.
    fn watch_heartbeat(&mut self, tick_gap: Duration) {
        if self.child.is_none() {
            return;
        }
        let cur = fs::read_to_string(self.run_dir().join("heartbeat")).unwrap_or_default();
        if cur != self.beat.0 || tick_gap > Duration::from_secs(120) {
            // свежий пульс — или сторож сам «спал» (сон ПК): отсчёт заново
            self.beat = (cur, Instant::now());
            return;
        }
        if self.beat.1.elapsed() > HEARTBEAT_STALE {
            self.log.line("работник не подаёт признаков жизни — перезапуск");
            self.stop_worker();
            self.next_start = Instant::now();
        }
    }

    /// Учесть время работы новой версии и решить: ждать, подтвердить, откатить.
    fn watch_pending(&mut self, tick_gap: Duration) {
        let Some(ver) = self.state.pending_ver.clone() else { return };
        if self.child.is_some() {
            // не больше 60 с за такт: после сна ПК Instant может «прыгнуть»
            self.state.pending_run += tick_gap.as_secs().min(60);
        }
        let healthy = c::home().join(format!("healthy-{ver}")).exists();
        let v = pending_verdict(&self.state, healthy, health_deadline());
        match v {
            PendingVerdict::None | PendingVerdict::Wait => {}
            PendingVerdict::Confirmed => self.log.line(&format!("версия {ver} подтвердилась")),
            PendingVerdict::GiveUp => {
                self.log.line(&format!("версия {ver} не отметилась, но откатывать некуда — оставляю"))
            }
            PendingVerdict::Rollback => self.log.line(&format!(
                "версия {ver} не отметилась за {} мин работы — откат на {:?}",
                health_deadline() / 60,
                self.state.previous
            )),
        }
        let changed = !matches!(v, PendingVerdict::Wait | PendingVerdict::None);
        apply_verdict(&mut self.state, &v);
        if changed || self.state.pending_ver.is_some() {
            save_state(&self.state);
        }
        if v == PendingVerdict::Rollback {
            self.prune();
            self.stop_worker();
            self.backoff = 10;
            self.next_start = Instant::now();
        }
    }

    fn update_urls(&self) -> Vec<String> {
        let cfg_urls = c::Config::load().map(|c| c.update_urls).unwrap_or_default();
        let boot = c::load_bootstrap();
        let man_urls: Vec<String> = fs::read(c::home().join("manifest.json"))
            .ok()
            .and_then(|raw| c::open_envelope::<serde_json::Value>(&raw, "manifest").ok())
            .and_then(|m| serde_json::from_value(m["update_urls"].clone()).ok())
            .unwrap_or_default();
        c::merge_urls(&[&man_urls, &boot.update_urls, &cfg_urls])
    }

    /// Нужно ли ставить этот релиз.
    fn wants(&self, rel: &Release) -> bool {
        if self.state.is_bad(&rel.version) {
            return false;
        }
        match &self.state.current {
            None => true,
            // та же версия — только если на диске она испорчена (переустановка)
            Some(cur) if cur == &rel.version => verify_version(cur).is_err(),
            Some(cur) => {
                // во время ожидания подтверждения новые версии не ставим — кроме первой установки
                c::ver_gt(&rel.version, cur) && (self.state.pending_ver.is_none() || self.state.previous.is_none())
            }
        }
    }

    fn check_update(&mut self) -> Result<()> {
        let urls = self.update_urls();
        let (url, rel) = newest_release(&urls)?;
        if self.state.bootstrap_ver.as_deref().map(|b| !c::ver_gt(b, &rel.version)).unwrap_or(true) {
            let _ = c::write_atomic(&c::home().join("bootstrap.json"), &serde_json::to_vec(&rel.bootstrap)?);
            self.state.bootstrap_ver = Some(rel.version.clone());
        }
        if let Some(mg) = &rel.min_guard {
            if c::ver_gt(mg, c::VERSION) {
                self.log.line(&format!("релиз {} требует сторожа ≥ {mg}, у нас {} — нужна переустановка", rel.version, c::VERSION));
                return Ok(());
            }
        }
        if !self.wants(&rel) {
            save_state(&self.state);
            return Ok(());
        }
        let files = rel.files.get(c::platform()).context("в релизе нет нашей платформы")?;
        // базы для файлов: сначала откуда пришёл release.json, потом остальные зеркала (подпись покрывает sha256)
        let mut bases: Vec<String> = vec![url.clone()];
        bases.extend(urls.iter().filter(|u| **u != url).cloned());
        let bases: Vec<String> = bases.iter().map(|u| u[..u.rfind('/').map(|i| i + 1).unwrap_or(0)].to_string()).collect();
        let tmp = versions_dir().join(format!(".{}.part", rel.version));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;
        for f in files {
            let p = tmp.join(&f.name);
            let mut last = anyhow!("нет зеркал");
            let mut ok = false;
            for b in &bases {
                match c::download_to(&format!("{b}{}", f.name), &p, f.size).and_then(|_| c::verify_file(&p, f)) {
                    Ok(()) => {
                        ok = true;
                        break;
                    }
                    Err(e) => last = e,
                }
            }
            if !ok {
                return Err(last.context(format!("{}: не скачался ни с одного зеркала", f.name)));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755))?;
            }
        }
        c::write_atomic(&tmp.join("files.json"), &serde_json::to_vec(files)?)?;
        let dir = version_dir(&rel.version);
        if self.state.current.as_deref() == Some(&rel.version) {
            self.stop_worker(); // переустановка текущей: exe мог быть занят
        }
        let _ = fs::remove_dir_all(&dir);
        // Windows: свежий exe может держать антивирус — несколько попыток
        let mut moved = fs::rename(&tmp, &dir);
        for _ in 0..5 {
            if moved.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_secs(3));
            moved = fs::rename(&tmp, &dir);
        }
        moved.context("не переименовать каталог версии")?;
        let cur = self.state.current.clone();
        self.log.line(&format!("установлена {} (было {:?}) с {url}", rel.version, cur));
        if cur.as_deref() != Some(&rel.version) {
            // previous — только целая версия; если ставим поверх неподтверждённой первой — откатываться некуда
            self.state.previous = cur.filter(|v| self.state.pending_ver.as_deref() != Some(v.as_str()) && verify_version(v).is_ok());
            self.state.current = Some(rel.version.clone());
            self.state.pending_ver = Some(rel.version.clone());
            self.state.pending_run = 0;
        }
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
        if let Ok(d) = fs::read_dir(versions_dir()) {
            for e in d.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if !keep.iter().flatten().any(|k| *k == n) {
                    let _ = fs::remove_dir_all(e.path());
                }
            }
        }
    }

    fn tick(&mut self) {
        let gap = self.last_tick.elapsed();
        self.last_tick = Instant::now();
        self.watch_pending(gap);
        self.watch_heartbeat(gap);
        if Instant::now() >= self.next_update {
            let healthy_now = self.state.current.as_deref().map(|v| verify_version(v).is_ok()).unwrap_or(false);
            if let Err(e) = self.check_update() {
                self.log.line(&format!("обновление: {e:#}"));
            }
            let healthy_now = healthy_now || self.state.current.as_deref().map(|v| verify_version(v).is_ok()).unwrap_or(false);
            self.next_update = Instant::now() + if healthy_now { update_every() } else { RETRY_EMPTY };
        }
        self.ensure_worker();
    }

    fn run(&mut self, stop: Arc<AtomicBool>) {
        let _lock = match take_lock() {
            Ok(l) => l,
            Err(e) => {
                self.log.line(&format!("{e:#}"));
                return;
            }
        };
        // работник и xray от прошлого сторожа (упал, перезапущен SCM/systemd) — добить, чтобы не было двух
        c::kill_pidfile(&self.run_dir().join("worker.pid"), "gezprobe");
        c::kill_pidfile(&self.run_dir().join("xray.pid"), "xray");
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
            controls_accepted: if st == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(20),
            process_id: None,
        };
        let _ = h.set_service_status(status(ServiceState::Running));
        Guard::new().run(stop);
        let _ = h.set_service_status(status(ServiceState::Stopped));
    }

    /// Служба под виртуальной учёткой NT SERVICE\gezprobe: права только на свой каталог (их выдаёт установщик),
    /// не SYSTEM — взлом канала обновлений не даёт полного контроля над чужим ПК.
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
            account_name: Some(format!(r"NT SERVICE\{NAME}").into()),
            account_password: None,
        };
        // START нужен не для запуска: без него Windows не даёт задать перезапуск при сбое (SC_ACTION_RESTART) — ошибка 5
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
        // запускает установщик — после того, как выдаст учётке службы права на каталог данных
        println!("служба {NAME} установлена");
        Ok(())
    }

    /// Остановить и удалить службу, дождавшись, пока процесс действительно завершится.
    pub fn uninstall() -> Result<()> {
        let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let svc = match m.open_service(NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS) {
            Ok(s) => s,
            Err(_) => {
                println!("службы {NAME} нет");
                return Ok(());
            }
        };
        let _ = svc.stop();
        for _ in 0..60 {
            match svc.query_status() {
                Ok(st) if st.current_state != ServiceState::Stopped => std::thread::sleep(Duration::from_millis(500)),
                _ => break,
            }
        }
        svc.delete()?;
        drop(svc);
        // работник и xray, если служба умерла не по-хорошему
        let run = c::home().join("run");
        c::kill_pidfile(&run.join("worker.pid"), "gezprobe");
        c::kill_pidfile(&run.join("xray.pid"), "xray");
        println!("служба {NAME} удалена");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(cur: &str, prev: Option<&str>, pending: bool, run: u64) -> State {
        State {
            current: Some(cur.into()),
            previous: prev.map(Into::into),
            pending_ver: pending.then(|| cur.to_string()),
            pending_run: run,
            ..Default::default()
        }
    }

    #[test]
    fn first_install_never_rolls_back_to_nothing() {
        let s = st("0.2.0", None, true, 10_000);
        let v = pending_verdict(&s, false, 100);
        assert_eq!(v, PendingVerdict::GiveUp);
        let mut s2 = s.clone();
        apply_verdict(&mut s2, &v);
        assert_eq!(s2.current.as_deref(), Some("0.2.0"));
        assert!(s2.pending_ver.is_none() && s2.bad_until.is_empty());
    }

    #[test]
    fn healthy_confirms_and_waits_before_deadline() {
        assert_eq!(pending_verdict(&st("0.2.0", Some("0.1.0"), true, 10), true, 100), PendingVerdict::Confirmed);
        assert_eq!(pending_verdict(&st("0.2.0", Some("0.1.0"), true, 50), false, 100), PendingVerdict::Wait);
        assert_eq!(pending_verdict(&st("0.2.0", None, false, 0), false, 100), PendingVerdict::None);
    }

    #[test]
    fn rollback_marks_bad_with_expiry() {
        let mut s = st("0.2.0", Some("0.1.0"), true, 500);
        apply_verdict(&mut s, &PendingVerdict::Rollback);
        assert_eq!(s.current.as_deref(), Some("0.1.0"));
        assert!(s.previous.is_none() && s.pending_ver.is_none());
        assert!(s.is_bad("0.2.0"));
        s.bad_until.insert("0.2.0".into(), c::now() - 1);
        assert!(!s.is_bad("0.2.0"));
        apply_verdict(&mut s, &PendingVerdict::None);
        assert!(s.bad_until.is_empty()); // просроченные вычищаются
    }

    #[test]
    fn old_state_json_still_loads() {
        // формат 0.1.0: pending как кортеж, bad как список — не должен ронять разбор
        let old = r#"{"current":"0.1.0","previous":null,"pending":["0.1.0",1764900000],"bad":["0.0.9"]}"#;
        let s: State = serde_json::from_str(old).unwrap();
        assert_eq!(s.current.as_deref(), Some("0.1.0"));
        assert!(s.pending_ver.is_none());
    }
}
