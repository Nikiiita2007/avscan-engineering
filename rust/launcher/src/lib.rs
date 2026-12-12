//! AVScan launcher core: finds the package, prepares the data folder, the token and the orchestrator
//! config, and starts the orchestrator. The console launcher (`main.rs`) and the native window of the
//! application use the same code.
//!
//! Expected layout next to the launcher (`.exe` suffix on Windows):
//!   bin/orchestrator, bin/log-hunter, bin/vuln-scanner
//!   manifests/log_hunter.json, manifests/vuln_scanner.json
//! Optional C++ modules, started only when both of their files are present:
//!   bin/avscan-module, bin/proc-scanner, manifests/antivirus.json, manifests/proc_scanner.json
//!
//! State (token, generated config, log) lives in the data folder, never next to the
//! executable. The token is never put on a command line or into a URL: the orchestrator gets
//! it from the environment.

use std::collections::hash_map::RandomState;
use std::env;
use std::fs::{self, File};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_PORT: u16 = 8787;
const PORT_TRIES: u16 = 20;
const MIN_TOKEN_LEN: usize = 16;
const START_TIMEOUT: Duration = Duration::from_secs(20);
const EXE: &str = if cfg!(windows) { ".exe" } else { "" };

pub const USAGE: &str = "usage: avscan-launcher [options]
  --root DIR       folder the modules may scan (repeatable; default: AVScan-Scan in your profile)
  --av-root DIR    extra folder that only the antivirus may scan (repeatable; for a full scan)
  --port N         HTTP port (default: the first free port from 8787)
  --data-dir DIR   token, generated config and log (default: %APPDATA%\\AVScan)
  --app-dir DIR    folder with bin and manifests (default: next to the launcher)
  --no-browser     do not open the web panel
  --no-clipboard   do not copy the token to the clipboard
  --check          verify the package and the settings, then exit
  --help           show this text";

/// A module of the package. `config` is the module config; `@ROOTS@` stands for the scan folders.
/// A `wide` module also gets the folders of `--av-root`.
struct ModuleSpec {
    id: &'static str,
    binary: &'static str,
    config: &'static str,
    optional: bool,
    wide: bool,
}

static MODULES: [ModuleSpec; 8] = [
    ModuleSpec {
        id: "log_hunter",
        binary: "log-hunter",
        config: r#"{ "paths": [], "command_roots": [@ROOTS@], "state_dir": @STATE@ }"#,
        optional: false,
        wide: false,
    },
    ModuleSpec {
        id: "vuln_scanner",
        binary: "vuln-scanner",
        config: r#"{ "command_roots": [@ROOTS@], "state_dir": @STATE@ }"#,
        optional: false,
        wide: false,
    },
    ModuleSpec {
        id: "antivirus",
        binary: "avscan-module",
        config: r#"{ "command_roots": [@ROOTS@], "state_dir": @STATE@ }"#,
        optional: true,
        wide: true,
    },
    ModuleSpec {
        id: "proc_scanner",
        binary: "proc-scanner",
        config: r#"{ "state_dir": @STATE@ }"#,
        optional: true,
        wide: false,
    },
    ModuleSpec {
        id: "integrity_monitor",
        binary: "integrity-monitor",
        config: r#"{ "state_dir": @STATE@, "command_roots": [@ROOTS@] }"#,
        optional: true,
        wide: false,
    },
    ModuleSpec {
        id: "backup_verifier",
        binary: "backup-verifier",
        config: r#"{ "state_dir": @STATE@, "command_roots": [@ROOTS@] }"#,
        optional: true,
        wide: false,
    },
    ModuleSpec {
        id: "net_analyzer",
        binary: "net-analyzer",
        config: r#"{ "state_dir": @STATE@ }"#,
        optional: true,
        wide: false,
    },
    ModuleSpec {
        id: "windows_event_adapter",
        binary: "windows-event-adapter",
        config: r#"{ "state_dir": @STATE@ }"#,
        optional: true,
        wide: false,
    },
];

/// Command line settings.
#[derive(Debug, Default, PartialEq)]
pub struct Options {
    pub app_dir: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub port: Option<u16>,
    pub roots: Vec<PathBuf>,
    pub av_roots: Vec<PathBuf>,
    pub no_browser: bool,
    pub no_clipboard: bool,
    pub check: bool,
    pub help: bool,
}

fn take_value(iter: &mut std::slice::Iter<'_, String>, name: &str) -> Result<String, String> {
    iter.next()
        .cloned()
        .ok_or_else(|| format!("{name} needs a value"))
}

fn parse_port(text: &str) -> Result<u16, String> {
    match text.parse::<u16>() {
        Ok(port) if port >= 1024 => Ok(port),
        _ => Err(format!(
            "bad port '{text}': use a number from 1024 to 65535"
        )),
    }
}

/// Parses the arguments after the program name.
pub fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--app-dir" => options.app_dir = Some(PathBuf::from(take_value(&mut iter, arg)?)),
            "--data-dir" => options.data_dir = Some(PathBuf::from(take_value(&mut iter, arg)?)),
            "--root" => options
                .roots
                .push(PathBuf::from(take_value(&mut iter, arg)?)),
            "--av-root" => options
                .av_roots
                .push(PathBuf::from(take_value(&mut iter, arg)?)),
            "--port" => options.port = Some(parse_port(&take_value(&mut iter, arg)?)?),
            "--no-browser" => options.no_browser = true,
            "--no-clipboard" => options.no_clipboard = true,
            "--check" => options.check = true,
            "--help" | "-h" => options.help = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(options)
}

/// The files of one module inside the package.
struct ModuleFiles {
    spec: &'static ModuleSpec,
    binary: PathBuf,
    manifest: PathBuf,
}

impl ModuleFiles {
    fn present(&self) -> bool {
        self.binary.is_file() && self.manifest.is_file()
    }
}

/// Files the launcher needs next to itself.
struct Layout {
    orchestrator: PathBuf,
    modules: Vec<ModuleFiles>,
}

impl Layout {
    fn new(app_dir: &Path) -> Self {
        let bin = app_dir.join("bin");
        let manifests = app_dir.join("manifests");
        let modules = MODULES
            .iter()
            .map(|spec| ModuleFiles {
                spec,
                binary: bin.join(format!("{}{EXE}", spec.binary)),
                manifest: manifests.join(format!("{}.json", spec.id)),
            })
            .collect();
        Self {
            orchestrator: bin.join(format!("orchestrator{EXE}")),
            modules,
        }
    }

    /// Files that must exist: the orchestrator and every required module.
    fn missing(&self) -> Vec<&Path> {
        let mut all = vec![&self.orchestrator];
        for module in self.modules.iter().filter(|m| !m.spec.optional) {
            all.push(&module.binary);
            all.push(&module.manifest);
        }
        all.into_iter()
            .filter(|path| !path.is_file())
            .map(PathBuf::as_path)
            .collect()
    }

    /// Modules to start: the required ones, and the optional ones that are in the package.
    fn active(&self) -> Vec<&ModuleFiles> {
        self.modules
            .iter()
            .filter(|m| !m.spec.optional || m.present())
            .collect()
    }

    /// Optional modules that are not in the package.
    fn skipped(&self) -> Vec<&'static str> {
        self.modules
            .iter()
            .filter(|m| m.spec.optional && !m.present())
            .map(|m| m.spec.id)
            .collect()
    }
}

fn find_app_dir(options: &Options) -> Result<PathBuf, String> {
    if let Some(dir) = &options.app_dir {
        return Ok(dir.clone());
    }
    let exe = env::current_exe().map_err(|e| format!("cannot find the launcher path: {e}"))?;
    let parent = exe.parent().ok_or("the launcher has no parent folder")?;
    Ok(parent.to_path_buf())
}

fn find_data_dir(options: &Options) -> Result<PathBuf, String> {
    if let Some(dir) = &options.data_dir {
        return Ok(dir.clone());
    }
    if let Some(dir) = env::var_os("AVSCAN_DATA_DIR") {
        return Ok(PathBuf::from(dir));
    }
    if let Some(dir) = env::var_os("APPDATA") {
        return Ok(PathBuf::from(dir).join("AVScan"));
    }
    if let Some(dir) = env::var_os("HOME") {
        return Ok(PathBuf::from(dir).join(".avscan"));
    }
    Err("cannot find a data folder: use --data-dir".to_string())
}

fn default_root() -> Option<PathBuf> {
    let home = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"))?;
    Some(PathBuf::from(home).join("AVScan-Scan"))
}

/// Folders the modules may read: `--root` values, `AVSCAN_ROOTS`, else a folder in the profile.
fn scan_roots(options: &Options) -> Result<Vec<PathBuf>, String> {
    let mut roots = options.roots.clone();
    if let Some(list) = env::var_os("AVSCAN_ROOTS") {
        roots.extend(env::split_paths(&list).filter(|path| !path.as_os_str().is_empty()));
    }
    if roots.is_empty() {
        let root =
            default_root().ok_or_else(|| "cannot find the user folder: use --root".to_string())?;
        fs::create_dir_all(&root).map_err(|e| format!("cannot create {}: {e}", root.display()))?;
        roots.push(root);
    }
    for root in &roots {
        if !root.is_dir() {
            return Err(format!(
                "the scan folder does not exist: {}",
                root.display()
            ));
        }
    }
    Ok(roots)
}

/// The extra folders of `--av-root` must exist.
fn check_av_roots(roots: &[PathBuf]) -> Result<(), String> {
    for root in roots {
        if !root.is_dir() {
            return Err(format!(
                "the antivirus folder does not exist: {}",
                root.display()
            ));
        }
    }
    Ok(())
}

fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0)
}

/// Random hex text. `RandomState` is seeded from the operating system, so no crate is needed.
fn random_hex(bytes: usize) -> String {
    let mut out = String::new();
    let mut counter = 0u64;
    while out.len() < bytes * 2 {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(counter);
        hasher.write_u128(nanos());
        out.push_str(&format!("{:016x}", hasher.finish()));
        counter += 1;
    }
    out.truncate(bytes * 2);
    out
}

fn valid_token(token: &str) -> bool {
    let chars_ok = token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    token.len() >= MIN_TOKEN_LEN && chars_ok
}

fn load_or_create_token(dir: &Path) -> Result<String, String> {
    let path = dir.join("token");
    if let Ok(text) = fs::read_to_string(&path) {
        let token = text.trim().to_string();
        if valid_token(&token) {
            return Ok(token);
        }
    }
    let token = random_hex(24);
    fs::write(&path, format!("{token}\n"))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(token)
}

fn port_is_free(port: u16) -> bool {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
}

fn pick_port(preferred: Option<u16>) -> Result<u16, String> {
    if let Some(port) = preferred {
        if port_is_free(port) {
            return Ok(port);
        }
        return Err(format!("port {port} is busy"));
    }
    let last = DEFAULT_PORT + PORT_TRIES - 1;
    (DEFAULT_PORT..=last)
        .find(|port| port_is_free(*port))
        .ok_or_else(|| format!("no free port between {DEFAULT_PORT} and {last}"))
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A path as a JSON string with forward slashes (valid on Windows, no escaping needed).
fn json_path(path: &Path) -> String {
    json_string(&path.to_string_lossy().replace('\\', "/"))
}

fn join_paths(paths: &[PathBuf]) -> String {
    let items: Vec<String> = paths.iter().map(PathBuf::as_path).map(json_path).collect();
    items.join(", ")
}

fn module_config(files: &ModuleFiles, roots_json: &str, data: &Path) -> String {
    let state = data.join("modules").join(files.spec.id);
    let config = match files.spec.config.split_once("@STATE@") {
        Some((before, after)) => format!(
            "{}{}{}",
            before.replace("@ROOTS@", roots_json),
            json_string(&state.to_string_lossy()),
            after.replace("@ROOTS@", roots_json)
        ),
        None => files.spec.config.replace("@ROOTS@", roots_json),
    };
    format!(
        "    {{\n      \"manifest\": {},\n      \"binary\": {},\n      \"config\": {}\n    }}",
        json_path(&files.manifest),
        json_path(&files.binary),
        config
    )
}

fn build_config(
    layout: &Layout,
    port: u16,
    roots: &[PathBuf],
    av_roots: &[PathBuf],
    data: &Path,
) -> String {
    let roots_json = join_paths(roots);
    let all_roots: Vec<PathBuf> = roots.iter().chain(av_roots).cloned().collect();
    let wide_json = join_paths(&all_roots);
    let modules: Vec<String> = layout
        .active()
        .into_iter()
        .map(|files| {
            let list = if files.spec.wide {
                &wide_json
            } else {
                &roots_json
            };
            module_config(files, list, data)
        })
        .collect();
    format!(
        "{{\n  \"listen\": \"127.0.0.1:{port}\",\n  \"modules\": [\n{}\n  ]\n}}\n",
        modules.join(",\n")
    )
}

fn is_health_reply(reply: &str) -> bool {
    let status = reply.split_whitespace().nth(1);
    status == Some("200") && reply.contains("\"status\":\"ok\"")
}

/// True if something on `port` answers `GET /health` like the orchestrator does.
fn health_ok(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));
    let request = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    if stream.write_all(request).is_err() {
        return false;
    }
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    is_health_reply(&reply)
}

/// Everything the launcher found out and decided before it starts the orchestrator.
#[derive(Debug, Clone, PartialEq)]
pub struct Info {
    pub app_dir: PathBuf,
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub log_path: PathBuf,
    pub port: u16,
    pub token: String,
    pub roots: Vec<PathBuf>,
    pub av_roots: Vec<PathBuf>,
    pub modules: Vec<&'static str>,
    pub skipped: Vec<&'static str>,
}

/// An orchestrator that already answers on the default port.
#[derive(Debug, Clone, PartialEq)]
pub struct Running {
    pub port: u16,
    pub token: String,
    pub data_dir: PathBuf,
}

/// The result of `prepare`.
pub enum Prepared {
    /// Another orchestrator already runs: use it instead of starting a new one.
    AlreadyRunning(Running),
    /// The package is complete and the config is written; `Plan::start` runs the orchestrator.
    Ready(Box<Plan>),
}

/// A prepared start of the orchestrator.
pub struct Plan {
    info: Info,
    layout: Layout,
}

impl Plan {
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// Starts the orchestrator and waits until it answers `GET /health`.
    pub fn start(self) -> Result<Session, String> {
        let info = self.info;
        let mut child = spawn_orchestrator(&self.layout, &info)?;
        if let Err(text) = wait_ready(&mut child, info.port, START_TIMEOUT) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{text}; see {}", info.log_path.display()));
        }
        Ok(Session { child, info })
    }
}

/// An orchestrator started by this process.
pub struct Session {
    child: Child,
    info: Info,
}

impl Session {
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// True while the orchestrator process runs.
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Waits until the orchestrator ends.
    pub fn wait(&mut self) -> Result<ExitStatus, String> {
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => thread::sleep(Duration::from_millis(300)),
                Err(e) => return Err(format!("cannot watch the orchestrator: {e}")),
            }
        }
    }

    /// Ends the orchestrator process. The modules end when their input closes.
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_orchestrator(layout: &Layout, info: &Info) -> Result<Child, String> {
    let log = &info.log_path;
    let out = File::create(log).map_err(|e| format!("cannot create {}: {e}", log.display()))?;
    let err = out
        .try_clone()
        .map_err(|e| format!("cannot share {}: {e}", log.display()))?;
    Command::new(&layout.orchestrator)
        .arg("--config")
        .arg(&info.config_path)
        .arg("serve")
        .env("AVSCAN_TOKEN", &info.token)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", layout.orchestrator.display()))
}

fn wait_ready(child: &mut Child, port: u16, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("the orchestrator exited early ({status})"));
        }
        if health_ok(port) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("the orchestrator did not answer in time".to_string());
        }
        thread::sleep(Duration::from_millis(200));
    }
}

/// Checks the package, the data folder and the settings, creates the token and writes the config.
/// With `options.check` an orchestrator that already runs is ignored.
pub fn prepare(options: &Options) -> Result<Prepared, String> {
    let app_dir = find_app_dir(options)?;
    let layout = Layout::new(&app_dir);
    let missing = layout.missing();
    if !missing.is_empty() {
        let names: Vec<String> = missing
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        return Err(format!(
            "the package is incomplete, missing: {}",
            names.join(", ")
        ));
    }
    let data = std::path::absolute(find_data_dir(options)?)
        .map_err(|error| format!("cannot resolve the profile folder: {error}"))?;
    fs::create_dir_all(&data).map_err(|e| format!("cannot create {}: {e}", data.display()))?;
    let token = load_or_create_token(&data)?;

    if options.port.is_none() && !options.check && health_ok(DEFAULT_PORT) {
        return Ok(Prepared::AlreadyRunning(Running {
            port: DEFAULT_PORT,
            token,
            data_dir: data,
        }));
    }

    let roots = scan_roots(options)?;
    check_av_roots(&options.av_roots)?;
    let port = pick_port(options.port)?;
    let config_path = data.join("orchestrator.json");
    let config = build_config(&layout, port, &roots, &options.av_roots, &data);
    fs::write(&config_path, config)
        .map_err(|e| format!("cannot write {}: {e}", config_path.display()))?;
    let modules: Vec<&'static str> = layout.active().iter().map(|m| m.spec.id).collect();
    let skipped = layout.skipped();
    let info = Info {
        app_dir,
        log_path: data.join("orchestrator.log"),
        data_dir: data,
        config_path,
        port,
        token,
        roots,
        av_roots: options.av_roots.clone(),
        modules,
        skipped,
    };
    Ok(Prepared::Ready(Box::new(Plan { info, layout })))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let unique = format!("avscan-launcher-{name}-{}-{}", std::process::id(), nanos());
            let path = env::temp_dir().join(unique);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(String::from).collect()
    }

    fn install(layout: &Layout, id: &str) {
        fs::create_dir_all(layout.orchestrator.parent().unwrap()).unwrap();
        for module in &layout.modules {
            if module.spec.id == id {
                fs::create_dir_all(module.manifest.parent().unwrap()).unwrap();
                fs::write(&module.binary, b"x").unwrap();
                fs::write(&module.manifest, b"{}").unwrap();
            }
        }
    }

    #[test]
    fn values_are_parsed() {
        let list = args("--app-dir a --data-dir d --root r1 --root r2 --av-root v1 --port 9000");
        let options = parse_args(&list).unwrap();
        assert_eq!(options.app_dir, Some(PathBuf::from("a")));
        assert_eq!(options.data_dir, Some(PathBuf::from("d")));
        assert_eq!(options.roots, [PathBuf::from("r1"), PathBuf::from("r2")]);
        assert_eq!(options.av_roots, [PathBuf::from("v1")]);
        assert_eq!(options.port, Some(9000));
    }

    #[test]
    fn flags_are_parsed() {
        let list = args("--no-browser --no-clipboard --check --help");
        let options = parse_args(&list).unwrap();
        assert!(options.no_browser && options.no_clipboard);
        assert!(options.check && options.help);
    }

    #[test]
    fn bad_arguments_are_rejected() {
        for bad in [
            "--bogus",
            "--port",
            "--port abc",
            "--port 80",
            "--root",
            "--av-root",
        ] {
            let list = args(bad);
            assert!(parse_args(&list).is_err(), "{bad}");
        }
    }

    #[test]
    fn json_strings_are_escaped() {
        assert_eq!(json_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\u000a\"");
    }

    #[test]
    fn paths_use_forward_slashes() {
        let text = json_path(Path::new("C:\\Users\\me\\AVScan-Scan"));
        assert_eq!(text, "\"C:/Users/me/AVScan-Scan\"");
    }

    #[test]
    fn the_config_names_the_required_modules_and_the_port() {
        let layout = Layout::new(Path::new("/opt/avscan"));
        let roots = [PathBuf::from("/data/scan")];
        let text = build_config(&layout, 8801, &roots, &[], Path::new("/data/profile"));
        assert!(text.contains("\"listen\": \"127.0.0.1:8801\""));
        assert!(text.contains("/opt/avscan/bin/log-hunter"));
        assert!(text.contains("/opt/avscan/manifests/vuln_scanner.json"));
        assert!(!text.contains("antivirus"));
        assert_eq!(text.matches("\"manifest\"").count(), 2);
        assert_eq!(text.matches("\"/data/scan\"").count(), 2);
        assert!(!text.contains('@'));
        assert_eq!(text.matches('{').count(), text.matches('}').count());
    }

    #[test]
    fn optional_modules_join_when_their_files_exist() {
        let dir = TempDir::new("optional");
        let layout = Layout::new(dir.path());
        assert_eq!(layout.active().len(), 2);
        assert_eq!(
            layout.skipped(),
            [
                "antivirus",
                "proc_scanner",
                "integrity_monitor",
                "backup_verifier",
                "windows_event_adapter"
            ]
        );
        install(&layout, "proc_scanner");
        assert_eq!(layout.active().len(), 3);
        assert_eq!(
            layout.skipped(),
            [
                "antivirus",
                "integrity_monitor",
                "backup_verifier",
                "windows_event_adapter"
            ]
        );
        let roots = [PathBuf::from("/data/scan")];
        let text = build_config(&layout, 8802, &roots, &[], Path::new("/data/profile"));
        assert!(text.contains("proc-scanner"));
        assert!(text.contains("\"config\": {}"));
        assert!(!text.contains("avscan-module"));
        assert_eq!(text.matches('{').count(), text.matches('}').count());
    }

    #[test]
    fn extra_antivirus_roots_go_only_to_the_antivirus() {
        let dir = TempDir::new("wide");
        let layout = Layout::new(dir.path());
        install(&layout, "antivirus");
        let roots = [PathBuf::from("/data/scan")];
        let wide = [PathBuf::from("/data/disk")];
        let text = build_config(&layout, 8803, &roots, &wide, Path::new("/data/profile"));
        assert_eq!(text.matches("\"/data/disk\"").count(), 1);
        assert_eq!(text.matches("\"/data/scan\"").count(), 3);
        assert_eq!(text.matches('{').count(), text.matches('}').count());
    }

    #[test]
    fn missing_av_roots_are_rejected() {
        let dir = TempDir::new("avroots");
        assert!(check_av_roots(&[dir.path().to_path_buf()]).is_ok());
        assert!(check_av_roots(&[dir.path().join("nope")]).is_err());
    }

    #[test]
    fn missing_files_are_reported() {
        let dir = TempDir::new("layout");
        let layout = Layout::new(dir.path());
        assert_eq!(layout.missing().len(), 5);
        fs::create_dir_all(dir.path().join("bin")).unwrap();
        fs::write(&layout.orchestrator, b"x").unwrap();
        assert_eq!(layout.missing().len(), 4);
    }

    #[test]
    fn the_token_is_created_once_and_reused() {
        let dir = TempDir::new("token");
        let first = load_or_create_token(dir.path()).unwrap();
        assert!(valid_token(&first));
        assert_eq!(load_or_create_token(dir.path()).unwrap(), first);
        fs::write(dir.path().join("token"), "short\n").unwrap();
        let replaced = load_or_create_token(dir.path()).unwrap();
        assert!(valid_token(&replaced) && replaced != "short");
    }

    #[test]
    fn token_rules() {
        assert!(valid_token("0123456789abcdef-x"));
        assert!(!valid_token("short"));
        assert!(!valid_token("has space inside it"));
        assert!(!valid_token("quote\"quote-quote-quote"));
    }

    #[test]
    fn random_values_are_hex_and_differ() {
        let first = random_hex(24);
        let second = random_hex(24);
        assert_eq!(first.len(), 48);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn a_busy_port_is_not_free() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(!port_is_free(port));
        assert!(pick_port(Some(port)).is_err());
    }

    #[test]
    fn the_first_free_port_is_in_range() {
        let port = pick_port(None).unwrap();
        assert!((DEFAULT_PORT..DEFAULT_PORT + PORT_TRIES).contains(&port));
    }

    #[test]
    fn health_replies_are_recognised() {
        let good = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n\r\n{\"status\":\"ok\"}";
        assert!(is_health_reply(good));
        assert!(!is_health_reply(
            "HTTP/1.1 403 Forbidden\r\n\r\n{\"error\":\"x\"}"
        ));
        assert!(!is_health_reply(
            "HTTP/1.1 200 OK\r\n\r\n{\"status\":\"bad\"}"
        ));
        assert!(!is_health_reply(""));
    }

    #[test]
    fn health_ok_talks_to_a_server() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 512];
            let _ = stream.read(&mut buffer);
            let body = "{\"status\":\"ok\"}";
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).unwrap();
        });
        assert!(health_ok(port));
        server.join().unwrap();
    }

    #[test]
    fn explicit_scan_roots_must_exist() {
        let dir = TempDir::new("roots");
        let good = Options {
            roots: vec![dir.path().to_path_buf()],
            ..Options::default()
        };
        assert_eq!(scan_roots(&good).unwrap(), [dir.path().to_path_buf()]);
        let bad = Options {
            roots: vec![dir.path().join("nope")],
            ..Options::default()
        };
        assert!(scan_roots(&bad).is_err());
    }

    #[test]
    fn prepare_describes_the_start_of_a_package() {
        let dir = TempDir::new("prepare");
        let app = dir.path().join("app");
        let layout = Layout::new(&app);
        install(&layout, "log_hunter");
        install(&layout, "vuln_scanner");
        fs::write(&layout.orchestrator, b"x").unwrap();
        let scan = dir.path().join("scan");
        fs::create_dir_all(&scan).unwrap();
        let options = Options {
            app_dir: Some(app),
            data_dir: Some(dir.path().join("data")),
            roots: vec![scan],
            check: true,
            ..Options::default()
        };
        let Prepared::Ready(plan) = prepare(&options).unwrap() else {
            panic!("expected a plan");
        };
        let info = plan.info();
        assert_eq!(info.modules, ["log_hunter", "vuln_scanner"]);
        assert_eq!(
            info.skipped,
            [
                "antivirus",
                "proc_scanner",
                "integrity_monitor",
                "backup_verifier",
                "windows_event_adapter"
            ]
        );
        assert!(info.config_path.is_file());
        assert!(info.token.len() >= MIN_TOKEN_LEN);
        assert!(info.log_path.ends_with("orchestrator.log"));
    }

    #[test]
    fn prepare_rejects_an_incomplete_package() {
        let dir = TempDir::new("incomplete");
        let options = Options {
            app_dir: Some(dir.path().to_path_buf()),
            data_dir: Some(dir.path().join("data")),
            check: true,
            ..Options::default()
        };
        let text = match prepare(&options) {
            Ok(_) => String::new(),
            Err(text) => text,
        };
        assert!(text.contains("the package is incomplete"));
    }
}
