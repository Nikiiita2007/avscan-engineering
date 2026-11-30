//! AVScan launcher (console): starts the orchestrator from a packaged folder and opens the web panel.
//! The work itself is done by the library (`lib.rs`), which the native window uses as well.

use avscan_launcher as launcher;
use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

fn panel_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/ui")
}

/// Puts the token on the clipboard with the Windows `clip` tool; false if that is impossible.
fn copy_to_clipboard(text: &str) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let spawned = Command::new("clip")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = spawned else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(text.as_bytes()).is_err() {
            let _ = child.wait();
            return false;
        }
    }
    child.wait().is_ok_and(|status| status.success())
}

/// Opens the page in the default browser. On Windows the launcher runs with administrator rights, so
/// the page is opened through Explorer, which starts the browser in the normal user session.
fn open_browser(url: &str) -> bool {
    let mut command = if cfg!(windows) {
        let mut command = Command::new("explorer.exe");
        command.arg(url);
        command
    } else {
        let mut command = Command::new("xdg-open");
        command.arg(url);
        command
    };
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    // explorer.exe returns a non-zero code even when the page opens, so only the start counts there.
    if cfg!(windows) {
        status.is_ok()
    } else {
        status.is_ok_and(|status| status.success())
    }
}

fn announce(options: &launcher::Options, url: &str, token: &str, data: &Path) {
    println!("AVScan panel: {url}");
    println!("Token file: {}", data.join("token").display());
    if !options.no_clipboard {
        if copy_to_clipboard(token) {
            println!("The token is on the clipboard: paste it into Settings of the panel.");
        } else {
            println!("Could not copy the token: open the token file and paste its text.");
        }
    }
    if !options.no_browser && !open_browser(url) {
        println!("Could not open the browser: open the address above yourself.");
    }
}

/// Returns Ok(true) on a clean end, Ok(false) if the orchestrator failed.
fn run(options: &launcher::Options) -> Result<bool, String> {
    let plan = match launcher::prepare(options)? {
        launcher::Prepared::AlreadyRunning(running) => {
            println!("AVScan is already running on port {}.", running.port);
            let url = panel_url(running.port);
            announce(options, &url, &running.token, &running.data_dir);
            return Ok(true);
        }
        launcher::Prepared::Ready(plan) => *plan,
    };
    let info = plan.info().clone();

    if options.check {
        println!("package: ok ({})", info.app_dir.display());
        println!("data folder: {}", info.data_dir.display());
        println!("config: {}", info.config_path.display());
        println!("port: {}", info.port);
        println!("modules: {}", info.modules.join(", "));
        for root in &info.av_roots {
            println!("antivirus folder: {}", root.display());
        }
        for id in &info.skipped {
            println!("optional module not in the package: {id}");
        }
        return Ok(true);
    }

    let mut session = plan.start()?;
    announce(options, &panel_url(info.port), &info.token, &info.data_dir);
    println!("Modules: {}", info.modules.join(", "));
    for root in &info.roots {
        println!("Scan folder: {}", root.display());
    }
    for root in &info.av_roots {
        println!("Antivirus folder: {}", root.display());
    }
    println!("Press Ctrl+C or close this window to stop AVScan.");
    let status = session.wait()?;
    println!("The orchestrator stopped ({status}).");
    Ok(status.success())
}

/// A double-clicked console closes at once; wait so that the message can be read.
fn pause_before_close(options: &launcher::Options) {
    if options.check || options.no_browser || !io::stdin().is_terminal() {
        return;
    }
    println!("Press Enter to close this window.");
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let options = match launcher::parse_args(&args) {
        Ok(options) => options,
        Err(text) => {
            eprintln!("avscan-launcher: {text}");
            eprintln!("{}", launcher::USAGE);
            return ExitCode::from(2);
        }
    };
    if options.help {
        println!("{}", launcher::USAGE);
        return ExitCode::SUCCESS;
    }
    match run(&options) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            pause_before_close(&options);
            ExitCode::from(1)
        }
        Err(text) => {
            eprintln!("avscan-launcher: {text}");
            pause_before_close(&options);
            ExitCode::from(1)
        }
    }
}
