use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [report, key] = args.as_slice() else {
        eprintln!("avscan-log-decrypt <report.json> <report.key>");
        return ExitCode::from(2);
    };
    match avscan_app::journal_export::decrypt(Path::new(report), Path::new(key)).and_then(|data| {
        serde_json::to_writer_pretty(std::io::stdout().lock(), &data).map_err(|e| e.to_string())
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
