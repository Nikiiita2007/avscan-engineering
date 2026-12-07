//! The form that sends a command to a module.

use crate::api::ModuleRow;
use serde_json::{Map, Value};
use std::path::Path;

/// The name of the argument that holds the paths. It can be changed in the form, because the
/// modules do not describe their arguments yet.
pub fn default_arg(command: &str) -> &'static str {
    if command == "net.analyze" {
        "pcap_paths"
    } else {
        "paths"
    }
}

/// `{"<arg_name>": [paths]}`, or `{}` when there is no path or no name.
pub fn build_args(arg_name: &str, paths: &str) -> Value {
    let list: Vec<Value> = paths
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| Value::String(line.to_string()))
        .collect();
    let name = arg_name.trim();
    let mut map = Map::new();
    if !list.is_empty() && !name.is_empty() {
        map.insert(name.to_string(), Value::Array(list));
    }
    Value::Object(map)
}

pub fn selected_scan_args(input: &str) -> Result<Value, &'static str> {
    let paths = build_args("paths", input);
    let list = paths
        .get("paths")
        .and_then(Value::as_array)
        .ok_or("Укажите хотя бы один путь.")?;
    if list.len() > 256 {
        return Err("За один запуск можно указать до 256 путей.");
    }
    if list
        .iter()
        .filter_map(Value::as_str)
        .any(|path| path.len() > 4096 || !Path::new(path).is_absolute())
    {
        return Err("Используйте полные абсолютные пути.");
    }
    Ok(paths)
}

#[derive(Default)]
pub struct Form {
    pub module: String,
    pub command: String,
    pub arg_name: String,
    pub paths: String,
}

impl Form {
    pub fn args(&self) -> Value {
        build_args(&self.arg_name, &self.paths)
    }

    /// Keeps the chosen module and command valid for the current list of modules.
    pub fn sync(&mut self, modules: &[ModuleRow]) {
        let known = modules.iter().any(|row| row.id == self.module);
        if !known {
            self.module = match modules.first() {
                Some(row) => row.id.clone(),
                None => String::new(),
            };
        }
        let Some(row) = modules.iter().find(|row| row.id == self.module) else {
            self.command.clear();
            return;
        };
        if !row.commands.contains(&self.command) {
            self.command = row.commands.first().cloned().unwrap_or_default();
            self.arg_name = default_arg(&self.command).to_string();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(id: &str, commands: &[&str]) -> ModuleRow {
        ModuleRow {
            id: id.to_string(),
            state: "running".to_string(),
            error: None,
            commands: commands.iter().map(|name| (*name).to_string()).collect(),
            scan_roots: None,
        }
    }

    #[test]
    fn paths_become_a_list_one_per_line() {
        let args = build_args("paths", " /a/one \n\n/b/two\r\n");
        assert_eq!(args, json!({"paths": ["/a/one", "/b/two"]}));
    }

    #[test]
    fn selected_scope_rejects_empty_relative_and_oversized_input() {
        assert!(selected_scan_args("  \n").is_err());
        assert!(selected_scan_args("a/relative").is_err());
        let absolute = std::env::temp_dir()
            .join("avscan-test")
            .display()
            .to_string();
        assert!(selected_scan_args(&absolute).is_ok());
        let many = vec![absolute; 257].join("\n");
        assert!(selected_scan_args(&many).is_err());
    }

    #[test]
    fn no_paths_or_no_name_give_empty_args() {
        assert_eq!(build_args("paths", "  \n "), json!({}));
        assert_eq!(build_args(" ", "/a"), json!({}));
    }

    #[test]
    fn pcap_files_use_their_own_argument() {
        assert_eq!(default_arg("net.analyze"), "pcap_paths");
        assert_eq!(default_arg("log.hunt"), "paths");
    }

    #[test]
    fn sync_picks_the_first_module_and_command() {
        let modules = [
            row("log_hunter", &["log.hunt"]),
            row("net_analyzer", &["net.analyze"]),
        ];
        let mut form = Form::default();
        form.sync(&modules);
        assert_eq!(form.module, "log_hunter");
        assert_eq!(form.command, "log.hunt");
        assert_eq!(form.arg_name, "paths");
        form.module = "net_analyzer".to_string();
        form.sync(&modules);
        assert_eq!(form.command, "net.analyze");
        assert_eq!(form.arg_name, "pcap_paths");
    }

    #[test]
    fn sync_keeps_a_valid_choice_and_fixes_a_gone_module() {
        let modules = [row("a_module", &["x.one", "x.two"])];
        let mut form = Form {
            module: "a_module".to_string(),
            command: "x.two".to_string(),
            arg_name: "custom".to_string(),
            paths: String::new(),
        };
        form.sync(&modules);
        assert_eq!(form.command, "x.two");
        assert_eq!(form.arg_name, "custom");
        form.module = "gone".to_string();
        form.sync(&modules);
        assert_eq!(form.module, "a_module");
        form.sync(&[]);
        assert_eq!(form.module, "");
        assert_eq!(form.command, "");
    }
}
