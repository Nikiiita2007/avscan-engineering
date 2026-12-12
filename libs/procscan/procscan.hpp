#pragma once
// Pure rules of the proc_scanner module. No operating system calls here, so the rules are tested on every platform.
#include <cstddef>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

namespace av::procscan {

struct Entry {
    std::string kind;      // "process" or "autorun"
    std::string name;      // image name or autorun entry name
    std::string path;      // executable path in UTF-8, empty if unknown
    std::string location;  // where the entry was found
    std::string command;   // autorun command line as stored
    unsigned long pid = 0;
    bool exists = true;    // the file at path exists
    long long created = 0; // Windows creation time, zero when unavailable
};

struct Finding {
    std::string severity;  // critical, high, medium or low
    std::string rule;
    std::string message;
};

constexpr char kBackslash = 92;
constexpr std::size_t kNpos = std::string::npos;

// Lowercase ASCII and forward slashes: the form every rule works on.
inline std::string normalize(const std::string& text) {
    std::string s = text;
    for (char& c : s) {
        if (c == kBackslash) c = '/';
        else if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

inline std::string fileName(const std::string& normalized) {
    const std::size_t k = normalized.find_last_of('/');
    return k == kNpos ? normalized : normalized.substr(k + 1);
}

// Folder part with a trailing slash; empty when there is none.
inline std::string dirName(const std::string& normalized) {
    const std::size_t k = normalized.find_last_of('/');
    return k == kNpos ? std::string() : normalized.substr(0, k + 1);
}

inline bool has(const std::string& text, const char* part) { return text.find(part) != kNpos; }

inline bool inList(const std::string& value, std::initializer_list<const char*> list) {
    for (const char* item : list)
        if (value == item) return true;
    return false;
}

// At most one insertion, deletion or substitution apart (equal strings count as zero edits).
inline bool withinOneEdit(const std::string& a, const std::string& b) {
    if (a == b) return true;
    const std::size_t la = a.size(), lb = b.size();
    if (la > lb + 1 || lb > la + 1) return false;
    std::size_t i = 0;
    while (i < la && i < lb && a[i] == b[i]) ++i;
    if (la == lb) return a.compare(i + 1, kNpos, b, i + 1, kNpos) == 0;
    if (la > lb) return a.compare(i + 1, kNpos, b, i, kNpos) == 0;
    return a.compare(i, kNpos, b, i + 1, kNpos) == 0;
}

// The program of an autorun command line: a quoted path, the text up to ".exe", or the first word.
inline std::string extractExecutable(const std::string& command) {
    std::size_t i = 0;
    while (i < command.size() && command[i] == ' ') ++i;
    if (i >= command.size()) return std::string();
    if (command[i] == '"') {
        const std::size_t end = command.find('"', i + 1);
        return end == kNpos ? command.substr(i + 1) : command.substr(i + 1, end - i - 1);
    }
    const std::string low = normalize(command);
    const std::size_t exe = low.find(".exe", i);
    if (exe != kNpos) return command.substr(i, exe + 4 - i);
    const std::size_t space = command.find(' ', i);
    return space == kNpos ? command.substr(i) : command.substr(i, space - i);
}

// System programs live in fixed folders. A file with such a name anywhere else is suspicious.
inline bool systemDirOk(const std::string& normalizedPath, const std::string& systemName) {
    const std::string dir = dirName(normalizedPath);
    if (dir.size() < 3 || dir[1] != ':') return false;
    const std::string rest = dir.substr(2);
    if (systemName == "explorer.exe") return rest == "/windows/";
    return rest == "/windows/system32/" || rest == "/windows/syswow64/";
}

inline std::vector<Finding> evaluate(const Entry& e) {
    std::vector<Finding> out;
    const bool autorun = e.kind == "autorun";
    const std::string path = normalize(e.path);
    const std::string name = path.empty() ? normalize(e.name) : fileName(path);
    auto add = [&out](const char* severity, const char* rule, const char* message) {
        out.push_back(Finding{severity, rule, message});
    };

    if (!path.empty()) {
        if (!e.exists) {
            if (autorun) add("low", "autorun.missing_file", "the autorun entry points to a file that does not exist");
            else add("high", "proc.deleted_image", "the process runs from a file that no longer exists on disk");
        }
        if (has(path, "/temp/") || has(path, "/tmp/")) {
            add(autorun ? "high" : "medium", "location.temp", "runs from a temporary folder");
        } else if (has(path, "/downloads/") || has(path, "/users/public/") || has(path, "$recycle.bin/")) {
            add(autorun ? "high" : "medium", "location.user_drop", "runs from a downloads, public or recycle bin folder");
        } else if (has(path, "/appdata/")) {
            add(autorun ? "medium" : "low", "location.appdata", "runs from the AppData folder");
        }
    }

    const std::size_t last = name.find_last_of('.');
    if (last != kNpos && last > 0) {
        const std::string ext = name.substr(last + 1);
        const std::string stem = name.substr(0, last);
        const std::size_t prev = stem.find_last_of('.');
        const bool program = inList(ext, {"exe", "scr", "com", "bat", "cmd", "js", "vbs", "pif", "ps1"});
        const bool document = prev != kNpos && inList(stem.substr(prev + 1), {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif", "zip", "rar", "mp3", "mp4"});
        if (program && document) add("high", "name.double_extension", "a document name hides a program extension");
    }

    static const char* const kSystem[] = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
                                          "wininit.exe", "spoolsv.exe", "taskhostw.exe", "explorer.exe", "dwm.exe", "conhost.exe"};
    for (const char* system : kSystem) {
        const std::string sys = system;
        if (name == sys) {
            if (!path.empty() && !systemDirOk(path, sys)) add("high", "name.system_mimic", "a system program name outside its system folder");
        } else if (sys.size() >= 7 && withinOneEdit(name, sys)) {
            add("medium", "name.lookalike", "the name differs from a system program by one character");
        }
    }

    if (autorun && !e.command.empty()) {
        const std::string cmd = normalize(e.command);
        const bool web = has(cmd, "http://") || has(cmd, "https://");
        const bool host = has(cmd, "powershell") || has(cmd, "pwsh") || has(cmd, "wscript") || has(cmd, "cscript") || has(cmd, "mshta") ||
                          has(cmd, "rundll32") || has(cmd, "regsvr32") || has(cmd, "certutil") || has(cmd, "bitsadmin") || has(cmd, "cmd /c") ||
                          has(cmd, "cmd.exe /c");
        const bool hidden = has(cmd, "-encodedcommand") || has(cmd, " -enc ") || has(cmd, "frombase64string") || has(cmd, "downloadstring") ||
                            has(cmd, "invoke-expression") || has(cmd, "-windowstyle hidden") || has(cmd, "-w hidden");
        if (hidden || (web && host)) add("high", "autorun.obfuscated_command", "the command hides its work or downloads code");
        else if (host) add("medium", "autorun.script_host", "the autorun entry starts a script host or a command shell");
    }
    return out;
}

} // namespace av::procscan
