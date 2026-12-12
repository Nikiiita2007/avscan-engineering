// proc-scanner: read-only audit of running processes and autorun entries (Windows, MSVC build only).
// Commands: proc.scan, autorun.scan, system.audit. Findings are proc_scanner.finding events with a severity, so the
// panel shows them. Nothing is stopped, changed or deleted. Never write to stdout except protocol frames.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "avscan.h"
#include "modkit.hpp"
#include "proc_baseline.hpp"
#include "procscan.hpp"

#include <windows.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <fcntl.h>
#include <io.h>

#include <initializer_list>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;
namespace json = av::json;
namespace ps = av::procscan;
using av::modkit::Outcome;

constexpr const char* kVersion = "0.1.0";

std::string toUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s(static_cast<std::size_t>(n), char(0));
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &s[0], n, nullptr, nullptr);
    return s;
}

std::wstring toWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w(static_cast<std::size_t>(n), wchar_t(0));
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], n);
    return w;
}

bool fileExists(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::wstring expandEnv(const std::wstring& text) {
    if (text.empty()) return text;
    const DWORD n = ExpandEnvironmentStringsW(text.c_str(), nullptr, 0);
    if (n == 0) return text;
    std::vector<wchar_t> buffer(static_cast<std::size_t>(n) + 1);
    const DWORD got = ExpandEnvironmentStringsW(text.c_str(), buffer.data(), n + 1);
    if (got == 0 || got > n + 1) return text;
    return std::wstring(buffer.data());
}

std::wstring quote(const std::wstring& text) {
    const std::wstring mark(1, L'"');
    return mark + text + mark;
}

// Registry paths need the backslash; it is built from its code so that the source has no escapes.
std::wstring joinKey(std::initializer_list<const wchar_t*> parts) {
    std::wstring s;
    for (const wchar_t* part : parts) {
        if (!s.empty()) s.push_back(static_cast<wchar_t>(92));
        s += part;
    }
    return s;
}

// Finds the file of a command: absolute paths are checked, bare names are searched like the system does.
bool resolveExecutable(std::wstring& path) {
    path = expandEnv(path);
    if (path.empty()) return false;
    if (path.size() > 2 && path[1] == L':') return fileExists(path);
    wchar_t found[MAX_PATH] = {};
    const DWORD n = SearchPathW(nullptr, path.c_str(), L".exe", MAX_PATH, found, nullptr);
    if (n > 0 && n < MAX_PATH) {
        path = found;
        return true;
    }
    return false;
}

ps::Entry makeAutorun(const std::wstring& label, const std::wstring& command, const std::string& location) {
    ps::Entry e;
    e.kind = "autorun";
    e.name = toUtf8(label);
    e.location = location;
    e.command = toUtf8(expandEnv(command));
    std::wstring exe = toWide(ps::extractExecutable(e.command));
    e.exists = resolveExecutable(exe);
    e.path = toUtf8(exe);
    return e;
}

struct ComScope {
    bool ok;
    ComScope() : ok(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) {}
    ~ComScope() {
        if (ok) CoUninitialize();
    }
};

bool readShortcut(const std::wstring& lnk, std::wstring& target, std::wstring& arguments) {
    IShellLinkW* link = nullptr;
    if (FAILED(CoCreateInstance(__uuidof(ShellLink), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link)))) return false;
    bool done = false;
    IPersistFile* file = nullptr;
    if (SUCCEEDED(link->QueryInterface(IID_PPV_ARGS(&file)))) {
        wchar_t path[MAX_PATH] = {};
        wchar_t args[2048] = {};
        if (SUCCEEDED(file->Load(lnk.c_str(), STGM_READ)) && SUCCEEDED(link->GetPath(path, MAX_PATH, nullptr, SLGP_RAWPATH))) {
            link->GetArguments(args, 2048);
            target = path;
            arguments = args;
            done = !target.empty();
        }
        file->Release();
    }
    link->Release();
    return done;
}

void readRunKey(HKEY root, const char* rootName, const std::wstring& subKey, std::vector<ps::Entry>& out) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) return;
    DWORD count = 0, maxName = 0, maxData = 0;
    if (RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &count, &maxName, &maxData, nullptr, nullptr) == ERROR_SUCCESS) {
        std::vector<wchar_t> name(static_cast<std::size_t>(maxName) + 2);
        std::vector<BYTE> data(static_cast<std::size_t>(maxData) + 4);
        const std::string location = std::string(rootName) + " " + toUtf8(subKey);
        for (DWORD i = 0; i < count; ++i) {
            DWORD nameLen = static_cast<DWORD>(name.size());
            DWORD dataLen = static_cast<DWORD>(data.size());
            DWORD type = 0;
            if (RegEnumValueW(key, i, name.data(), &nameLen, nullptr, &type, data.data(), &dataLen) != ERROR_SUCCESS) continue;
            if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
            std::wstring value(reinterpret_cast<const wchar_t*>(data.data()), dataLen / sizeof(wchar_t));
            while (!value.empty() && value.back() == 0) value.pop_back();
            out.push_back(makeAutorun(std::wstring(name.data(), nameLen), value, location));
        }
    }
    RegCloseKey(key);
}

void collectRegistry(std::vector<ps::Entry>& out) {
    struct Root {
        HKEY key;
        const char* name;
    };
    const Root roots[] = {{HKEY_LOCAL_MACHINE, "HKLM"}, {HKEY_CURRENT_USER, "HKCU"}};
    const wchar_t* const leaves[] = {L"Run", L"RunOnce"};
    for (const Root& root : roots) {
        for (const wchar_t* leaf : leaves)
            readRunKey(root.key, root.name, joinKey({L"Software", L"Microsoft", L"Windows", L"CurrentVersion", leaf}), out);
        if (root.key == HKEY_LOCAL_MACHINE)
            readRunKey(root.key, root.name, joinKey({L"Software", L"Wow6432Node", L"Microsoft", L"Windows", L"CurrentVersion", L"Run"}), out);
    }
}

void collectStartup(int csidl, const char* label, std::vector<ps::Entry>& out) {
    wchar_t dir[MAX_PATH] = {};
    if (FAILED(SHGetFolderPathW(nullptr, csidl, nullptr, SHGFP_TYPE_CURRENT, dir))) return;
    std::error_code ec;
    fs::directory_iterator it(fs::path(dir), ec);
    const fs::directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        std::error_code entryEc;
        if (!it->is_regular_file(entryEc)) continue;
        const std::wstring full = it->path().wstring();
        const std::wstring leaf = it->path().filename().wstring();
        if (_wcsicmp(leaf.c_str(), L"desktop.ini") == 0) continue;
        std::wstring command = quote(full);
        if (_wcsicmp(it->path().extension().wstring().c_str(), L".lnk") == 0) {
            std::wstring target, arguments;
            if (readShortcut(full, target, arguments)) command = quote(target) + (arguments.empty() ? std::wstring() : L" " + arguments);
        }
        out.push_back(makeAutorun(leaf, command, label));
    }
}

std::vector<ps::Entry> listAutorun() {
    ComScope com;
    std::vector<ps::Entry> out;
    collectRegistry(out);
    collectStartup(CSIDL_STARTUP, "HKCU Startup folder", out);
    collectStartup(CSIDL_COMMON_STARTUP, "All users Startup folder", out);
    return out;
}

std::vector<ps::Entry> listProcesses(std::size_t& unreadable, bool requireSnapshot = false) {
    std::vector<ps::Entry> out;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        if (requireSnapshot) throw std::runtime_error("Не удалось получить список процессов.");
        return out;
    }
    PROCESSENTRY32W entry;
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        std::vector<wchar_t> buffer(32768);
        do {
            if (entry.th32ProcessID == 0 || entry.th32ProcessID == 4) continue;
            ps::Entry e;
            e.kind = "process";
            e.name = toUtf8(entry.szExeFile);
            e.pid = entry.th32ProcessID;
            e.location = "process list";
            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
            if (process) {
                FILETIME created{}, exited{}, kernel{}, user{};
                if (GetProcessTimes(process, &created, &exited, &kernel, &user)) e.created = proc_audit::filetime(created);
                DWORD size = static_cast<DWORD>(buffer.size());
                if (QueryFullProcessImageNameW(process, 0, buffer.data(), &size)) {
                    const std::wstring image(buffer.data(), size);
                    e.path = toUtf8(image);
                    e.exists = fileExists(image);
                } else {
                    ++unreadable;
                }
                CloseHandle(process);
            } else {
                ++unreadable;
            }
            out.push_back(std::move(e));
        } while (Process32NextW(snapshot, &entry));
    } else if (requireSnapshot) {
        CloseHandle(snapshot);
        throw std::runtime_error("Не удалось прочитать список процессов.");
    }
    CloseHandle(snapshot);
    return out;
}

struct EngineDeleter {
    void operator()(avscan_engine* e) const { avscan_close(e); }
};
struct ResultDeleter {
    void operator()(avscan_result* r) const { avscan_result_free(r); }
};
using EnginePtr = std::unique_ptr<avscan_engine, EngineDeleter>;
using ResultPtr = std::unique_ptr<avscan_result, ResultDeleter>;

std::string text(const char* s) { return s ? std::string(s) : std::string(); }

struct Totals {
    std::size_t entries = 0, findings = 0, unreadable = 0;
};

struct Verdict {
    bool flagged = false;
    ps::Finding finding;
};

class ProcScanner {
public:
    ProcScanner(av::modkit::Runtime& rt, fs::path exeDir) : rt_(rt), exeDir_(std::move(exeDir)) {}

    // The signature database is optional: without it only the rules of procscan.hpp work.
    bool start(const json::Value& config, std::string&) {
        baseline_.start(av::modkit::fromUtf8(config.getString("state_dir")));
        const std::string db = config.getString("db", "db/signatures.db");
        const fs::path dbPath = findDb(db);
        if (dbPath.empty()) {
            rt_.log("no signature database found: only the heuristic rules are active");
            return true;
        }
        avscan_engine* raw = nullptr;
        if (avscan_open(av::modkit::toUtf8(dbPath).c_str(), nullptr, &raw) != AVSCAN_OK) {
            rt_.log("cannot open the signature database (" + text(avscan_last_error()) + "): only the heuristic rules are active");
            return true;
        }
        engine_.reset(raw);
        rt_.log("signature scanning of executables is on");
        return true;
    }

    Outcome procScan(const json::Value& args) {
        Totals totals;
        std::vector<ps::Entry> entries = listProcesses(totals.unreadable);
        const bool signatures = wantSignatures(args);
        analyse(entries, signatures, totals);
        return Outcome{true, {}, report("proc.scan", totals, signatures)};
    }

    Outcome autorunScan(const json::Value& args) {
        Totals totals;
        std::vector<ps::Entry> entries = listAutorun();
        const bool signatures = wantSignatures(args);
        analyse(entries, signatures, totals);
        return Outcome{true, {}, report("autorun.scan", totals, signatures)};
    }

    Outcome audit(const json::Value& args) {
        Totals totals;
        std::vector<ps::Entry> entries = listProcesses(totals.unreadable);
        std::vector<ps::Entry> autorun = listAutorun();
        entries.insert(entries.end(), autorun.begin(), autorun.end());
        const bool signatures = wantSignatures(args);
        analyse(entries, signatures, totals);
        return Outcome{true, {}, report("system.audit", totals, signatures)};
    }

    Outcome compare() {
        std::lock_guard lock(compareMutex_);
        if (compareResult_.getString("state") == "running") return {true, {}, compareResult_};
        compareResult_ = json::Value::object();
        compareResult_.set("state", json::Value::string("running"));
        compareWorker_ = std::jthread([this](std::stop_token stop) {
            auto result = json::Value::object();
            try {
                std::size_t unreadable = 0;
                auto entries = listProcesses(unreadable, true);
                auto autorun = listAutorun();
                entries.insert(entries.end(), std::make_move_iterator(autorun.begin()), std::make_move_iterator(autorun.end()));
                auto compared = baseline_.compare(entries, unreadable, stop);
                result.set("state", json::Value::string("finished"));
                result.set("report", std::move(compared.data));
            } catch (const std::exception& e) {
                result.set("state", json::Value::string("failed"));
                result.set("error", json::Value::string(e.what()));
            }
            std::lock_guard lock(compareMutex_);
            compareResult_ = std::move(result);
        });
        return {true, {}, compareResult_};
    }

    Outcome compareStatus() {
        std::lock_guard lock(compareMutex_);
        return {true, {}, compareResult_};
    }

    Outcome baselineStatus() { return baseline_.status(); }
    Outcome commit(const json::Value& args) { return baseline_.commit(args); }
    Outcome rollback(const json::Value& args) { return baseline_.rollback(args); }

private:
    static bool wantSignatures(const json::Value& args) {
        const json::Value* v = args.find("signatures");
        return !(v && v->isBool() && !v->b);
    }

    fs::path findDb(const std::string& db) const {
        const fs::path want = av::modkit::fromUtf8(db);
        std::vector<fs::path> tries;
        if (want.is_absolute()) {
            tries.push_back(want);
        } else {
            std::error_code ec;
            tries.push_back(exeDir_ / want);
            tries.push_back(exeDir_.parent_path() / want);
            tries.push_back(fs::current_path(ec) / want);
        }
        for (const auto& t : tries) {
            std::error_code ec;
            if (fs::is_regular_file(t, ec)) return t;
        }
        return fs::path();
    }

    Verdict scanFile(const std::string& path) {
        Verdict v;
        avscan_result* raw = nullptr;
        const int rc = avscan_scan_path(engine_.get(), path.c_str(), &raw);
        ResultPtr result(raw);
        if (rc != AVSCAN_OK || !result) return v;
        const avscan_status status = avscan_result_status(result.get());
        if (status != AVSCAN_STATUS_INFECTED && status != AVSCAN_STATUS_SUSPICIOUS) return v;
        v.flagged = true;
        v.finding.severity = status == AVSCAN_STATUS_INFECTED ? "critical" : "medium";
        v.finding.rule = "signature.match";
        if (avscan_result_detection_count(result.get()) > 0) v.finding.rule = text(avscan_result_detection_name(result.get(), 0));
        v.finding.message = text(avscan_result_message(result.get()));
        if (v.finding.message.empty()) v.finding.message = "the signature scanner flagged the executable";
        return v;
    }

    void signatureFinding(const ps::Entry& e, std::vector<ps::Finding>& found) {
        const std::string key = ps::normalize(e.path);
        Verdict verdict;
        bool cached = false;
        {
            std::lock_guard<std::mutex> lock(cacheMutex_);
            const auto it = cache_.find(key);
            if (it != cache_.end()) {
                verdict = it->second;
                cached = true;
            }
        }
        if (!cached) {
            verdict = scanFile(e.path);
            std::lock_guard<std::mutex> lock(cacheMutex_);
            cache_[key] = verdict;
        }
        if (verdict.flagged) found.push_back(verdict.finding);
    }

    void publish(const ps::Entry& e, const ps::Finding& f) {
        json::Value d = json::Value::object();
        d.set("severity", json::Value::string(f.severity));
        d.set("rule", json::Value::string(f.rule));
        d.set("message", json::Value::string(f.message));
        d.set("kind", json::Value::string(e.kind));
        d.set("name", json::Value::string(e.name));
        d.set("path", json::Value::string(e.path));
        d.set("location", json::Value::string(e.location));
        if (e.pid != 0) d.set("pid", json::Value::integer(static_cast<long long>(e.pid)));
        if (!e.command.empty()) d.set("command", json::Value::string(e.command));
        rt_.event("proc_scanner.finding", std::move(d));
    }

    void analyse(const std::vector<ps::Entry>& entries, bool signatures, Totals& totals) {
        totals.entries += entries.size();
        for (const auto& e : entries) {
            std::vector<ps::Finding> found = ps::evaluate(e);
            if (signatures && engine_ && !e.path.empty() && e.exists) signatureFinding(e, found);
            for (const auto& f : found) publish(e, f);
            totals.findings += found.size();
        }
    }

    // The report has no severity field, so the panel does not count it as a finding.
    json::Value report(const char* command, const Totals& totals, bool signatures) {
        json::Value d = json::Value::object();
        d.set("command", json::Value::string(command));
        d.set("entries", json::Value::integer(static_cast<long long>(totals.entries)));
        d.set("findings", json::Value::integer(static_cast<long long>(totals.findings)));
        d.set("unreadable", json::Value::integer(static_cast<long long>(totals.unreadable)));
        d.set("signatures", json::Value::boolean(signatures && engine_ != nullptr));
        rt_.event("proc_scanner.report", d);
        rt_.log(std::string(command) + ": " + std::to_string(totals.entries) + " entries, " + std::to_string(totals.findings) +
                " findings, " + std::to_string(totals.unreadable) + " unreadable");
        return d;
    }

    av::modkit::Runtime& rt_;
    fs::path exeDir_;
    EnginePtr engine_;
    std::mutex cacheMutex_;
    std::map<std::string, Verdict> cache_;
    proc_audit::Baseline baseline_;
    std::mutex compareMutex_;
    json::Value compareResult_ = json::Value::object();
    std::jthread compareWorker_;
};

} // namespace

int main(int argc, char** argv) {
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    fs::path exeDir = fs::current_path();
    if (argc > 0 && argv[0]) {
        std::error_code ec;
        const fs::path exe = fs::weakly_canonical(fs::absolute(argv[0], ec), ec);
        if (!ec) exeDir = exe.parent_path();
    }
    av::modkit::Runtime rt("proc_scanner", kVersion, std::cin, std::cout);
    ProcScanner scanner(rt, exeDir);
    rt.onStart([&scanner](const json::Value& config, std::string& error) { return scanner.start(config, error); });
    rt.command("proc.scan", [&scanner](const json::Value& args) { return scanner.procScan(args); });
    rt.command("autorun.scan", [&scanner](const json::Value& args) { return scanner.autorunScan(args); });
    rt.command("system.audit", [&scanner](const json::Value& args) { return scanner.audit(args); });
    rt.command("proc.compare", [&scanner](const json::Value&) { return scanner.compare(); });
    rt.command("proc.compare_status", [&scanner](const json::Value&) { return scanner.compareStatus(); });
    rt.command("proc.baseline_status", [&scanner](const json::Value&) { return scanner.baselineStatus(); });
    rt.command("proc.baseline_commit", [&scanner](const json::Value& args) { return scanner.commit(args); });
    rt.command("proc.baseline_rollback", [&scanner](const json::Value& args) { return scanner.rollback(args); });
    return rt.run();
}
