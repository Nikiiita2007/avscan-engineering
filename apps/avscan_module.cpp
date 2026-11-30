// avscan-module: the AVScan signature scanner as a module of the Rust orchestrator (stdin/stdout protocol).
// scan.file reads files only inside config.command_roots and answers when it is done. scan.full scans the
// whole of command_roots in the background and reports progress by events; scan.stop ends it.
// Never write to stdout except protocol frames.
#include "avscan.h"
#include "modkit.hpp"

#include <atomic>
#include <chrono>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

namespace {

namespace fs = std::filesystem;
namespace json = av::json;
using av::modkit::Outcome;

constexpr const char* kVersion = "0.4.0";
constexpr std::size_t kMaxPaths = 256;
constexpr std::size_t kMaxFiles = 20000;

struct EngineDeleter {
    void operator()(avscan_engine* e) const { avscan_close(e); }
};
struct ResultDeleter {
    void operator()(avscan_result* r) const { avscan_result_free(r); }
};
using EnginePtr = std::unique_ptr<avscan_engine, EngineDeleter>;
using ResultPtr = std::unique_ptr<avscan_result, ResultDeleter>;

std::string text(const char* s) { return s ? std::string(s) : std::string(); }

const char* statusName(avscan_status s) {
    switch (s) {
        case AVSCAN_STATUS_CLEAN: return "clean";
        case AVSCAN_STATUS_SKIPPED: return "skipped";
        case AVSCAN_STATUS_SUSPICIOUS: return "suspicious";
        case AVSCAN_STATUS_INFECTED: return "infected";
        default: return "error";
    }
}

class AntivirusModule {
public:
    AntivirusModule(av::modkit::Runtime& rt, fs::path exeDir) : rt_(rt), exeDir_(std::move(exeDir)) {}
    AntivirusModule(const AntivirusModule&) = delete;
    AntivirusModule& operator=(const AntivirusModule&) = delete;
    ~AntivirusModule() { shutdown(); }

    bool start(const json::Value& config, std::string& error) {
        const std::string db = config.getString("db", "db/signatures.db");
        const fs::path dbPath = findDb(db);
        if (dbPath.empty()) {
            error = "cannot find the signature database: " + db;
            return false;
        }
        if (!av::modkit::parseRoots(config, roots_, error)) return false;
        avscan_engine* raw = nullptr;
        if (avscan_open(av::modkit::toUtf8(dbPath).c_str(), nullptr, &raw) != AVSCAN_OK) {
            error = "cannot open the signature database: " + text(avscan_last_error());
            return false;
        }
        engine_.reset(raw);
        rt_.log("AVScan engine " + text(avscan_version_string()) + " ready, database " + av::modkit::toUtf8(dbPath));
        return true;
    }

    Outcome scanFiles(const json::Value& args) {
        if (!engine_) return Outcome{false, "the module is not started"};
        const json::Value* list = args.find("paths");
        if (!list || !list->isArray() || list->items.empty() || list->items.size() > kMaxPaths)
            return Outcome{false, "paths must be a non-empty array of strings (at most 256)"};
        std::vector<fs::path> targets;
        for (const auto& item : list->items) {
            if (!item.isString()) return Outcome{false, "paths must be an array of strings"};
            const auto resolved = av::modkit::resolvePath(item.s);
            if (!resolved) return Outcome{false, item.s + " is not a valid absolute path"};
            if (!av::modkit::insideRoots(*resolved, roots_)) return Outcome{false, item.s + " is outside command_roots"};
            targets.push_back(*resolved);
        }

        std::vector<fs::path> files;
        bool truncated = false;
        for (const auto& target : targets) {
            std::error_code ec;
            if (!fs::is_directory(target, ec)) {
                files.push_back(target);
                continue;
            }
            fs::recursive_directory_iterator it(target, fs::directory_options::skip_permission_denied, ec);
            const fs::recursive_directory_iterator end;
            for (; !ec && it != end; it.increment(ec)) {
                std::error_code entryEc;
                if (it->is_symlink(entryEc) || !it->is_regular_file(entryEc)) continue;
                if (files.size() >= kMaxFiles) {
                    truncated = true;
                    break;
                }
                files.push_back(it->path());
            }
        }

        std::size_t flagged = 0, errors = 0;
        for (const auto& file : files) {
            const std::string path = av::modkit::toUtf8(file);
            avscan_result* raw = nullptr;
            const int rc = avscan_scan_path(engine_.get(), path.c_str(), &raw);
            ResultPtr result(raw);
            if (rc != AVSCAN_OK || !result) {
                ++errors;
                rt_.log("scan failed for " + path + ": " + text(avscan_last_error()));
                continue;
            }
            const avscan_status status = avscan_result_status(result.get());
            json::Value data = describe(path, result.get());
            rt_.event("antivirus.scan", data);
            if (status == AVSCAN_STATUS_ERROR) ++errors;
            if (status == AVSCAN_STATUS_INFECTED || status == AVSCAN_STATUS_SUSPICIOUS) {
                ++flagged;
                publishThreat(std::move(data), result.get(), status);
            }
        }
        std::string summary = "scanned " + std::to_string(files.size()) + " files, flagged " + std::to_string(flagged) +
                              ", errors " + std::to_string(errors);
        if (truncated) summary += " (stopped at the limit of " + std::to_string(kMaxFiles) + " files; use scan.full for more)";
        rt_.log(summary);
        return Outcome{};
    }

    // Starts a scan of the given folders (default: all command_roots) in the background and returns at once.
    Outcome startFull(const json::Value& args) {
        if (!engine_) return Outcome{false, "the module is not started"};
        std::vector<fs::path> targets;
        if (const json::Value* list = args.find("paths"); list && list->isArray()) {
            for (const auto& item : list->items) {
                if (!item.isString() || item.s.empty()) continue;
                const auto resolved = av::modkit::resolvePath(item.s);
                if (!resolved) return Outcome{false, item.s + " is not a valid absolute path"};
                if (!av::modkit::insideRoots(*resolved, roots_)) return Outcome{false, item.s + " is outside command_roots"};
                targets.push_back(*resolved);
            }
        }
        if (targets.empty()) targets = roots_;
        if (targets.empty()) return Outcome{false, "command_roots is empty: nothing to scan"};
        std::lock_guard<std::mutex> lock(fullMutex_);
        if (fullRunning_) return Outcome{false, "a full scan is already running"};
        joinFull();
        cancel_ = false;
        fullRunning_ = true;
        fullThread_ = std::thread([this, targets]() { runFull(targets); });
        return Outcome{};
    }

    Outcome stopFull(const json::Value&) {
        if (!fullRunning_) return Outcome{false, "no full scan is running"};
        cancel_ = true;
        return Outcome{};
    }

    // Ends a running full scan and waits for its thread.
    void shutdown() {
        cancel_ = true;
        std::lock_guard<std::mutex> lock(fullMutex_);
        joinFull();
    }

private:
    void joinFull() {
        if (fullThread_.joinable()) fullThread_.join();
    }

    void runFull(const std::vector<fs::path>& targets) {
        try {
            runFullImpl(targets);
        } catch (const std::exception& e) {
            rt_.log(std::string("full scan failed: ") + e.what());
        } catch (...) {
            rt_.log("full scan failed");
        }
        fullRunning_ = false;
    }

    void runFullImpl(const std::vector<fs::path>& targets) {
        using clock = std::chrono::steady_clock;
        const auto began = clock::now();
        auto lastReport = began;
        std::size_t scanned = 0, flagged = 0, errors = 0;

        auto report = [&](const char* topic, const char* state) {
            const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(clock::now() - began).count();
            json::Value d = json::Value::object();
            d.set("state", json::Value::string(state));
            d.set("scanned", json::Value::integer(static_cast<long long>(scanned)));
            d.set("flagged", json::Value::integer(static_cast<long long>(flagged)));
            d.set("errors", json::Value::integer(static_cast<long long>(errors)));
            d.set("seconds", json::Value::integer(static_cast<long long>(seconds)));
            rt_.event(topic, std::move(d));
        };

        auto scanOne = [&](const fs::path& file) {
            const std::string path = av::modkit::toUtf8(file);
            avscan_result* raw = nullptr;
            const int rc = avscan_scan_path(engine_.get(), path.c_str(), &raw);
            ResultPtr result(raw);
            ++scanned;
            if (rc != AVSCAN_OK || !result) {
                ++errors;
                return;
            }
            const avscan_status status = avscan_result_status(result.get());
            if (status == AVSCAN_STATUS_ERROR) {
                ++errors;
            } else if (status == AVSCAN_STATUS_INFECTED || status == AVSCAN_STATUS_SUSPICIOUS) {
                ++flagged;
                publishThreat(describe(path, result.get()), result.get(), status);
            }
        };

        rt_.log("full scan started");
        report("antivirus.progress", "running");
        for (const auto& target : targets) {
            if (cancel_) break;
            std::error_code ec;
            if (!fs::is_directory(target, ec)) {
                scanOne(target);
                continue;
            }
            fs::recursive_directory_iterator it(target, fs::directory_options::skip_permission_denied, ec);
            const fs::recursive_directory_iterator end;
            for (; !ec && it != end && !cancel_; it.increment(ec)) {
                std::error_code entryEc;
                if (it->is_symlink(entryEc) || !it->is_regular_file(entryEc)) continue;
                scanOne(it->path());
                if (clock::now() - lastReport >= std::chrono::seconds(2)) {
                    report("antivirus.progress", "running");
                    lastReport = clock::now();
                }
            }
            if (ec) rt_.log("full scan: cannot continue in " + av::modkit::toUtf8(target) + ": " + ec.message());
        }
        const char* state = cancel_ ? "stopped" : "finished";
        report("antivirus.scan_done", state);
        rt_.log(std::string("full scan ") + state + ": " + std::to_string(scanned) + " files, flagged " + std::to_string(flagged) +
                ", errors " + std::to_string(errors));
    }

    // Adds severity, rule and message, so that the panel shows the finding.
    void publishThreat(json::Value data, const avscan_result* r, avscan_status status) {
        const bool infected = status == AVSCAN_STATUS_INFECTED;
        std::string rule = "avscan.score";
        if (avscan_result_detection_count(r) > 0) rule = text(avscan_result_detection_name(r, 0));
        std::string message = text(avscan_result_message(r));
        if (message.empty()) message = std::string("AVScan: ") + statusName(status);
        data.set("severity", json::Value::string(infected ? "critical" : "medium"));
        data.set("rule", json::Value::string(rule));
        data.set("message", json::Value::string(message));
        rt_.event("antivirus.threat", std::move(data));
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

    static json::Value describe(const std::string& path, const avscan_result* r) {
        json::Value v = json::Value::object();
        v.set("path", json::Value::string(path));
        v.set("status", json::Value::string(statusName(avscan_result_status(r))));
        v.set("score", json::Value::integer(avscan_result_score(r)));
        v.set("sha256", json::Value::string(text(avscan_result_sha256(r))));
        v.set("partial", json::Value::boolean(avscan_result_partial(r) != 0));
        json::Value detections = json::Value::array();
        const std::size_t count = avscan_result_detection_count(r);
        for (std::size_t k = 0; k < count; ++k) {
            json::Value d = json::Value::object();
            d.set("name", json::Value::string(text(avscan_result_detection_name(r, k))));
            d.set("kind", json::Value::string(text(avscan_result_detection_kind(r, k))));
            d.set("malware", json::Value::boolean(avscan_result_detection_is_malware(r, k) != 0));
            detections.push(std::move(d));
        }
        v.set("detections", std::move(detections));
        return v;
    }

    av::modkit::Runtime& rt_;
    fs::path exeDir_;
    std::vector<fs::path> roots_;
    EnginePtr engine_;
    std::mutex fullMutex_;
    std::thread fullThread_;
    std::atomic<bool> fullRunning_{false};
    std::atomic<bool> cancel_{false};
};

} // namespace

int main(int argc, char** argv) {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    fs::path exeDir = fs::current_path();
    if (argc > 0 && argv[0]) {
        std::error_code ec;
        const fs::path exe = fs::weakly_canonical(fs::absolute(argv[0], ec), ec);
        if (!ec) exeDir = exe.parent_path();
    }
    av::modkit::Runtime rt("antivirus", kVersion, std::cin, std::cout);
    AntivirusModule module(rt, exeDir);
    rt.onStart([&module](const json::Value& config, std::string& error) { return module.start(config, error); });
    rt.onStop([&module]() { module.shutdown(); });
    rt.command("scan.file", [&module](const json::Value& args) { return module.scanFiles(args); });
    rt.command("scan.full", [&module](const json::Value& args) { return module.startFull(args); });
    rt.command("scan.stop", [&module](const json::Value& args) { return module.stopFull(args); });
    return rt.run();
}
