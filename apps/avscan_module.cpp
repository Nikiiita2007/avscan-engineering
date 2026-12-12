// avscan-module: the AVScan signature scanner as a module of the Rust orchestrator (stdin/stdout protocol).
// scan.file reads files only inside config.command_roots and answers when it is done. scan.full scans the
// whole of command_roots in the background and reports progress by events; scan.stop ends it.
// Never write to stdout except protocol frames.
#include "avscan.h"
#include "modkit.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <ctime>
#include <cstdio>
#include <iostream>
#include <fstream>
#include <span>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <process.h>
#else
#include <unistd.h>
#endif

namespace {

namespace fs = std::filesystem;
namespace json = av::json;
using av::modkit::Outcome;

constexpr const char* kVersion = "0.4.0";
constexpr std::size_t kMaxPaths = 256;
constexpr std::size_t kMaxFiles = 20000;
using ScanClock = std::chrono::steady_clock;

constexpr std::size_t kMaxRetryLine = 512 * 1024;
constexpr std::size_t kRetainedRetryLists = 200;

bool validRunId(std::string_view id) {
    return !id.empty() && id.size() <= 64 && id.front() != '-' && id.back() != '-'
        && id.find("--") == std::string_view::npos && std::count(id.begin(), id.end(), '-') == 2
        && std::all_of(id.begin(), id.end(), [](char ch) { return ch == '-' || (ch >= '0' && ch <= '9'); });
}

class RetryList {
public:
    RetryList(const fs::path& directory, const std::string& id) : directory_(directory) {
        if (!directory.empty()) {
            target_ = directory / (id + ".paths");
            staging_ = directory / (id + ".pending");
        }
    }

    ~RetryList() {
        if (file_) std::fclose(file_);
        if (created_) {
            std::error_code ec;
            fs::remove(staging_, ec);
        }
    }

    void append(const fs::path& path) {
        if (failed_ || staging_.empty()) return;
        const auto record = json::dump(json::Value::string(av::modkit::toUtf8(path)));
        if (record.size() >= kMaxRetryLine - 1) {
            failed_ = true;
            return;
        }
        if (!file_) {
#ifdef _WIN32
            if (_wfopen_s(&file_, staging_.c_str(), L"wbx") != 0) file_ = nullptr;
#else
            file_ = std::fopen(staging_.c_str(), "wbx");
#endif
            created_ = file_ != nullptr;
        }
        failed_ = !file_ || std::fwrite(record.data(), 1, record.size(), file_) != record.size()
            || std::fputc('\n', file_) == EOF;
    }

    bool finish() {
        if (!file_) return false;
        const auto closed = std::fclose(file_);
        file_ = nullptr;
        if (failed_ || closed != 0) return false;
        std::error_code ec;
        fs::rename(staging_, target_, ec);
        if (ec) return false;
        created_ = false;
        prune();
        return true;
    }

private:
    void prune() const {
        std::error_code ec;
        std::vector<fs::path> paths;
        const fs::directory_iterator end;
        for (fs::directory_iterator it(directory_, ec); !ec && it != end; it.increment(ec)) {
            const auto& path = it->path();
            if (path.extension() == ".paths" && validRunId(av::modkit::toUtf8(path.stem())))
                paths.push_back(path);
        }
        if (ec || paths.size() <= kRetainedRetryLists) return;
        std::sort(paths.begin(), paths.end());
        for (std::size_t i = 0; i < paths.size() - kRetainedRetryLists; ++i)
            fs::remove(paths[i], ec);
    }

    fs::path directory_, target_, staging_;
    std::FILE* file_ = nullptr;
    bool created_ = false;
    bool failed_ = false;
};

struct ScanTotals {
    std::size_t scanned = 0;
    std::size_t flagged = 0;
    std::size_t skipped = 0;
    std::size_t errors = 0;
    bool truncated = false;
    bool interrupted = false;
    std::size_t retryCount = 0;
    std::size_t retryInputCount = 0;
    bool retryAvailable = false;
    std::map<std::string, std::size_t> reasons;
    RetryList* retryList = nullptr;

    void missed(const fs::path& path, const char* reason) {
        ++reasons[reason];
        ++retryCount;
        if (retryList) retryList->append(path);
    }
    bool partial() const { return skipped != 0 || errors != 0 || truncated || interrupted; }

    json::Value snapshot(const char* state, ScanClock::time_point began) const {
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(ScanClock::now() - began).count();
        auto data = json::Value::object();
        data.set("state", json::Value::string(state));
        data.set("scanned", json::Value::integer(static_cast<long long>(scanned)));
        data.set("flagged", json::Value::integer(static_cast<long long>(flagged)));
        data.set("skipped", json::Value::integer(static_cast<long long>(skipped)));
        data.set("errors", json::Value::integer(static_cast<long long>(errors)));
        data.set("seconds", json::Value::integer(static_cast<long long>(seconds)));
        data.set("partial", json::Value::boolean(partial()));
        data.set("truncated", json::Value::boolean(truncated));
        auto counts = json::Value::object();
        for (const auto& [reason, count] : reasons)
            counts.set(reason, json::Value::integer(static_cast<long long>(count)));
        data.set("coverage_reasons", std::move(counts));
        data.set("retry_count", json::Value::integer(static_cast<long long>(retryCount)));
        data.set("retry_available", json::Value::boolean(retryAvailable));
        data.set("retry_paths_incomplete", json::Value::boolean(truncated || interrupted || std::string_view(state) == "failed"));
        return data;
    }
};

struct ScanRun {
    const char* command;
    const char* scope;
    std::string signatureVersion;
    std::string retryOf;
    std::chrono::system_clock::time_point started = std::chrono::system_clock::now();
    ScanClock::time_point began = ScanClock::now();

    std::string id = makeId(started);

    static std::string makeId(std::chrono::system_clock::time_point time) {
        static std::atomic<unsigned long long> sequence{0};
#ifdef _WIN32
        const auto pid = _getpid();
#else
        const auto pid = getpid();
#endif
        const auto nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(time.time_since_epoch()).count();
        return std::to_string(nanos) + "-" + std::to_string(pid) + "-" + std::to_string(++sequence);
    }

    json::Value report(const std::vector<fs::path>& targets, const ScanTotals& totals, const char* state) const {
        const auto timestamp = std::chrono::system_clock::to_time_t(started);
        std::tm utc{};
#ifdef _WIN32
        gmtime_s(&utc, &timestamp);
#else
        gmtime_r(&timestamp, &utc);
#endif
        char date[32]{};
        std::strftime(date, sizeof date, "%Y-%m-%dT%H:%M:%SZ", &utc);
        auto data = totals.snapshot(state, began);
        data.set("signature_version", json::Value::string(signatureVersion));
        data.set("id", json::Value::string(id));
        data.set("started_at", json::Value::string(date));
        data.set("command", json::Value::string(command));
        data.set("scope", json::Value::string(scope));
        const auto count = retryOf.empty() ? targets.size() : totals.retryInputCount;
        data.set("path_count", json::Value::integer(static_cast<long long>(count)));
        if (!retryOf.empty()) data.set("retry_of", json::Value::string(retryOf));
        auto preview = json::Value::array();
        for (const auto& target : targets) {
            if (preview.items.size() == 12) break;
            auto path = av::modkit::toUtf8(target);
            if (path.size() <= 384) preview.push(json::Value::string(std::move(path)));
        }
        data.set("paths", std::move(preview));
        return data;
    }
};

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
        if (const auto path = av::modkit::fromUtf8(config.getString("state_dir", "")); path.is_absolute()) {
            std::error_code ec;
            fs::create_directories(path, ec);
            if (!ec && fs::is_directory(fs::symlink_status(path, ec))) retryDir_ = path;
        }
        rt_.log("AVScan engine " + text(avscan_version_string()) + " ready, database " + av::modkit::toUtf8(dbPath));
        return true;
    }

    Outcome scanFiles(const json::Value& args) {
        if (!engine_) return Outcome{false, "the module is not started"};
        std::vector<fs::path> targets;
        const auto error = resolveSelected(args.find("paths"), targets);
        if (!error.empty()) return Outcome{false, error};

        const ScanRun run{"scan.file", "selected", avscan_signature_version(engine_.get()), {}};
        RetryList retryList(retryDir_, run.id);
        ScanTotals totals;
        totals.retryList = &retryList;
        const char* state = "finished";
        try {
            scanTargets(targets, totals, kMaxFiles, nullptr, [&](const fs::path& file) {
                scanOne(file, totals, true);
            });
        } catch (const std::exception& e) {
            ++totals.errors;
            state = "failed";
            rt_.log(std::string("file scan failed: ") + e.what());
        } catch (...) {
            ++totals.errors;
            state = "failed";
            rt_.log("file scan failed");
        }
        totals.retryAvailable = retryList.finish();
        auto report = run.report(targets, totals, state);
        rt_.event("antivirus.scan_report", report);
        logSummary("file scan", totals);
        return Outcome{true, {}, std::move(report)};
    }

    // An empty or invalid selection must never start a broader scan.
    Outcome startFull(const json::Value& args) {
        if (!engine_) return Outcome{false, "the module is not started"};
        for (const auto& key : args.keys) {
            if (key != "scope" && key != "paths") return Outcome{false, "unknown scan.full argument: " + key};
        }
        const auto* scope = args.find("scope");
        const auto* paths = args.find("paths");
        const bool all = scope && scope->isString() && scope->s == "all";
        if (scope && !all && !(scope->isString() && scope->s == "selected")) {
            return Outcome{false, "scope must be 'all' or 'selected'"};
        }
        std::vector<fs::path> targets;
        if (all) {
            if (paths) return Outcome{false, "scope 'all' cannot be combined with paths"};
            targets = roots_;
            removeOverlaps(targets);
        } else {
            if (!paths) return Outcome{false, "provide selected paths or explicitly set scope to 'all'"};
            const auto error = resolveSelected(paths, targets);
            if (!error.empty()) return Outcome{false, error};
        }
        if (targets.empty()) return Outcome{false, "command_roots is empty: nothing to scan"};
        const ScanRun run{"scan.full", all ? "all" : "selected", avscan_signature_version(engine_.get()), {}};
        return launchFull(std::move(targets), run, {});
    }

    Outcome startRetry(const json::Value& args) {
        if (!engine_) return Outcome{false, "the module is not started"};
        const auto id = args.getString("id");
        if (args.keys.size() != 1 || !validRunId(id) || retryDir_.empty())
            return Outcome{false, "select a report with a saved retry list"};
        std::error_code ec;
        const auto path = retryDir_ / (id + ".paths");
        if (!fs::is_regular_file(fs::symlink_status(path, ec)) || ec)
            return Outcome{false, "the retry list is unavailable"};
        std::ifstream input(path, std::ios::binary);
        if (!input) return Outcome{false, "the retry list is unavailable"};
        const ScanRun run{"scan.full", "selected", avscan_signature_version(engine_.get()), id};
        return launchFull({}, run, std::move(input));
    }

private:
    Outcome launchFull(std::vector<fs::path> targets, const ScanRun& run, std::ifstream retry) {
        std::lock_guard<std::mutex> lock(fullMutex_);
        if (fullRunning_) return Outcome{false, "a full scan is already running"};
        joinFull();
        cancel_ = false;
        const auto accepted = run.report(targets, ScanTotals{}, "running");
        saveReport(accepted);
        fullRunning_ = true;
        try {
            fullThread_ = std::thread([this, targets = std::move(targets), run, retry = std::move(retry)]() mutable {
                runFull(targets, run, retry);
            });
        } catch (...) {
            fullRunning_ = false;
            saveReport(run.report({}, ScanTotals{}, "failed"));
            throw;
        }
        return Outcome{true, {}, accepted};
    }

public:
    Outcome scanStatus(const json::Value& args) {
        std::lock_guard<std::mutex> lock(reportMutex_);
        if (!report_.isObject()) return Outcome{false, "no background scan is available"};
        if (const auto* id = args.find("id"); id && (!id->isString() || id->s != report_.getString("id"))) {
            return Outcome{false, "the requested scan is no longer active or latest"};
        }
        return Outcome{true, {}, report_};
    }

    Outcome stopFull(const json::Value& args) {
        std::lock_guard<std::mutex> lock(reportMutex_);
        if (!fullRunning_ || report_.getString("state") != "running")
            return Outcome{false, "no full scan is running"};
        if (const auto* id = args.find("id"); id && (!id->isString() || id->s != report_.getString("id"))) {
            return Outcome{false, "the requested scan is no longer active"};
        }
        cancel_ = true;
        return Outcome{true, {}, report_};
    }

    // Ends a running full scan and waits for its thread.
    void shutdown() {
        cancel_ = true;
        std::lock_guard<std::mutex> lock(fullMutex_);
        joinFull();
    }

private:
    std::string resolveSelected(const json::Value* list, std::vector<fs::path>& targets) const {
        if (!list || !list->isArray() || list->items.empty() || list->items.size() > kMaxPaths)
            return "paths must be a non-empty array of strings (at most 256)";
        for (const auto& item : list->items) {
            if (!item.isString()) return "paths must be an array of strings";
            const auto resolved = av::modkit::resolvePath(item.s);
            if (!resolved) return item.s + " is not a valid absolute path";
            if (!av::modkit::insideRoots(*resolved, roots_)) return item.s + " is outside command_roots";
            targets.push_back(*resolved);
        }
        removeOverlaps(targets);
        return {};
    }

    static void removeOverlaps(std::vector<fs::path>& targets) {
        std::vector<fs::file_status> statuses;
        std::vector<std::string> directories;
        statuses.reserve(targets.size());
        for (const auto& target : targets) {
            std::error_code ec;
            const auto status = fs::symlink_status(target, ec);
            statuses.push_back(ec ? fs::file_status{} : status);
            if (fs::is_directory(status)) {
                auto base = av::modkit::foldPath(target);
                if (!base.ends_with("/")) base += '/';
                directories.push_back(std::move(base));
            }
        }

        std::unordered_set<std::string> seen;
        std::vector<fs::path> unique;
        for (std::size_t i = 0; i < targets.size(); ++i) {
            const auto& target = targets[i];
            const auto key = av::modkit::foldPath(target);
            if (!seen.insert(key).second) continue;

            // Directory traversal cannot report an explicitly selected missing or unreadable child.
            const bool nested = fs::exists(statuses[i]) && std::any_of(
                directories.begin(), directories.end(), [&](const auto& base) {
                    return key.size() > base.size() && key.starts_with(base);
                });
            if (!nested) unique.push_back(target);
        }
        targets = std::move(unique);
    }

    void saveReport(const json::Value& report) {
        std::lock_guard<std::mutex> lock(reportMutex_);
        report_ = report;
    }

    void joinFull() {
        if (fullThread_.joinable()) fullThread_.join();
    }

    template <class VisitFile>
    void scanTargets(std::span<const fs::path> targets, ScanTotals& totals, std::size_t limit,
                     const std::atomic<bool>* canceled, VisitFile visit) {
        std::size_t attempted = 0;
        auto active = [&] { return !totals.truncated && !(canceled && *canceled); };
        const fs::directory_iterator end;
        std::vector<std::pair<fs::path, fs::directory_iterator>> directories;
        auto visitEntry = [&](const fs::path& path) {
            std::error_code ec;
            const auto status = fs::symlink_status(path, ec);
            if (ec || !fs::exists(status)) {
                ++totals.errors;
                totals.missed(path, ec == std::errc::permission_denied ? "access_denied" : "not_found");
                rt_.log("cannot inspect " + av::modkit::toUtf8(path) + ": " +
                        (ec ? ec.message() : "path does not exist"));
            } else if (fs::is_directory(status)) {
                const auto resolved = fs::canonical(path, ec);
                if (ec) {
                    ++totals.errors;
                    totals.missed(path, ec == std::errc::permission_denied ? "access_denied" : "read_failed");
                    rt_.log("cannot resolve directory " + av::modkit::toUtf8(path) + ": " + ec.message());
                } else if (av::modkit::foldPath(resolved) != av::modkit::foldPath(path) ||
                           !av::modkit::insideRoots(resolved, roots_)) {
                    ++totals.skipped;
                    totals.missed(path, "unsupported_object");
                } else {
                    fs::directory_iterator entries(resolved, ec);
                    if (ec) {
                        ++totals.errors;
                        totals.missed(resolved, ec == std::errc::permission_denied ? "access_denied" : "read_failed");
                        rt_.log("cannot read " + av::modkit::toUtf8(resolved) + ": " + ec.message());
                    } else if (entries != end) {
                        directories.emplace_back(resolved, std::move(entries));
                    }
                }
            } else if (!fs::is_regular_file(status)) {
                ++totals.skipped;
                totals.missed(path, "unsupported_object");
            } else if (attempted == limit) {
                totals.truncated = true;
                totals.missed(path, "file_count_limit");
            } else {
                ++attempted;
                visit(path);
            }
        };
        for (const auto& target : targets) {
            if (!active()) {
                totals.interrupted = canceled && *canceled;
                break;
            }
            visitEntry(target);
            while (!directories.empty() && active()) {
                auto& [directory, entries] = directories.back();
                const auto child = entries->path();
                std::error_code ec;
                entries.increment(ec);
                if (ec) {
                    ++totals.errors;
                    totals.missed(directory, ec == std::errc::permission_denied ? "access_denied" : "read_failed");
                    rt_.log("cannot finish reading " + av::modkit::toUtf8(directory) + ": " + ec.message());
                }
                if (ec || entries == end) directories.pop_back();
                visitEntry(child);
            }
            if (!directories.empty() && canceled && *canceled) {
                totals.interrupted = true;
                break;
            }
        }
    }

    void scanOne(const fs::path& file, ScanTotals& totals, bool publishFile) {
        const auto path = av::modkit::toUtf8(file);
        avscan_result* raw = nullptr;
        const int rc = avscan_scan_path(engine_.get(), path.c_str(), &raw);
        ResultPtr result(raw);
        if (rc != AVSCAN_OK || !result) {
            ++totals.errors;
            totals.missed(file, "read_failed");
            rt_.log("scan failed for " + path + ": " + text(avscan_last_error()));
            return;
        }
        const auto status = avscan_result_status(result.get());
        if (status == AVSCAN_STATUS_ERROR) {
            ++totals.errors;
        } else if (status == AVSCAN_STATUS_SKIPPED || avscan_result_partial(result.get())) {
            ++totals.skipped;
        } else {
            ++totals.scanned;
        }
        if (status == AVSCAN_STATUS_ERROR || status == AVSCAN_STATUS_SKIPPED ||
            avscan_result_partial(result.get())) {
            const auto* reason = avscan_result_coverage_reason(result.get());
            totals.missed(file, *reason ? reason : "read_failed");
        }
        const bool flagged = status == AVSCAN_STATUS_INFECTED || status == AVSCAN_STATUS_SUSPICIOUS;
        if (!publishFile && !flagged) return;
        auto data = describe(path, result.get());
        if (publishFile) rt_.event("antivirus.scan", data);
        if (flagged) {
            ++totals.flagged;
            publishThreat(std::move(data), result.get(), status);
        }
    }

    void logSummary(const std::string& action, const ScanTotals& totals) {
        auto summary = action + ": checked " + std::to_string(totals.scanned) +
                       ", flagged " + std::to_string(totals.flagged) +
                       ", skipped " + std::to_string(totals.skipped) +
                       ", errors " + std::to_string(totals.errors);
        if (totals.truncated) summary += " (file limit reached; use scan.full for more)";
        rt_.log(summary);
    }

    void runFull(const std::vector<fs::path>& targets, const ScanRun& run, std::ifstream& retry) {
        const auto began = run.began;
        auto lastReport = began;
        RetryList retryList(retryDir_, run.id);
        ScanTotals totals;
        totals.retryList = &retryList;
        const char* state = "failed";
        try {
            rt_.event("antivirus.progress", run.report(targets, totals, "running"));
            auto visit = [&](const fs::path& file) {
                scanOne(file, totals, false);
                const auto now = ScanClock::now();
                if (now - lastReport >= std::chrono::seconds(2)) {
                    const auto report = run.report(targets, totals, "running");
                    saveReport(report);
                    rt_.event("antivirus.progress", report);
                    lastReport = now;
                }
            };
            const auto limit = std::numeric_limits<std::size_t>::max();
            if (run.retryOf.empty()) {
                scanTargets(targets, totals, limit, &cancel_, visit);
            } else {
                std::vector<char> line(kMaxRetryLine);
                while (!cancel_ && retry.getline(line.data(), static_cast<std::streamsize>(line.size()))) {
                    ++totals.retryInputCount;
                    const auto item = json::parse(line.data());
                    if (item.value && item.value->isString() && item.value->s.find('\0') == std::string::npos) {
                        auto path = av::modkit::fromUtf8(item.value->s);
                        if (path.is_absolute()) {
                            std::error_code ec;
                            const auto resolved = fs::weakly_canonical(path, ec);
                            if (!ec && av::modkit::insideRoots(resolved, roots_)) {
                                scanTargets(std::span<const fs::path>(&resolved, 1), totals, limit, &cancel_, visit);
                                continue;
                            }
                            if (ec && av::modkit::insideRoots(path.lexically_normal(), roots_)) {
                                ++totals.errors;
                                totals.missed(path, "retry_path_unavailable");
                                continue;
                            }
                        }
                    }
                    ++totals.errors;
                    ++totals.reasons["retry_path_unavailable"];
                }
                if (!cancel_ && !retry.eof()) throw std::runtime_error("cannot read the saved retry list");
                totals.interrupted |= cancel_.load();
            }
            state = totals.interrupted ? "stopped" : "finished";
        } catch (const std::exception& e) {
            ++totals.errors;
            rt_.log(std::string("full scan failed: ") + e.what());
        } catch (...) {
            ++totals.errors;
            rt_.log("full scan failed");
        }
        totals.retryAvailable = retryList.finish();
        const auto report = run.report(targets, totals, state);
        saveReport(report);
        rt_.event("antivirus.scan_done", report);
        logSummary(std::string("full scan ") + state, totals);
        fullRunning_ = false;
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
    fs::path retryDir_;
    EnginePtr engine_;
    std::mutex fullMutex_;
    std::mutex reportMutex_;
    json::Value report_;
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
    rt.command("scan.retry", [&module](const json::Value& args) { return module.startRetry(args); });
    rt.command("scan.status", [&module](const json::Value& args) { return module.scanStatus(args); });
    rt.command("scan.stop", [&module](const json::Value& args) { return module.stopFull(args); });
    return rt.run();
}
