// avscan-module: the AVScan signature scanner as a module of the Rust orchestrator (stdin/stdout protocol).
// Command scan.file reads files only inside config.command_roots. Never write to stdout except protocol frames.
#include "avscan.h"
#include "modkit.hpp"

#include <iostream>
#include <memory>
#include <string>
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
                const bool infected = status == AVSCAN_STATUS_INFECTED;
                std::string rule = "avscan.score";
                if (avscan_result_detection_count(result.get()) > 0) rule = text(avscan_result_detection_name(result.get(), 0));
                std::string message = text(avscan_result_message(result.get()));
                if (message.empty()) message = std::string("AVScan: ") + statusName(status);
                data.set("severity", json::Value::string(infected ? "critical" : "medium"));
                data.set("rule", json::Value::string(rule));
                data.set("message", json::Value::string(message));
                rt_.event("antivirus.threat", std::move(data));
            }
        }
        std::string summary = "scanned " + std::to_string(files.size()) + " files, flagged " + std::to_string(flagged) +
                              ", errors " + std::to_string(errors);
        if (truncated) summary += " (stopped at the limit of " + std::to_string(kMaxFiles) + " files)";
        rt_.log(summary);
        return Outcome{};
    }

private:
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
    rt.command("scan.file", [&module](const json::Value& args) { return module.scanFiles(args); });
    return rt.run();
}
