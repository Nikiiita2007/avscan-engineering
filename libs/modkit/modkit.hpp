#pragma once
// Runtime for C++ modules of the Rust orchestrator: protocol loop over stdin/stdout, command workers and
// command_roots checks. Spec: docs/MODULES.md and docs/rust/COMMANDS.md.
#include "protocol.hpp"

#include <algorithm>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <istream>
#include <map>
#include <mutex>
#include <optional>
#include <ostream>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace av::modkit {

namespace fs = std::filesystem;
namespace json = av::json;
using av::host::Message;

struct Outcome {
    bool ok = true;
    std::string error;
    json::Value data{};
};

inline std::string toUtf8(const fs::path& p) {
    const auto u = p.u8string();
    return std::string(u.begin(), u.end());
}

inline fs::path fromUtf8(const std::string& s) { return fs::path(std::u8string(s.begin(), s.end())); }

// Comparable form of a path: forward slashes, ASCII-lowercase on Windows.
inline std::string foldPath(const fs::path& p) {
    const auto u = p.generic_u8string();
    std::string s(u.begin(), u.end());
#ifdef _WIN32
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
#endif
    return s;
}

// Absolute path with symlinks and ".." resolved (the tail may not exist). nullopt for relative or bad input.
inline std::optional<fs::path> resolvePath(const std::string& text) {
    if (text.empty() || text.size() > 4096) return std::nullopt;
    if (std::find(text.begin(), text.end(), char(0)) != text.end()) return std::nullopt;
    const fs::path p = fromUtf8(text);
    if (!p.is_absolute()) return std::nullopt;
    std::error_code ec;
    fs::path r = fs::weakly_canonical(p, ec);
    if (ec) return std::nullopt;
    return r;
}

// True if the resolved path is a root itself or lies below one. No roots means nothing is allowed.
inline bool insideRoots(const fs::path& resolved, const std::vector<fs::path>& roots) {
    const std::string target = foldPath(resolved);
    for (const auto& root : roots) {
        std::string base = foldPath(root);
        while (base.size() > 1 && base.back() == '/') base.pop_back();
        if (target == base) return true;
        if (target.size() > base.size() && target.compare(0, base.size(), base) == 0 &&
            (base.back() == '/' || target[base.size()] == '/'))
            return true;
    }
    return false;
}

// Reads config.command_roots (array of absolute paths). A missing key gives no roots.
inline bool parseRoots(const json::Value& config, std::vector<fs::path>& roots, std::string& error) {
    const json::Value* list = config.find("command_roots");
    if (!list) return true;
    if (!list->isArray()) {
        error = "command_roots must be an array of strings";
        return false;
    }
    for (const auto& item : list->items) {
        std::optional<fs::path> r;
        if (item.isString()) r = resolvePath(item.s);
        if (!r) {
            error = "command_roots has a bad entry: use absolute paths";
            return false;
        }
        roots.push_back(*r);
    }
    return true;
}

class Runtime {
public:
    using StartFn = std::function<bool(const json::Value&, std::string&)>;
    using CommandFn = std::function<Outcome(const json::Value&)>;
    using StopFn = std::function<void()>;

    Runtime(std::string id, std::string version, std::istream& in, std::ostream& out)
        : id_(std::move(id)), version_(std::move(version)), in_(in), out_(out) {}
    Runtime(const Runtime&) = delete;
    Runtime& operator=(const Runtime&) = delete;

    void onStart(StartFn fn) { start_ = std::move(fn); }
    // Called once before the module exits (stop, end of input or a failed start). Background work must end here.
    void onStop(StopFn fn) { stop_ = std::move(fn); }
    // The command name must be a capability of the manifest.
    void command(const std::string& name, CommandFn fn) { commands_[name] = std::move(fn); }

    // Thread-safe: any worker may publish events and logs.
    bool send(Message m) {
        m.module = id_;
        const auto frame = av::host::encodeFrame(m);
        if (!frame) return false;
        std::lock_guard<std::mutex> lock(writeMutex_);
        out_.write(frame->data(), static_cast<std::streamsize>(frame->size()));
        out_.flush();
        return static_cast<bool>(out_);
    }

    void event(const std::string& topic, json::Value data) {
        Message m;
        m.type = "event";
        m.payload.set("topic", json::Value::string(topic));
        m.payload.set("data", std::move(data));
        send(std::move(m));
    }
    void log(const std::string& text) { sendText("log", text); }
    void error(const std::string& text) { sendText("error", text); }

    // Runs until stop or end of input. Returns the process exit code.
    int run() {
        for (;;) {
            Message m;
            std::string err;
            const Read r = readFrame(m, err);
            if (r == Read::Eof) {
                shutdown();
                return 0;
            }
            if (r == Read::Bad) {
                error("bad frame: " + err);
                shutdown();
                return 1;
            }
            if (m.type == "hello") {
                hello();
            } else if (m.type == "start") {
                if (!handleStart(m)) {
                    shutdown();
                    return 1;
                }
            } else if (m.type == "ping") {
                Message pong;
                pong.type = "pong";
                pong.id = m.id;
                send(std::move(pong));
            } else if (m.type == "command") {
                handleCommand(m);
            } else if (m.type == "stop") {
                shutdown();
                Message done;
                done.type = "stopped";
                send(std::move(done));
                return 0;
            }
        }
    }

private:
    enum class Read { Frame, Eof, Bad };

    Read readFrame(Message& out, std::string& err) {
        unsigned char head[4];
        in_.read(reinterpret_cast<char*>(head), 4);
        if (in_.gcount() == 0) return Read::Eof;
        if (in_.gcount() != 4) {
            err = "truncated frame header";
            return Read::Bad;
        }
        const std::uint32_t len = static_cast<std::uint32_t>(head[0]) | (static_cast<std::uint32_t>(head[1]) << 8) |
                                  (static_cast<std::uint32_t>(head[2]) << 16) | (static_cast<std::uint32_t>(head[3]) << 24);
        if (len == 0 || len > av::host::kMaxFrameBytes) {
            err = "invalid frame length";
            return Read::Bad;
        }
        std::string frame(4 + static_cast<std::size_t>(len), char(0));
        for (std::size_t k = 0; k < 4; ++k) frame[k] = static_cast<char>(head[k]);
        in_.read(&frame[4], static_cast<std::streamsize>(len));
        if (in_.gcount() != static_cast<std::streamsize>(len)) {
            err = "truncated frame";
            return Read::Bad;
        }
        av::host::FrameReader reader;
        reader.feed(frame.data(), frame.size());
        if (reader.next(out) != av::host::FrameReader::Status::Frame) {
            err = reader.error();
            return Read::Bad;
        }
        return Read::Frame;
    }

    void sendText(const char* type, const std::string& text) {
        Message m;
        m.type = type;
        m.payload.set("message", json::Value::string(text));
        send(std::move(m));
    }

    void hello() {
        Message ack;
        ack.type = "hello_ack";
        ack.payload.set("api_version", json::Value::integer(1));
        ack.payload.set("module_version", json::Value::string(version_));
        json::Value caps = json::Value::array();
        for (const auto& entry : commands_) caps.push(json::Value::string(entry.first));
        ack.payload.set("capabilities", std::move(caps));
        send(std::move(ack));
    }

    bool handleStart(const Message& m) {
        json::Value config = json::Value::object();
        if (const json::Value* c = m.payload.find("config"); c && c->isObject()) config = *c;
        const long long threads = config.getInt("threads", 0);
        if (threads >= 1 && threads <= 4) maxWorkers_ = static_cast<std::size_t>(threads);
        std::string error;
        if (start_ && !start_(config, error)) {
            sendText("error", error.empty() ? std::string("start failed") : error);
            return false;
        }
        started_ = true;
        Message ok;
        ok.type = "started";
        send(std::move(ok));
        return true;
    }

    void sendResult(const std::string& id, const Outcome& outcome) {
        Message r;
        r.type = "command_result";
        r.id = id;
        r.payload.set("ok", json::Value::boolean(outcome.ok));
        if (!outcome.ok) r.payload.set("error", json::Value::string(outcome.error));
        if (outcome.data.isObject()) r.payload.set("data", outcome.data);
        send(std::move(r));
    }

    void handleCommand(const Message& m) {
        const std::string name = m.payload.getString("name");
        json::Value args = json::Value::object();
        if (const json::Value* a = m.payload.find("args"); a && a->isObject()) args = *a;
        if (!started_) {
            sendResult(m.id, Outcome{false, "the module is not started"});
            return;
        }
        const auto it = commands_.find(name);
        if (it == commands_.end()) {
            sendResult(m.id, Outcome{false, "unknown command '" + name + "'"});
            return;
        }
        std::vector<std::thread> finished;
        bool full = false;
        {
            std::lock_guard<std::mutex> lock(workMutex_);
            if (active_ >= maxWorkers_) {
                full = true;
            } else {
                if (active_ == 0) finished.swap(threads_);
                ++active_;
            }
        }
        for (auto& t : finished) t.join();
        if (full) {
            sendResult(m.id, Outcome{false, "too many scans are running"});
            return;
        }
        std::thread worker([this, fn = it->second, args = std::move(args), id = m.id]() {
            Outcome outcome;
            try {
                outcome = fn(args);
            } catch (const std::exception& e) {
                outcome = Outcome{false, e.what()};
            } catch (...) {
                outcome = Outcome{false, "unexpected failure"};
            }
            sendResult(id, outcome);
            {
                std::lock_guard<std::mutex> lock(workMutex_);
                --active_;
            }
            cv_.notify_all();
        });
        std::lock_guard<std::mutex> lock(workMutex_);
        threads_.push_back(std::move(worker));
    }

    // Ends background work (the stop hook) and waits for running commands, so that every result is
    // sent before "stopped".
    void shutdown() {
        if (stop_) stop_();
        drain();
    }

    void drain() {
        std::vector<std::thread> finished;
        {
            std::unique_lock<std::mutex> lock(workMutex_);
            cv_.wait(lock, [this] { return active_ == 0; });
            finished.swap(threads_);
        }
        for (auto& t : finished) t.join();
    }

    std::string id_, version_;
    std::istream& in_;
    std::ostream& out_;
    StartFn start_;
    StopFn stop_;
    std::map<std::string, CommandFn> commands_;
    std::size_t maxWorkers_ = 2;
    bool started_ = false;
    std::mutex writeMutex_;
    std::mutex workMutex_;
    std::condition_variable cv_;
    std::size_t active_ = 0;
    std::vector<std::thread> threads_;
};

} // namespace av::modkit
