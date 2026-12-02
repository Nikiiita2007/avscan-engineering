// avnetscan: TCP connect port scanner. CLI by default; with --module it speaks the orchestrator protocol
// over stdin/stdout (commands scan.start and scan.stop). In module mode stdout carries protocol frames only.
// Scan only networks you own or have permission to test.
#include "modkit.hpp"
#include "netscan.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

namespace {

namespace ns = av::netscan;
namespace json = av::json;
using av::modkit::Outcome;

constexpr const char* kVersion = "0.1.0";

std::string jsonEscape(const std::string& s) {
    std::string o;
    for (char c : s) {
        if (c == '"' || c == '\\') {
            o += '\\';
            o += c;
        } else if (static_cast<unsigned char>(c) < 32) {
            o += ' ';
        } else {
            o += c;
        }
    }
    return o;
}

bool inScope(const std::vector<std::uint32_t>& hosts, bool allowPublic, std::string& error) {
    if (allowPublic) return true;
    for (auto h : hosts) {
        if (!ns::isPrivateOrLoopback(h)) {
            error = ns::ipToString(h) + " is outside loopback/private ranges (public scanning is disabled)";
            return false;
        }
    }
    return true;
}

void usage() {
    std::fputs(
        "avnetscan [options] <targets>\n"
        "  targets: a.b.c.d | a.b.c.d/24 | a.b.c.1-50 (comma separated)\n"
        "  -p <ports>        default 1-1024, e.g. 22,80,443,8000-8100\n"
        "  --timeout <ms>    per-port timeout, default 800\n"
        "  --threads <n>     parallel probes, default 64\n"
        "  --no-banner       do not read banners\n"
        "  --all             also print closed and filtered ports\n"
        "  --json            JSON Lines output\n"
        "  --allow-public    allow non-private targets (only with permission)\n"
        "  --module          run as orchestrator module\n",
        stderr);
}

int runCli(int argc, char** argv) {
    std::string targets, ports = "1-1024", error;
    ns::Options opt;
    bool json = false, all = false, allowPublic = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto need = [&](const char* name) -> const char* {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "%s needs a value\n", name);
                return nullptr;
            }
            return argv[++i];
        };
        if (a == "-p") {
            const char* v = need("-p");
            if (!v) return 2;
            ports = v;
        } else if (a == "--timeout") {
            const char* v = need("--timeout");
            if (!v) return 2;
            opt.timeoutMs = std::max(50, std::min(30000, std::atoi(v)));
        } else if (a == "--threads") {
            const char* v = need("--threads");
            if (!v) return 2;
            opt.concurrency = std::max(1, std::min(512, std::atoi(v)));
        } else if (a == "--no-banner") {
            opt.grabBanner = false;
        } else if (a == "--all") {
            all = true;
        } else if (a == "--json") {
            json = true;
        } else if (a == "--allow-public") {
            allowPublic = true;
        } else if (a == "-h" || a == "--help") {
            usage();
            return 0;
        } else if (!a.empty() && a[0] != '-') {
            targets += (targets.empty() ? "" : ",") + a;
        } else {
            std::fprintf(stderr, "unknown option %s\n", a.c_str());
            usage();
            return 2;
        }
    }
    if (targets.empty()) {
        usage();
        return 2;
    }
    std::vector<std::uint32_t> hosts;
    std::vector<std::uint16_t> portList;
    if (!ns::parseTargets(targets, hosts, 4096, error) || !ns::parsePorts(ports, portList, error) ||
        !inScope(hosts, allowPublic, error)) {
        std::fprintf(stderr, "error: %s\n", error.c_str());
        return 2;
    }
    if (hosts.size() * portList.size() > ns::kMaxJobs) {
        std::fputs("error: too many probes\n", stderr);
        return 2;
    }
    ns::Winsock ws;
    if (!ws.ok()) {
        std::fputs("error: Winsock init failed\n", stderr);
        return 1;
    }
    std::atomic<bool> cancel{false};
    std::size_t open = 0;
    ns::scan(hosts, portList, opt, cancel, [&](const ns::PortResult& r) {
        const bool isOpen = r.state == ns::PortState::Open;
        if (isOpen) ++open;
        if (!isOpen && !all) return;
        if (json) {
            std::printf("{\"host\":\"%s\",\"port\":%u,\"state\":\"%s\",\"banner\":\"%s\"}\n", ns::ipToString(r.ip).c_str(),
                        static_cast<unsigned>(r.port), ns::stateName(r.state), jsonEscape(r.banner).c_str());
        } else {
            std::printf("%-15s %5u/tcp %-9s %s\n", ns::ipToString(r.ip).c_str(), static_cast<unsigned>(r.port),
                        ns::stateName(r.state), r.banner.c_str());
        }
        std::fflush(stdout);
    });
    if (!json) std::printf("\n%zu open port(s) on %zu host(s)\n", open, hosts.size());
    return 0;
}

class NetscanModule {
public:
    explicit NetscanModule(av::modkit::Runtime& rt) : rt_(rt) {}

    bool start(const json::Value& config, std::string&) {
        allowPublic_ = config.getInt("allow_public", 0) != 0;
        opt_.timeoutMs = static_cast<int>(std::max(50LL, std::min(30000LL, config.getInt("timeout_ms", 800))));
        opt_.concurrency = static_cast<int>(std::max(1LL, std::min(512LL, config.getInt("concurrency", 64))));
        maxHosts_ = static_cast<std::size_t>(std::max(1LL, std::min(65536LL, config.getInt("max_hosts", 1024))));
        rt_.log("netscan ready");
        return true;
    }

    Outcome startScan(const json::Value& args) {
        const json::Value* t = args.find("targets");
        if (!t || !t->isString()) return Outcome{false, "targets must be a string"};
        std::string ports = "1-1024";
        if (const json::Value* p = args.find("ports"); p && p->isString()) ports = p->s;
        std::vector<std::uint32_t> hosts;
        std::vector<std::uint16_t> portList;
        std::string error;
        if (!ns::parseTargets(t->s, hosts, maxHosts_, error) || !ns::parsePorts(ports, portList, error) ||
            !inScope(hosts, allowPublic_, error))
            return Outcome{false, error};
        if (hosts.size() * portList.size() > ns::kMaxJobs) return Outcome{false, "too many probes"};
        if (running_.exchange(true)) return Outcome{false, "a scan is already running"};
        cancel_ = false;
        ns::Winsock ws;
        if (!ws.ok()) {
            running_ = false;
            return Outcome{false, "Winsock init failed"};
        }
        std::size_t open = 0;
        const std::size_t done = ns::scan(
            hosts, portList, opt_, cancel_,
            [&](const ns::PortResult& r) {
                if (r.state != ns::PortState::Open) return;
                ++open;
                json::Value d = json::Value::object();
                d.set("host", json::Value::string(ns::ipToString(r.ip)));
                d.set("port", json::Value::integer(r.port));
                d.set("state", json::Value::string(ns::stateName(r.state)));
                d.set("banner", json::Value::string(r.banner));
                rt_.event("netscan.port", std::move(d));
            },
            [&](std::size_t d, std::size_t total) {
                json::Value p = json::Value::object();
                p.set("done", json::Value::integer(static_cast<long long>(d)));
                p.set("total", json::Value::integer(static_cast<long long>(total)));
                rt_.event("netscan.progress", std::move(p));
            });
        json::Value fin = json::Value::object();
        fin.set("state", json::Value::string(cancel_ ? "stopped" : "finished"));
        fin.set("probes", json::Value::integer(static_cast<long long>(done)));
        fin.set("open", json::Value::integer(static_cast<long long>(open)));
        rt_.event("netscan.done", std::move(fin));
        running_ = false;
        return Outcome{};
    }

    Outcome stopScan(const json::Value&) {
        if (!running_) return Outcome{false, "no scan is running"};
        cancel_ = true;
        return Outcome{};
    }

    void shutdown() { cancel_ = true; }

private:
    av::modkit::Runtime& rt_;
    ns::Options opt_;
    bool allowPublic_ = false;
    std::size_t maxHosts_ = 1024;
    std::atomic<bool> running_{false};
    std::atomic<bool> cancel_{false};
};

int runModule() {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    av::modkit::Runtime rt("netscan", kVersion, std::cin, std::cout);
    NetscanModule module(rt);
    rt.onStart([&module](const json::Value& c, std::string& e) { return module.start(c, e); });
    rt.onStop([&module]() { module.shutdown(); });
    rt.command("scan.start", [&module](const json::Value& a) { return module.startScan(a); });
    rt.command("scan.stop", [&module](const json::Value& a) { return module.stopScan(a); });
    return rt.run();
}

} // namespace

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i)
        if (std::strcmp(argv[i], "--module") == 0) return runModule();
    return runCli(argc, argv);
}
