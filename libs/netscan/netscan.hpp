#pragma once
// TCP connect scanner: target and port parsing, scope check, non-blocking connect with poll, banner grab.
// IPv4 only. Header-only; builds on Windows (Winsock) and POSIX.
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#endif
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace av::netscan {

enum class PortState { Open, Closed, Filtered };

inline const char* stateName(PortState s) {
    switch (s) {
        case PortState::Open: return "open";
        case PortState::Closed: return "closed";
        default: return "filtered";
    }
}

struct PortResult {
    std::uint32_t ip = 0;
    std::uint16_t port = 0;
    PortState state = PortState::Filtered;
    std::string banner;
};

struct Options {
    int timeoutMs = 800;
    int concurrency = 64;
    bool grabBanner = true;
};

constexpr std::size_t kMaxJobs = 1000000;

inline std::string ipToString(std::uint32_t ip) {
    return std::to_string(ip >> 24) + "." + std::to_string((ip >> 16) & 255) + "." + std::to_string((ip >> 8) & 255) +
           "." + std::to_string(ip & 255);
}

inline bool parseIPv4(const std::string& s, std::uint32_t& ip) {
    std::uint32_t v = 0;
    std::size_t i = 0;
    for (int part = 0; part < 4; ++part) {
        unsigned n = 0;
        std::size_t digits = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
            n = n * 10 + static_cast<unsigned>(s[i] - '0');
            if (++digits > 3 || n > 255) return false;
            ++i;
        }
        if (digits == 0) return false;
        v = (v << 8) | n;
        if (part < 3) {
            if (i >= s.size() || s[i] != '.') return false;
            ++i;
        }
    }
    if (i != s.size()) return false;
    ip = v;
    return true;
}

inline bool parseNumber(const std::string& s, unsigned long& out, unsigned long maxValue) {
    if (s.empty() || s.size() > 6) return false;
    unsigned long v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<unsigned long>(c - '0');
    }
    if (v > maxValue) return false;
    out = v;
    return true;
}

inline std::vector<std::string> splitList(const std::string& text) {
    std::vector<std::string> parts;
    std::string cur;
    for (char c : text) {
        if (c == ',' || c == ' ') {
            if (!cur.empty()) parts.push_back(cur);
            cur.clear();
        } else {
            cur += c;
        }
    }
    if (!cur.empty()) parts.push_back(cur);
    return parts;
}

// "22,80,443,1000-1010" -> sorted unique ports.
inline bool parsePorts(const std::string& text, std::vector<std::uint16_t>& ports, std::string& error) {
    ports.clear();
    for (const auto& item : splitList(text)) {
        unsigned long lo = 0, hi = 0;
        const auto dash = item.find('-');
        if (dash == std::string::npos) {
            if (!parseNumber(item, lo, 65535) || lo == 0) {
                error = "bad port: " + item;
                return false;
            }
            hi = lo;
        } else if (!parseNumber(item.substr(0, dash), lo, 65535) || !parseNumber(item.substr(dash + 1), hi, 65535) ||
                   lo == 0 || hi < lo) {
            error = "bad port range: " + item;
            return false;
        }
        for (unsigned long p = lo; p <= hi; ++p) ports.push_back(static_cast<std::uint16_t>(p));
    }
    if (ports.empty()) {
        error = "no ports given";
        return false;
    }
    std::sort(ports.begin(), ports.end());
    ports.erase(std::unique(ports.begin(), ports.end()), ports.end());
    return true;
}

// Items: a.b.c.d, a.b.c.d/16..32, a.b.c.d-e (last octet range). Comma or space separated.
inline bool parseTargets(const std::string& text, std::vector<std::uint32_t>& hosts, std::size_t maxHosts,
                         std::string& error) {
    hosts.clear();
    for (const auto& item : splitList(text)) {
        std::uint32_t ip = 0;
        const auto slash = item.find('/');
        const auto dash = item.find('-');
        std::uint32_t first = 0, last = 0;
        if (slash != std::string::npos) {
            unsigned long prefix = 0;
            if (!parseIPv4(item.substr(0, slash), ip) || !parseNumber(item.substr(slash + 1), prefix, 32) || prefix < 16) {
                error = "bad CIDR (prefix must be 16..32): " + item;
                return false;
            }
            const std::uint32_t mask = prefix == 0 ? 0 : (0xFFFFFFFFu << (32 - prefix));
            first = ip & mask;
            last = first | ~mask;
            if (prefix <= 30) {
                ++first;
                --last;
            }
        } else if (dash != std::string::npos) {
            unsigned long end = 0;
            if (!parseIPv4(item.substr(0, dash), ip) || !parseNumber(item.substr(dash + 1), end, 255) || end < (ip & 255)) {
                error = "bad range: " + item;
                return false;
            }
            first = ip;
            last = (ip & 0xFFFFFF00u) | static_cast<std::uint32_t>(end);
        } else {
            if (!parseIPv4(item, ip)) {
                error = "bad address: " + item;
                return false;
            }
            first = last = ip;
        }
        if (static_cast<std::uint64_t>(last) - first + 1 + hosts.size() > maxHosts) {
            error = "too many hosts (limit " + std::to_string(maxHosts) + ")";
            return false;
        }
        for (std::uint64_t a = first; a <= last; ++a) hosts.push_back(static_cast<std::uint32_t>(a));
    }
    if (hosts.empty()) {
        error = "no targets given";
        return false;
    }
    return true;
}

// Loopback, RFC 1918 and link-local only.
inline bool isPrivateOrLoopback(std::uint32_t ip) {
    const unsigned a = ip >> 24, b = (ip >> 16) & 255;
    return a == 127 || a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 169 && b == 254);
}

class Winsock {
public:
    Winsock() {
#ifdef _WIN32
        WSADATA d;
        ok_ = WSAStartup(MAKEWORD(2, 2), &d) == 0;
#endif
    }
    ~Winsock() {
#ifdef _WIN32
        if (ok_) WSACleanup();
#endif
    }
    Winsock(const Winsock&) = delete;
    Winsock& operator=(const Winsock&) = delete;
    bool ok() const { return ok_; }

private:
#ifdef _WIN32
    bool ok_ = false;
#else
    bool ok_ = true;
#endif
};

namespace detail {

#ifdef _WIN32
using Sock = SOCKET;
constexpr Sock kBad = INVALID_SOCKET;
inline void closeSock(Sock s) { closesocket(s); }
inline bool setNonBlocking(Sock s) {
    u_long on = 1;
    return ioctlsocket(s, FIONBIO, &on) == 0;
}
inline bool inProgress() { return WSAGetLastError() == WSAEWOULDBLOCK; }
inline int pollOne(Sock s, short events, int ms) {
    WSAPOLLFD p{};
    p.fd = s;
    p.events = events;
    return WSAPoll(&p, 1, ms) > 0 ? p.revents : 0;
}
#else
using Sock = int;
constexpr Sock kBad = -1;
inline void closeSock(Sock s) { ::close(s); }
inline bool setNonBlocking(Sock s) {
    const int fl = fcntl(s, F_GETFL, 0);
    return fl >= 0 && fcntl(s, F_SETFL, fl | O_NONBLOCK) == 0;
}
inline bool inProgress() { return errno == EINPROGRESS; }
inline int pollOne(Sock s, short events, int ms) {
    pollfd p{};
    p.fd = s;
    p.events = events;
    return poll(&p, 1, ms) > 0 ? p.revents : 0;
}
#endif

inline std::string printable(const char* data, int n) {
    std::string out;
    for (int i = 0; i < n && out.size() < 200; ++i) {
        const unsigned char c = static_cast<unsigned char>(data[i]);
        if (c == '\r' || c == '\n') break;
        out += (c >= 32 && c < 127) ? static_cast<char>(c) : '.';
    }
    return out;
}

} // namespace detail

inline PortResult probe(std::uint32_t ip, std::uint16_t port, const Options& opt) {
    PortResult r;
    r.ip = ip;
    r.port = port;
    const detail::Sock s = ::socket(AF_INET, SOCK_STREAM, 0);
    if (s == detail::kBad) return r;
    if (!detail::setNonBlocking(s)) {
        detail::closeSock(s);
        return r;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(ip);
    bool connected = ::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
    bool refused = false;
    if (!connected && detail::inProgress()) {
#ifdef _WIN32
        const short want = POLLWRNORM;
#else
        const short want = POLLOUT;
#endif
        const int ev = detail::pollOne(s, want, opt.timeoutMs);
        if (ev != 0) {
            int err = 0;
#ifdef _WIN32
            int len = sizeof(err);
#else
            socklen_t len = sizeof(err);
#endif
            getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len);
            connected = err == 0;
            refused = !connected;
        }
    } else if (!connected) {
        refused = true;
    }
    if (connected) {
        r.state = PortState::Open;
        if (opt.grabBanner) {
#ifdef _WIN32
            const short rd = POLLRDNORM;
#else
            const short rd = POLLIN;
#endif
            if (detail::pollOne(s, rd, (std::min)(opt.timeoutMs, 500)) != 0) {
                char buf[256];
                const int n = ::recv(s, buf, sizeof(buf), 0);
                if (n > 0) r.banner = detail::printable(buf, n);
            }
        }
    } else if (refused) {
        r.state = PortState::Closed;
    }
    detail::closeSock(s);
    return r;
}

using ResultFn = std::function<void(const PortResult&)>;
using ProgressFn = std::function<void(std::size_t done, std::size_t total)>;

// Scans every host x port with a worker pool. Results are delivered one at a time (callbacks are serialized).
// Returns the number of probes finished (less than total when cancelled).
inline std::size_t scan(const std::vector<std::uint32_t>& hosts, const std::vector<std::uint16_t>& ports,
                        const Options& opt, const std::atomic<bool>& cancel, const ResultFn& onResult,
                        const ProgressFn& onProgress = nullptr) {
    const std::size_t total = hosts.size() * ports.size();
    if (total == 0 || total > kMaxJobs) return 0;
    std::atomic<std::size_t> next{0}, done{0};
    std::mutex cbMutex;
    const int workers = (std::max)(1, (std::min)(opt.concurrency, 512));
    auto work = [&]() {
        for (;;) {
            if (cancel) return;
            const std::size_t k = next.fetch_add(1);
            if (k >= total) return;
            const PortResult r = probe(hosts[k / ports.size()], ports[k % ports.size()], opt);
            const std::size_t d = ++done;
            std::lock_guard<std::mutex> lock(cbMutex);
            if (onResult) onResult(r);
            if (onProgress && (d % 64 == 0 || d == total)) onProgress(d, total);
        }
    };
    std::vector<std::thread> pool;
    for (int i = 0; i < workers; ++i) pool.emplace_back(work);
    for (auto& t : pool) t.join();
    return done;
}

} // namespace av::netscan
