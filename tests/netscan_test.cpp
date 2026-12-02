// Tests for libs/netscan: parsers, scope check and a scan of a local listening socket.
#include "netscan.hpp"

#include <atomic>
#include <cstdio>

namespace ns = av::netscan;

static int failures = 0;
#define CHECK(c)                                                  \
    do {                                                          \
        if (!(c)) {                                               \
            std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); \
            ++failures;                                           \
        }                                                         \
    } while (0)

int main() {
    ns::Winsock ws;
    CHECK(ws.ok());

    std::uint32_t ip = 0;
    CHECK(ns::parseIPv4("192.168.1.10", ip) && ip == 0xC0A8010Au);
    CHECK(!ns::parseIPv4("256.1.1.1", ip));
    CHECK(!ns::parseIPv4("1.2.3", ip));
    CHECK(!ns::parseIPv4("1.2.3.4.5", ip));
    CHECK(!ns::parseIPv4("a.b.c.d", ip));
    CHECK(ns::ipToString(0x7F000001u) == "127.0.0.1");

    std::vector<std::uint16_t> ports;
    std::string err;
    CHECK(ns::parsePorts("80,22,22,100-102", ports, err));
    CHECK(ports.size() == 5 && ports.front() == 22 && ports.back() == 102);
    CHECK(!ns::parsePorts("0", ports, err));
    CHECK(!ns::parsePorts("70000", ports, err));
    CHECK(!ns::parsePorts("10-5", ports, err));
    CHECK(!ns::parsePorts("", ports, err));

    std::vector<std::uint32_t> hosts;
    CHECK(ns::parseTargets("10.0.0.5", hosts, 100, err) && hosts.size() == 1);
    CHECK(ns::parseTargets("10.0.0.1-10", hosts, 100, err) && hosts.size() == 10);
    CHECK(ns::parseTargets("10.0.0.0/30", hosts, 100, err) && hosts.size() == 2);
    CHECK(ns::parseTargets("10.0.0.1,10.0.0.2", hosts, 100, err) && hosts.size() == 2);
    CHECK(!ns::parseTargets("10.0.0.0/8", hosts, 100, err));
    CHECK(!ns::parseTargets("10.0.0.0/16", hosts, 100, err));
    CHECK(!ns::parseTargets("10.0.0.9-3", hosts, 100, err));

    CHECK(ns::isPrivateOrLoopback(0x7F000001u));
    CHECK(ns::isPrivateOrLoopback(0x0A000001u));
    CHECK(ns::isPrivateOrLoopback(0xAC100001u));
    CHECK(!ns::isPrivateOrLoopback(0xAC200001u));
    CHECK(ns::isPrivateOrLoopback(0xC0A80001u));
    CHECK(!ns::isPrivateOrLoopback(0x08080808u));

    ns::detail::Sock listener = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(listener != ns::detail::kBad);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(0x7F000001u);
    addr.sin_port = 0;
    CHECK(::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    CHECK(::listen(listener, 4) == 0);
#ifdef _WIN32
    int len = sizeof(addr);
#else
    socklen_t len = sizeof(addr);
#endif
    CHECK(::getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    const std::uint16_t port = ntohs(addr.sin_port);

    ns::Options opt;
    opt.timeoutMs = 1000;
    const ns::PortResult open = ns::probe(0x7F000001u, port, opt);
    CHECK(open.state == ns::PortState::Open);

    std::atomic<bool> cancel{false};
    int openCount = 0;
    const std::size_t done = ns::scan({0x7F000001u}, {port}, opt, cancel, [&](const ns::PortResult& r) {
        if (r.state == ns::PortState::Open) ++openCount;
    });
    CHECK(done == 1 && openCount == 1);

    ns::detail::closeSock(listener);
    const ns::PortResult closed = ns::probe(0x7F000001u, port, opt);
    CHECK(closed.state != ns::PortState::Open);

    if (failures == 0) std::puts("netscan tests passed");
    return failures == 0 ? 0 : 1;
}
