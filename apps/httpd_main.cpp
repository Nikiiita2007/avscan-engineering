// ./server --port 8080 --threads 8 [--host 127.0.0.1] [--max-conns N] [--idle-ms N]
#include <sys/resource.h>

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "server.hpp"

namespace {
avhttpd::Server* g_server = nullptr;
void on_signal(int) {
  if (g_server) g_server->request_stop();
}

bool parse_num(const char* s, unsigned long long max, unsigned long long& out) {
  if (!s || !*s) return false;
  char* end = nullptr;
  errno = 0;
  unsigned long long v = std::strtoull(s, &end, 10);
  if (errno != 0 || *end != '\0' || v > max || s[0] == '-') return false;
  out = v;
  return true;
}

void usage(FILE* f) {
  std::fprintf(f, "usage: server --port N --threads N [--host IPV4] [--max-conns N] [--idle-ms N]\n");
}
}  // namespace

int main(int argc, char** argv) {
  avhttpd::ServerOptions opt;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    auto next = [&]() -> const char* { return i + 1 < argc ? argv[++i] : nullptr; };
    unsigned long long v = 0;
    if (a == "--help" || a == "-h") {
      usage(stdout);
      return 0;
    } else if (a == "--port") {
      if (!parse_num(next(), 65535, v)) { usage(stderr); return 2; }
      opt.port = static_cast<std::uint16_t>(v);
    } else if (a == "--threads") {
      if (!parse_num(next(), 4096, v) || v == 0) { usage(stderr); return 2; }
      opt.threads = static_cast<unsigned>(v);
    } else if (a == "--max-conns") {
      if (!parse_num(next(), 10000000, v) || v == 0) { usage(stderr); return 2; }
      opt.max_conns = static_cast<std::size_t>(v);
    } else if (a == "--idle-ms") {
      if (!parse_num(next(), 3600000, v) || v == 0) { usage(stderr); return 2; }
      opt.idle_ms = static_cast<int>(v);
    } else if (a == "--host") {
      const char* h = next();
      if (!h) { usage(stderr); return 2; }
      opt.host = h;
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", a.c_str());
      usage(stderr);
      return 2;
    }
  }

  rlimit rl{};
  if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < rl.rlim_max) {
    rl.rlim_cur = rl.rlim_max;
    setrlimit(RLIMIT_NOFILE, &rl);
  }

  avhttpd::Server server(opt);
  std::string err;
  if (!server.start(err)) {
    std::fprintf(stderr, "cannot start: %s\n", err.c_str());
    return 1;
  }
  g_server = &server;
  struct sigaction sa;
  std::memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);
  std::signal(SIGPIPE, SIG_IGN);

  std::fprintf(stderr, "listening on %s:%u, threads=%u\n", opt.host.c_str(), server.port(), opt.threads);
  server.run();
  std::fprintf(stderr, "stopped\n");
  return 0;
}
