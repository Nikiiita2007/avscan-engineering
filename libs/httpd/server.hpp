// Linux server: one epoll event loop plus std::async request tasks limited by a counting semaphore.
//
// Model (variant 10):
//  - The event loop thread owns accept() and readiness notification (epoll, EPOLLONESHOT).
//  - A semaphore slot is held only while ONE connection is being processed, not for its whole life,
//    so idle keep-alive connections do not use slots. With N slots at most N tasks run at once.
//  - Each task is std::async(std::launch::async, ...). Its future is kept in a registry and joined on shutdown.
//  - Storage uses std::shared_mutex (see store.hpp).
#pragma once
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <future>
#include <memory>
#include <mutex>
#include <semaphore>
#include <thread>
#include <unordered_map>

#include "api.hpp"

namespace avhttpd {

struct ServerOptions {
  std::string host = "127.0.0.1";
  std::uint16_t port = 8080;
  unsigned threads = 8;           // semaphore slots = maximum concurrently running request tasks
  std::size_t max_conns = 20000;  // above this new connections get 503 and are closed
  int idle_ms = 30000;            // idle keep-alive connections are closed after this time
};

class Server {
 public:
  explicit Server(ServerOptions o) : opt_(std::move(o)), slots_(opt_.threads == 0 ? 1 : opt_.threads) {}
  Server(const Server&) = delete;
  Server& operator=(const Server&) = delete;
  ~Server() {
    if (lfd_ >= 0) ::close(lfd_);
    if (ep_ >= 0) ::close(ep_);
  }

  bool start(std::string& err) {
    lfd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd_ < 0) return fail(err, "socket");
    int one = 1;
    ::setsockopt(lfd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(opt_.port);
    if (::inet_pton(AF_INET, opt_.host.c_str(), &a.sin_addr) != 1) {
      err = "bad host address: " + opt_.host;
      return false;
    }
    if (::bind(lfd_, reinterpret_cast<sockaddr*>(&a), sizeof a) < 0) return fail(err, "bind");
    if (::listen(lfd_, 4096) < 0) return fail(err, "listen");
    socklen_t len = sizeof a;
    if (::getsockname(lfd_, reinterpret_cast<sockaddr*>(&a), &len) == 0) port_ = ntohs(a.sin_port);
    ep_ = ::epoll_create1(EPOLL_CLOEXEC);
    if (ep_ < 0) return fail(err, "epoll_create1");
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.fd = lfd_;
    if (::epoll_ctl(ep_, EPOLL_CTL_ADD, lfd_, &ev) < 0) return fail(err, "epoll_ctl");
    return true;
  }

  std::uint16_t port() const { return port_; }
  ItemStore& store() { return store_; }

  // Async-signal-safe: only an atomic store.
  void request_stop() noexcept { stop_.store(true); }

  // Blocks until request_stop(); then finishes running requests and joins every task.
  void run() {
    constexpr int kMaxEvents = 128;
    epoll_event evs[kMaxEvents];
    auto last_idle_scan = now_ms();
    while (!stop_.load()) {
      int n = ::epoll_wait(ep_, evs, kMaxEvents, 100);
      if (n < 0) {
        if (errno == EINTR) continue;
        break;
      }
      for (int i = 0; i < n && !stop_.load(); ++i) {
        if (evs[i].data.fd == lfd_) accept_all();
        else dispatch(evs[i].data.fd);
      }
      reap_futures();
      auto t = now_ms();
      if (t - last_idle_scan >= 1000) {
        close_idle(t);
        last_idle_scan = t;
      }
    }
    shutdown();
  }

 private:
  struct Conn {
    int fd = -1;
    std::string buf;
    std::atomic<std::int64_t> last_ms{0};
    std::atomic<bool> busy{false};
    ~Conn() {
      if (fd >= 0) ::close(fd);
    }
  };
  using ConnPtr = std::shared_ptr<Conn>;

  // Returns the semaphore slot even if the task throws.
  class SlotGuard {
   public:
    explicit SlotGuard(std::counting_semaphore<>* s) : s_(s) {}
    SlotGuard(SlotGuard&& o) noexcept : s_(std::exchange(o.s_, nullptr)) {}
    SlotGuard(const SlotGuard&) = delete;
    SlotGuard& operator=(const SlotGuard&) = delete;
    ~SlotGuard() {
      if (s_) s_->release();
    }

   private:
    std::counting_semaphore<>* s_;
  };

  static std::int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
  }
  static bool fail(std::string& err, const char* what) {
    err = std::string(what) + ": " + std::strerror(errno);
    return false;
  }

  void accept_all() {
    for (;;) {
      int fd = ::accept4(lfd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
      if (fd < 0) {
        if (errno == EINTR) continue;
        if (errno == EMFILE || errno == ENFILE) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        return;
      }
      int one = 1;
      ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
      auto c = std::make_shared<Conn>();
      c->fd = fd;  // from now on the Conn owns the descriptor
      c->last_ms = now_ms();
      bool over = false;
      {
        std::lock_guard lk(conns_mu_);
        if (conns_.size() >= opt_.max_conns) over = true;
        else conns_[fd] = c;
      }
      if (over) {
        static const char k503[] =
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\nRetry-After: 1\r\n\r\n";
        (void)::send(fd, k503, sizeof k503 - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
        continue;  // c goes out of scope and closes fd
      }
      if (!arm(fd, EPOLL_CTL_ADD)) drop(c);
    }
  }

  bool arm(int fd, int op) {
    epoll_event ev{};
    ev.events = EPOLLIN | EPOLLRDHUP | EPOLLONESHOT;
    ev.data.fd = fd;
    return ::epoll_ctl(ep_, op, fd, &ev) == 0;
  }

  void drop(const ConnPtr& c) {
    std::lock_guard lk(conns_mu_);
    auto it = conns_.find(c->fd);
    if (it != conns_.end() && it->second == c) conns_.erase(it);
  }

  void dispatch(int fd) {
    ConnPtr c;
    {
      std::lock_guard lk(conns_mu_);
      auto it = conns_.find(fd);
      if (it == conns_.end()) return;
      c = it->second;
    }
    // acquire pairs with the release store in serve(): the previous task's writes to c->buf are visible
    c->busy.exchange(true, std::memory_order_acq_rel);
    // Blocking acquire (in short steps): when all slots are taken the loop waits, requests queue in the kernel.
    while (!slots_.try_acquire_for(std::chrono::milliseconds(50))) {
      if (stop_.load()) {
        drop(c);
        return;
      }
      reap_futures();
    }
    SlotGuard guard(&slots_);
    try {
      auto fut = std::async(std::launch::async, [this, c, g = std::move(guard)]() mutable {
        SlotGuard local = std::move(g);  // released when the task body ends, not when the future is destroyed
        serve(c);
      });
      std::lock_guard lk(futs_mu_);
      futs_.push_back(std::move(fut));
    } catch (...) {
      drop(c);  // could not start a thread: close this connection, keep the server alive
    }
  }

  void reap_futures() {
    std::lock_guard lk(futs_mu_);
    std::erase_if(futs_, [](std::future<void>& f) { return f.wait_for(std::chrono::seconds(0)) == std::future_status::ready; });
  }

  void close_idle(std::int64_t t) {
    std::lock_guard lk(conns_mu_);
    for (auto it = conns_.begin(); it != conns_.end();) {
      if (!it->second->busy.load() && t - it->second->last_ms.load() > opt_.idle_ms) it = conns_.erase(it);
      else ++it;
    }
  }

  void shutdown() {
    if (lfd_ >= 0) {
      ::close(lfd_);
      lfd_ = -1;
    }
    std::vector<std::future<void>> fs;
    {
      std::lock_guard lk(futs_mu_);
      fs.swap(futs_);
    }
    for (auto& f : fs) f.get();
    {
      std::lock_guard lk(conns_mu_);
      conns_.clear();
    }
    ::close(ep_);
    ep_ = -1;
  }

  void serve(const ConnPtr& c) {
    bool keep = false;
    try {
      keep = process(*c);
    } catch (...) {
      keep = false;
    }
    if (keep && !stop_.load()) {
      c->last_ms = now_ms();
      c->busy = false;
      if (!arm(c->fd, EPOLL_CTL_MOD)) drop(c);
    } else {
      drop(c);
    }
  }

  static bool send_all(int fd, const std::string& data) {
    std::size_t off = 0;
    while (off < data.size()) {
      ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
      if (n > 0) {
        off += static_cast<std::size_t>(n);
        continue;
      }
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        pollfd p{fd, POLLOUT, 0};
        if (::poll(&p, 1, 5000) <= 0) return false;
        continue;
      }
      return false;
    }
    return true;
  }

  // Returns true if the connection should stay open.
  bool process(Conn& c) {
    constexpr std::size_t kMaxBuffered = 2 * 1024 * 1024;
    char tmp[16384];
    bool peer_closed = false;
    for (;;) {
      ssize_t n = ::recv(c.fd, tmp, sizeof tmp, MSG_DONTWAIT);
      if (n > 0) {
        c.buf.append(tmp, static_cast<std::size_t>(n));
        if (c.buf.size() > kMaxBuffered) break;
        continue;
      }
      if (n == 0) {
        peer_closed = true;
        break;
      }
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      return false;
    }
    for (;;) {
      Request req;
      std::string err;
      ParseStatus st = parse_request(c.buf, req, err);
      if (st == ParseStatus::Incomplete) break;
      if (st == ParseStatus::Error) {
        send_all(c.fd, serialize_response(make_error(400, err), false));
        return false;
      }
      Response resp = handle_request(req, store_);
      bool ka = req.keep_alive && !stop_.load() && !peer_closed;
      if (!send_all(c.fd, serialize_response(resp, ka)) || !ka) return false;
    }
    return !peer_closed;
  }

  ServerOptions opt_;
  std::counting_semaphore<> slots_;
  ItemStore store_;
  int lfd_ = -1;
  int ep_ = -1;
  std::uint16_t port_ = 0;
  std::atomic<bool> stop_{false};
  std::mutex conns_mu_;
  std::unordered_map<int, ConnPtr> conns_;
  std::mutex futs_mu_;
  std::vector<std::future<void>> futs_;
};

}  // namespace avhttpd
