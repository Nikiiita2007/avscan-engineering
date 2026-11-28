// Unit and integration tests for the HTTP item server (Linux only).
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>
#include <vector>

#include "server.hpp"

using namespace avhttpd;

static int g_fail = 0;
#define CHECK(c)                                                         \
  do {                                                                   \
    if (!(c)) {                                                          \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);  \
      ++g_fail;                                                          \
    }                                                                    \
  } while (0)

static ParseStatus parse(std::string& buf, Request& r) {
  std::string e;
  return parse_request(buf, r, e);
}

static void test_json() {
  auto o = parse_json_object(R"({"name":"a\u00e9\n","value":-5,"x":null,"f":1.5,"b":true})");
  CHECK(o && o->at("name").as_string() == "a\xc3\xa9\n");
  CHECK(o && o->at("value").as_int() == -5);
  CHECK(o && !o->at("f").is_int());
  CHECK(!parse_json_object("{"));
  CHECK(!parse_json_object("[]"));
  CHECK(!parse_json_object(R"({"a":{"b":1}})"));
  CHECK(!parse_json_object(R"({"a":01})"));
  CHECK(!parse_json_object(R"({"a":99999999999999999999})"));
  CHECK(!parse_json_object(R"({"a":1} x)"));
  CHECK(!parse_json_object("{\"a\":\"\xff\"}"));
  CHECK(!parse_json_object(R"({"a":"\ud800"})"));
  CHECK(parse_json_object(" { } ").has_value());
  CHECK(json_escape("a\"b\\\x01") == "a\\\"b\\\\\\u0001");
}

static void test_parser() {
  Request r;
  std::string b = "GET /items?offset=1 HTTP/1.1\r\nHost: x\r\n\r\n";
  CHECK(parse(b, r) == ParseStatus::Complete && b.empty());
  CHECK(r.method == "GET" && r.path == "/items" && r.query == "offset=1" && r.keep_alive);

  b = "POST /items HTTP/1.1\r\nContent-Length: 5\r\n\r\nab";
  CHECK(parse(b, r) == ParseStatus::Incomplete);
  b += "cde";
  CHECK(parse(b, r) == ParseStatus::Complete && r.body == "abcde" && b.empty());

  b = "GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\nConnection: close\r\n\r\n";
  CHECK(parse(b, r) == ParseStatus::Complete && r.path == "/a");
  CHECK(parse(b, r) == ParseStatus::Complete && r.path == "/b" && !r.keep_alive);

  b = "GET / HTTP/1.0\r\n\r\n";
  CHECK(parse(b, r) == ParseStatus::Complete && !r.keep_alive);

  for (const char* bad : {"GET\r\n\r\n", "GET / HTTP/2\r\n\r\n", "GET x HTTP/1.1\r\n\r\n", "G ET / HTTP/1.1\r\n\r\n",
                          "GET / HTTP/1.1\r\nBad Header: 1\r\n\r\n", "GET / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
                          "GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
                          "GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
                          "GET / HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n", "GET / HTTP/1.1\r\n x: y\r\n\r\n"}) {
    b = bad;
    CHECK(parse(b, r) == ParseStatus::Error);
  }
  b = "GET / HTTP/1.1\r\nX: " + std::string(20000, 'a');
  CHECK(parse(b, r) == ParseStatus::Error);
  b = "GET / HT";
  CHECK(parse(b, r) == ParseStatus::Incomplete);
}

static Response call(ItemStore& s, const char* method, const char* target, const char* body = "") {
  Request r;
  r.method = method;
  r.target = target;
  std::size_t q = r.target.find('?');
  r.path = r.target.substr(0, q);
  if (q != std::string::npos) r.query = r.target.substr(q + 1);
  r.body = body;
  return handle_request(r, s);
}

static void test_api() {
  ItemStore s;
  CHECK(call(s, "GET", "/health").status == 200);
  CHECK(call(s, "POST", "/health").status == 405);
  CHECK(call(s, "GET", "/nope").status == 404);
  CHECK(call(s, "GET", "/items/1").status == 404);
  CHECK(call(s, "GET", "/items/abc").status == 400);
  CHECK(call(s, "POST", "/items", "not json").status == 400);
  CHECK(call(s, "POST", "/items", R"({"value":1})").status == 400);
  CHECK(call(s, "POST", "/items", R"({"name":5})").status == 400);
  Response c = call(s, "POST", "/items", R"({"name":"a","value":10})");
  CHECK(c.status == 201 && c.body == R"({"id":1,"name":"a","value":10,"version":1})");
  CHECK(call(s, "POST", "/items", R"({"name":"b"})").body == R"({"id":2,"name":"b","value":0,"version":1})");
  CHECK(call(s, "GET", "/items?limit=1").body.find("\"total\":2") != std::string::npos);
  CHECK(call(s, "GET", "/items?limit=0").status == 400);
  CHECK(call(s, "GET", "/items?offset=x").status == 400);
  CHECK(call(s, "GET", "/items?offset=5").body.find("\"items\":[]") != std::string::npos);
  CHECK(call(s, "PUT", "/items/1", R"({"name":"z","value":1,"version":9})").status == 409);
  CHECK(call(s, "PUT", "/items/1", R"({"name":"z"})").status == 400);
  CHECK(call(s, "PUT", "/items/1", R"({"name":"z","value":1,"version":1})").body ==
        R"({"id":1,"name":"z","value":1,"version":2})");
  CHECK(call(s, "PATCH", "/items/1", R"({"value":7,"version":1})").status == 409);
  CHECK(call(s, "PATCH", "/items/1", R"({})").status == 400);
  CHECK(call(s, "PATCH", "/items/1", R"({"value":7})").body == R"({"id":1,"name":"z","value":7,"version":3})");
  CHECK(call(s, "POST", "/items/1/increment").body == R"({"id":1,"name":"z","value":8,"version":4})");
  CHECK(call(s, "POST", "/items/1/increment", R"({"delta":-3})").body.find("\"value\":5") != std::string::npos);
  CHECK(call(s, "POST", "/items/1/increment", R"({"delta":"x"})").status == 400);
  CHECK(call(s, "POST", "/items/1/increment", R"({"delta":9223372036854775807})").status == 400);
  CHECK(call(s, "GET", "/items/1/increment").status == 405);
  CHECK(call(s, "POST", "/items/99/increment").status == 404);
  CHECK(call(s, "PATCH", "/items").status == 405);
  CHECK(call(s, "DELETE", "/items/1").status == 204);
  CHECK(call(s, "DELETE", "/items/1").status == 404);
  CHECK(call(s, "GET", "/items/1/x").status == 404);
}

struct Client {
  int fd = -1;
  // Bytes received but not yet consumed: several responses can arrive in one recv().
  mutable std::string pending;
  explicit Client(std::uint16_t port) {
    fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) < 0) {
      ::close(fd);
      fd = -1;
    }
  }
  ~Client() {
    if (fd >= 0) ::close(fd);
  }
  void send(const std::string& s) const { (void)::send(fd, s.data(), s.size(), MSG_NOSIGNAL); }
  // Reads one response; returns status (0 on failure).
  int read_response(std::string& body) const {
    std::string& buf = pending;
    char tmp[4096];
    std::size_t end;
    while ((end = buf.find("\r\n\r\n")) == std::string::npos) {
      ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
      if (n <= 0) return 0;
      buf.append(tmp, static_cast<std::size_t>(n));
    }
    int status = std::atoi(buf.c_str() + 9);
    std::size_t len = 0;
    std::size_t cl = buf.find("Content-Length: ");
    if (cl != std::string::npos && cl < end) len = std::strtoul(buf.c_str() + cl + 16, nullptr, 10);
    while (buf.size() < end + 4 + len) {
      ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
      if (n <= 0) return 0;
      buf.append(tmp, static_cast<std::size_t>(n));
    }
    body = buf.substr(end + 4, len);
    buf.erase(0, end + 4 + len);
    return status;
  }
  int call(const std::string& method, const std::string& path, const std::string& json, std::string& body) const {
    send(method + " " + path + " HTTP/1.1\r\nHost: t\r\nContent-Length: " + std::to_string(json.size()) + "\r\n\r\n" + json);
    return read_response(body);
  }
};

static long extract_value(const std::string& body) {
  std::size_t p = body.find("\"value\":");
  return p == std::string::npos ? -1 : std::strtol(body.c_str() + p + 8, nullptr, 10);
}

static void test_server() {
  ServerOptions opt;
  opt.port = 0;
  opt.threads = 4;
  opt.idle_ms = 2000;
  Server server(opt);
  std::string err;
  CHECK(server.start(err));
  std::thread runner([&] { server.run(); });
  const std::uint16_t port = server.port();
  std::string body;

  {
    Client c(port);
    CHECK(c.fd >= 0);
    CHECK(c.call("GET", "/health", "", body) == 200);
    CHECK(c.call("POST", "/items", R"({"name":"x"})", body) == 201);  // same connection: keep-alive
    CHECK(c.call("GET", "/items/1", "", body) == 200);
    CHECK(c.call("GET", "/missing", "", body) == 404);
    CHECK(c.call("PUT", "/items", "{}", body) == 405);
    c.send("GET /health HTTP/1.1\r\n\r\nGET /items/1 HTTP/1.1\r\n\r\n");  // pipelining
    CHECK(c.read_response(body) == 200);
    CHECK(c.read_response(body) == 200 && body.find("\"id\":1") != std::string::npos);
  }
  {
    Client c(port);  // a broken request must not take the server down
    c.send("garbage\r\n\r\n");
    CHECK(c.read_response(body) == 400);
    Client d(port);
    CHECK(d.call("GET", "/health", "", body) == 200);
  }
  {
    Client c(port);  // request split into small pieces
    std::string req = "POST /items HTTP/1.1\r\nContent-Length: 13\r\n\r\n{\"name\":\"ab\"}";
    for (char ch : req) {
      c.send(std::string(1, ch));
      std::this_thread::sleep_for(std::chrono::microseconds(200));
    }
    CHECK(c.read_response(body) == 201);
  }

  // Exact counting under concurrency: 40 connections x 150 increments with 4 slots.
  std::string counter_id;
  {
    Client c(port);
    CHECK(c.call("POST", "/items", R"({"name":"counter"})", body) == 201);
    counter_id = std::to_string(std::strtoul(body.c_str() + body.find("\"id\":") + 5, nullptr, 10));
  }
  const std::string cpath = "/items/" + counter_id + "/increment";
  constexpr int kClients = 40, kIncs = 150;
  std::atomic<int> bad{0};
  std::vector<std::thread> th;
  for (int i = 0; i < kClients; ++i)
    th.emplace_back([&] {
      Client c(port);
      std::string b;
      for (int k = 0; k < kIncs; ++k)
        if (c.call("POST", cpath, "", b) != 200) ++bad;
    });
  // Parallel DELETE/GET on one object.
  std::thread racer([&] {
    Client c(port);
    std::string b;
    for (int k = 0; k < 200; ++k) {
      int s1 = c.call("POST", "/items", R"({"name":"tmp"})", b);
      std::size_t p = b.find("\"id\":");
      std::string id = s1 == 201 && p != std::string::npos ? std::to_string(std::strtoul(b.c_str() + p + 5, nullptr, 10)) : "0";
      int s2 = c.call("GET", "/items/" + id, "", b);
      int s3 = c.call("DELETE", "/items/" + id, "", b);
      if (s1 != 201 || (s2 != 200 && s2 != 404) || (s3 != 204 && s3 != 404)) ++bad;
    }
  });
  std::thread reader([&] {
    Client c(port);
    std::string b;
    for (int k = 0; k < 200; ++k)
      if (c.call("GET", "/items?limit=50", "", b) != 200) ++bad;
  });
  for (auto& t : th) t.join();
  racer.join();
  reader.join();
  CHECK(bad.load() == 0);
  {
    Client c(port);
    CHECK(c.call("GET", "/items/" + counter_id, "", body) == 200);
    CHECK(extract_value(body) == kClients * kIncs);
  }

  // Shutdown with an open idle connection must finish promptly.
  Client idle(port);
  CHECK(idle.call("GET", "/health", "", body) == 200);
  auto t0 = std::chrono::steady_clock::now();
  server.request_stop();
  runner.join();
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
  CHECK(ms < 3000);
}

int main() {
  test_json();
  test_parser();
  test_api();
  test_server();
  if (g_fail) {
    std::fprintf(stderr, "%d check(s) failed\n", g_fail);
    return 1;
  }
  std::puts("httpd tests passed");
  return 0;
}
