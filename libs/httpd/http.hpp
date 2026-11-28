// HTTP/1.1 request parsing and response serialization (no third-party code).
#pragma once
#include <algorithm>
#include <charconv>
#include <cstddef>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace avhttpd {

struct Request {
  std::string method;
  std::string target;
  std::string path;
  std::string query;
  std::string version;
  std::map<std::string, std::string> headers;  // names lower-cased
  std::string body;
  bool keep_alive = true;
};

struct Response {
  int status = 200;
  std::string body;
  std::vector<std::pair<std::string, std::string>> headers;
};

enum class ParseStatus { Complete, Incomplete, Error };

inline constexpr std::size_t kMaxHeaderBytes = 16 * 1024;
inline constexpr std::size_t kMaxBodyBytes = 1024 * 1024;

inline bool is_token_char(char c) {
  if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return true;
  return std::string_view("!#$%&'*+-.^_`|~").find(c) != std::string_view::npos;
}

inline std::string to_lower(std::string s) {
  for (char& c : s)
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  return s;
}

inline std::string_view trim_ows(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

// Consumes one request from the front of `buf` on Complete. On Error `error` holds a short reason.
inline ParseStatus parse_request(std::string& buf, Request& req, std::string& error) {
  std::size_t lead = 0;
  while (buf.compare(lead, 2, "\r\n") == 0) lead += 2;
  if (lead) buf.erase(0, lead);

  std::size_t end = buf.find("\r\n\r\n");
  if (end == std::string::npos) {
    if (buf.size() > kMaxHeaderBytes) {
      error = "header too large";
      return ParseStatus::Error;
    }
    return ParseStatus::Incomplete;
  }
  if (end > kMaxHeaderBytes) {
    error = "header too large";
    return ParseStatus::Error;
  }
  std::string_view head(buf.data(), end);
  if (head.find('\0') != std::string_view::npos) {
    error = "NUL in header";
    return ParseStatus::Error;
  }

  std::vector<std::string_view> lines;
  for (std::size_t pos = 0; pos <= head.size();) {
    std::size_t nl = head.find("\r\n", pos);
    std::string_view line = head.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
    if (line.find('\n') != std::string_view::npos || line.find('\r') != std::string_view::npos) {
      error = "bare CR or LF";
      return ParseStatus::Error;
    }
    lines.push_back(line);
    if (nl == std::string_view::npos) break;
    pos = nl + 2;
  }

  std::string_view rl = lines[0];
  std::size_t s1 = rl.find(' ');
  std::size_t s2 = s1 == std::string_view::npos ? s1 : rl.find(' ', s1 + 1);
  if (s1 == std::string_view::npos || s2 == std::string_view::npos || s1 == 0 || rl.find(' ', s2 + 1) != std::string_view::npos) {
    error = "bad request line";
    return ParseStatus::Error;
  }
  Request r;
  r.method = std::string(rl.substr(0, s1));
  r.target = std::string(rl.substr(s1 + 1, s2 - s1 - 1));
  r.version = std::string(rl.substr(s2 + 1));
  if (!std::all_of(r.method.begin(), r.method.end(), is_token_char)) {
    error = "bad method";
    return ParseStatus::Error;
  }
  if (r.version != "HTTP/1.1" && r.version != "HTTP/1.0") {
    error = "unsupported version";
    return ParseStatus::Error;
  }
  if (r.target.empty() || r.target[0] != '/' ||
      std::any_of(r.target.begin(), r.target.end(), [](unsigned char c) { return c <= 0x20 || c == 0x7F; })) {
    error = "bad target";
    return ParseStatus::Error;
  }
  std::size_t q = r.target.find('?');
  r.path = r.target.substr(0, q);
  if (q != std::string::npos) r.query = r.target.substr(q + 1);

  bool have_len = false;
  std::size_t content_len = 0;
  for (std::size_t i = 1; i < lines.size(); ++i) {
    std::string_view line = lines[i];
    if (line.empty() || line[0] == ' ' || line[0] == '\t') {
      error = "bad header line";
      return ParseStatus::Error;
    }
    std::size_t colon = line.find(':');
    if (colon == std::string_view::npos || colon == 0) {
      error = "bad header line";
      return ParseStatus::Error;
    }
    std::string_view name = line.substr(0, colon);
    if (!std::all_of(name.begin(), name.end(), is_token_char)) {
      error = "bad header name";
      return ParseStatus::Error;
    }
    std::string lname = to_lower(std::string(name));
    std::string value(trim_ows(line.substr(colon + 1)));
    if (lname == "transfer-encoding") {
      error = "transfer-encoding not supported";
      return ParseStatus::Error;
    }
    if (lname == "content-length") {
      std::size_t v = 0;
      if (value.empty() || value.size() > 12) {
        error = "bad content-length";
        return ParseStatus::Error;
      }
      auto res = std::from_chars(value.data(), value.data() + value.size(), v);
      if (res.ec != std::errc() || res.ptr != value.data() + value.size()) {
        error = "bad content-length";
        return ParseStatus::Error;
      }
      if (have_len && v != content_len) {
        error = "conflicting content-length";
        return ParseStatus::Error;
      }
      if (v > kMaxBodyBytes) {
        error = "body too large";
        return ParseStatus::Error;
      }
      have_len = true;
      content_len = v;
    }
    auto it = r.headers.find(lname);
    if (it == r.headers.end()) r.headers.emplace(std::move(lname), std::move(value));
    else it->second += ", " + value;
  }

  r.keep_alive = r.version == "HTTP/1.1";
  auto conn = r.headers.find("connection");
  if (conn != r.headers.end()) {
    std::string v = to_lower(conn->second);
    if (v.find("close") != std::string::npos) r.keep_alive = false;
    else if (v.find("keep-alive") != std::string::npos) r.keep_alive = true;
  }

  std::size_t total = end + 4 + content_len;
  if (buf.size() < total) return ParseStatus::Incomplete;
  r.body = buf.substr(end + 4, content_len);
  buf.erase(0, total);
  req = std::move(r);
  return ParseStatus::Complete;
}

inline const char* reason_phrase(int status) {
  switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 400: return "Bad Request";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default: return "Unknown";
  }
}

inline std::string serialize_response(const Response& r, bool keep_alive) {
  std::string out = "HTTP/1.1 " + std::to_string(r.status) + " " + reason_phrase(r.status) + "\r\n";
  if (r.status != 204) {
    out += "Content-Type: application/json\r\nContent-Length: " + std::to_string(r.body.size()) + "\r\n";
  }
  out += keep_alive ? "Connection: keep-alive\r\n" : "Connection: close\r\n";
  for (const auto& h : r.headers) out += h.first + ": " + h.second + "\r\n";
  out += "\r\n";
  if (r.status != 204) out += r.body;
  return out;
}

}  // namespace avhttpd
