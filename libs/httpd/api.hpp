// Routing and handlers for the eight item endpoints. Independent of sockets, so it can be unit-tested.
#pragma once
#include <charconv>
#include <string>
#include <string_view>

#include "http.hpp"
#include "json.hpp"
#include "store.hpp"

namespace avhttpd {

inline Response make_json(int status, std::string body) {
  Response r;
  r.status = status;
  r.body = std::move(body);
  return r;
}

inline Response make_error(int status, std::string_view msg) {
  return make_json(status, "{\"error\":\"" + json_escape(msg) + "\"}");
}

inline std::string item_json(const Item& it) {
  return "{\"id\":" + std::to_string(it.id) + ",\"name\":\"" + json_escape(it.name) +
         "\",\"value\":" + std::to_string(it.value) + ",\"version\":" + std::to_string(it.version) + "}";
}

inline Response method_not_allowed(std::string allow) {
  Response r = make_error(405, "method not allowed");
  r.headers.emplace_back("Allow", std::move(allow));
  return r;
}

inline bool parse_u64(std::string_view s, std::uint64_t& out) {
  if (s.empty() || s.size() > 20) return false;
  auto r = std::from_chars(s.data(), s.data() + s.size(), out);
  return r.ec == std::errc() && r.ptr == s.data() + s.size();
}

inline constexpr std::size_t kMaxNameBytes = 256;
inline constexpr std::size_t kMaxListLimit = 1000;
inline constexpr std::size_t kDefaultListLimit = 100;

namespace detail {

// Returns an error message, or empty on success. `out` stays unset when the key is absent.
inline std::string read_name(const JsonObject& o, std::optional<std::string>& out) {
  auto f = o.find("name");
  if (f == o.end()) return "";
  if (!f->second.is_string()) return "name must be a string";
  const std::string& s = f->second.as_string();
  if (s.empty() || s.size() > kMaxNameBytes) return "name must be 1.." + std::to_string(kMaxNameBytes) + " bytes";
  out = s;
  return "";
}

inline std::string read_int(const JsonObject& o, const char* key, std::optional<std::int64_t>& out) {
  auto f = o.find(key);
  if (f == o.end()) return "";
  if (!f->second.is_int()) return std::string(key) + " must be an integer";
  out = f->second.as_int();
  return "";
}

inline std::string read_version(const JsonObject& o, std::optional<std::uint64_t>& out) {
  std::optional<std::int64_t> v;
  std::string e = read_int(o, "version", v);
  if (!e.empty()) return e;
  if (v) {
    if (*v < 0) return "version must be non-negative";
    out = static_cast<std::uint64_t>(*v);
  }
  return "";
}

inline Response store_error(StoreStatus s) {
  switch (s) {
    case StoreStatus::NotFound: return make_error(404, "item not found");
    case StoreStatus::Conflict: return make_error(409, "version mismatch");
    case StoreStatus::Overflow: return make_error(400, "value overflow");
    default: return make_error(500, "internal error");
  }
}

inline Response handle_list(const Request& req, ItemStore& store) {
  std::uint64_t offset = 0, limit = kDefaultListLimit;
  std::string_view q = req.query;
  while (!q.empty()) {
    std::size_t amp = q.find('&');
    std::string_view pair = q.substr(0, amp);
    q = amp == std::string_view::npos ? std::string_view{} : q.substr(amp + 1);
    std::size_t eq = pair.find('=');
    std::string_view k = pair.substr(0, eq);
    std::string_view v = eq == std::string_view::npos ? std::string_view{} : pair.substr(eq + 1);
    if (k == "offset") {
      if (!parse_u64(v, offset)) return make_error(400, "bad offset");
    } else if (k == "limit") {
      if (!parse_u64(v, limit) || limit == 0 || limit > kMaxListLimit) return make_error(400, "bad limit");
    }
  }
  ListResult lr = store.list(static_cast<std::size_t>(offset), static_cast<std::size_t>(limit));
  std::string body = "{\"items\":[";
  for (std::size_t i = 0; i < lr.items.size(); ++i) {
    if (i) body += ',';
    body += item_json(lr.items[i]);
  }
  body += "],\"total\":" + std::to_string(lr.total) + ",\"offset\":" + std::to_string(offset) +
          ",\"limit\":" + std::to_string(limit) + "}";
  return make_json(200, std::move(body));
}

inline Response handle_create(const Request& req, ItemStore& store) {
  auto obj = parse_json_object(req.body);
  if (!obj) return make_error(400, "body must be a JSON object");
  std::optional<std::string> name;
  std::optional<std::int64_t> value;
  std::string e = read_name(*obj, name);
  if (e.empty()) e = read_int(*obj, "value", value);
  if (!e.empty()) return make_error(400, e);
  if (!name) return make_error(400, "name is required");
  Item it = store.create(*name, value.value_or(0));
  Response r = make_json(201, item_json(it));
  r.headers.emplace_back("Location", "/items/" + std::to_string(it.id));
  return r;
}

inline Response handle_put(const Request& req, ItemStore& store, std::uint64_t id) {
  auto obj = parse_json_object(req.body);
  if (!obj) return make_error(400, "body must be a JSON object");
  std::optional<std::string> name;
  std::optional<std::int64_t> value;
  std::optional<std::uint64_t> ver;
  std::string e = read_name(*obj, name);
  if (e.empty()) e = read_int(*obj, "value", value);
  if (e.empty()) e = read_version(*obj, ver);
  if (!e.empty()) return make_error(400, e);
  if (!name || !value) return make_error(400, "name and value are required");
  StoreResult r = store.replace(id, *name, *value, ver);
  return r.status == StoreStatus::Ok ? make_json(200, item_json(r.item)) : store_error(r.status);
}

inline Response handle_patch(const Request& req, ItemStore& store, std::uint64_t id) {
  auto obj = parse_json_object(req.body);
  if (!obj) return make_error(400, "body must be a JSON object");
  std::optional<std::string> name;
  std::optional<std::int64_t> value;
  std::optional<std::uint64_t> ver;
  std::string e = read_name(*obj, name);
  if (e.empty()) e = read_int(*obj, "value", value);
  if (e.empty()) e = read_version(*obj, ver);
  if (!e.empty()) return make_error(400, e);
  if (!name && !value) return make_error(400, "nothing to update");
  StoreResult r = store.patch(id, std::move(name), value, ver);
  return r.status == StoreStatus::Ok ? make_json(200, item_json(r.item)) : store_error(r.status);
}

inline Response handle_increment(const Request& req, ItemStore& store, std::uint64_t id) {
  std::int64_t delta = 1;
  if (!req.body.empty()) {
    auto obj = parse_json_object(req.body);
    if (!obj) return make_error(400, "body must be a JSON object");
    std::optional<std::int64_t> d;
    std::string e = read_int(*obj, "delta", d);
    if (!e.empty()) return make_error(400, e);
    if (d) delta = *d;
  }
  StoreResult r = store.increment(id, delta);
  return r.status == StoreStatus::Ok ? make_json(200, item_json(r.item)) : store_error(r.status);
}

inline Response route(const Request& req, ItemStore& store) {
  const std::string& path = req.path;
  const std::string& m = req.method;
  if (path == "/health") {
    if (m != "GET") return method_not_allowed("GET");
    return make_json(200, "{\"status\":\"ok\"}");
  }
  if (path == "/items") {
    if (m == "GET") return handle_list(req, store);
    if (m == "POST") return handle_create(req, store);
    return method_not_allowed("GET, POST");
  }
  constexpr std::string_view prefix = "/items/";
  if (path.compare(0, prefix.size(), prefix) != 0) return make_error(404, "not found");
  std::string_view rest(path);
  rest.remove_prefix(prefix.size());
  std::size_t slash = rest.find('/');
  std::string_view id_part = rest.substr(0, slash);
  std::string_view tail = slash == std::string_view::npos ? std::string_view{} : rest.substr(slash + 1);
  if (slash != std::string_view::npos && tail != "increment") return make_error(404, "not found");
  std::uint64_t id = 0;
  if (id_part.empty()) return make_error(404, "not found");
  if (!parse_u64(id_part, id)) return make_error(400, "bad item id");

  if (slash != std::string_view::npos) {
    if (m != "POST") return method_not_allowed("POST");
    return handle_increment(req, store, id);
  }
  if (m == "GET") {
    auto it = store.get(id);
    return it ? make_json(200, item_json(*it)) : make_error(404, "item not found");
  }
  if (m == "PUT") return handle_put(req, store, id);
  if (m == "PATCH") return handle_patch(req, store, id);
  if (m == "DELETE") {
    if (!store.erase(id)) return make_error(404, "item not found");
    Response r;
    r.status = 204;
    return r;
  }
  return method_not_allowed("GET, PUT, PATCH, DELETE");
}

}  // namespace detail

// Never throws: any internal failure becomes a 500.
inline Response handle_request(const Request& req, ItemStore& store) {
  try {
    return detail::route(req, store);
  } catch (...) {
    return make_error(500, "internal error");
  }
}

}  // namespace avhttpd
