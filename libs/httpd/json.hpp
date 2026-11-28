// Minimal JSON support for the item API: flat objects only (no nested values).
#pragma once
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace avhttpd {

struct JsonValue {
  std::variant<std::monostate, bool, std::int64_t, double, std::string> v;
  bool is_int() const { return std::holds_alternative<std::int64_t>(v); }
  bool is_string() const { return std::holds_alternative<std::string>(v); }
  std::int64_t as_int() const { return std::get<std::int64_t>(v); }
  const std::string& as_string() const { return std::get<std::string>(v); }
};
using JsonObject = std::map<std::string, JsonValue>;

inline bool valid_utf8(std::string_view s) {
  std::size_t i = 0;
  while (i < s.size()) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    std::size_t n = 0;
    std::uint32_t cp = 0;
    if (c < 0x80) {
      ++i;
      continue;
    } else if ((c & 0xE0) == 0xC0) {
      n = 1;
      cp = c & 0x1F;
    } else if ((c & 0xF0) == 0xE0) {
      n = 2;
      cp = c & 0x0F;
    } else if ((c & 0xF8) == 0xF0) {
      n = 3;
      cp = c & 0x07;
    } else {
      return false;
    }
    if (i + n >= s.size()) return false;
    for (std::size_t k = 1; k <= n; ++k) {
      unsigned char cc = static_cast<unsigned char>(s[i + k]);
      if ((cc & 0xC0) != 0x80) return false;
      cp = (cp << 6) | (cc & 0x3F);
    }
    if ((n == 1 && cp < 0x80) || (n == 2 && cp < 0x800) || (n == 3 && cp < 0x10000) || cp > 0x10FFFF ||
        (cp >= 0xD800 && cp <= 0xDFFF))
      return false;
    i += n + 1;
  }
  return true;
}

inline std::string json_escape(std::string_view s) {
  static const char* hex = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() + 2);
  for (char ch : s) {
    unsigned char c = static_cast<unsigned char>(ch);
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          out += "\\u00";
          out += hex[c >> 4];
          out += hex[c & 15];
        } else {
          out += ch;
        }
    }
  }
  return out;
}

class JsonParser {
 public:
  explicit JsonParser(std::string_view t) : s_(t) {}

  std::optional<JsonObject> parse() {
    skip_ws();
    if (!consume('{')) return std::nullopt;
    JsonObject obj;
    skip_ws();
    if (!consume('}')) {
      for (;;) {
        skip_ws();
        std::string key;
        if (!parse_string(key)) return std::nullopt;
        skip_ws();
        if (!consume(':')) return std::nullopt;
        skip_ws();
        JsonValue val;
        if (!parse_value(val)) return std::nullopt;
        obj[std::move(key)] = std::move(val);
        skip_ws();
        if (consume(',')) continue;
        if (consume('}')) break;
        return std::nullopt;
      }
    }
    skip_ws();
    if (p_ != s_.size()) return std::nullopt;
    return obj;
  }

 private:
  std::string_view s_;
  std::size_t p_ = 0;

  char peek() const { return p_ < s_.size() ? s_[p_] : '\0'; }
  bool consume(char c) {
    if (p_ < s_.size() && s_[p_] == c) {
      ++p_;
      return true;
    }
    return false;
  }
  void skip_ws() {
    while (p_ < s_.size() && (s_[p_] == ' ' || s_[p_] == '\t' || s_[p_] == '\n' || s_[p_] == '\r')) ++p_;
  }
  bool literal(std::string_view lit) {
    if (s_.substr(p_, lit.size()) == lit) {
      p_ += lit.size();
      return true;
    }
    return false;
  }

  bool parse_value(JsonValue& out) {
    char c = peek();
    if (c == '"') {
      std::string s;
      if (!parse_string(s)) return false;
      out.v = std::move(s);
      return true;
    }
    if (c == 't') { out.v = true; return literal("true"); }
    if (c == 'f') { out.v = false; return literal("false"); }
    if (c == 'n') { out.v = std::monostate{}; return literal("null"); }
    if (c == '-' || (c >= '0' && c <= '9')) return parse_number(out);
    return false;
  }

  bool digits() {
    std::size_t st = p_;
    while (p_ < s_.size() && s_[p_] >= '0' && s_[p_] <= '9') ++p_;
    return p_ > st;
  }

  bool parse_number(JsonValue& out) {
    std::size_t start = p_;
    consume('-');
    if (peek() == '0') {
      ++p_;
      if (peek() >= '0' && peek() <= '9') return false;
    } else if (!digits()) {
      return false;
    }
    bool is_int = true;
    if (consume('.')) {
      is_int = false;
      if (!digits()) return false;
    }
    if (peek() == 'e' || peek() == 'E') {
      ++p_;
      is_int = false;
      if (peek() == '+' || peek() == '-') ++p_;
      if (!digits()) return false;
    }
    std::string_view tok = s_.substr(start, p_ - start);
    if (is_int) {
      std::int64_t v = 0;
      auto r = std::from_chars(tok.data(), tok.data() + tok.size(), v);
      if (r.ec != std::errc() || r.ptr != tok.data() + tok.size()) return false;
      out.v = v;
    } else {
      std::string tmp(tok);
      out.v = std::strtod(tmp.c_str(), nullptr);
    }
    return true;
  }

  static void put_utf8(std::string& o, std::uint32_t cp) {
    if (cp < 0x80) {
      o += static_cast<char>(cp);
    } else if (cp < 0x800) {
      o += static_cast<char>(0xC0 | (cp >> 6));
      o += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
      o += static_cast<char>(0xE0 | (cp >> 12));
      o += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
      o += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
      o += static_cast<char>(0xF0 | (cp >> 18));
      o += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
      o += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
      o += static_cast<char>(0x80 | (cp & 0x3F));
    }
  }

  bool hex4(std::uint32_t& out) {
    if (p_ + 4 > s_.size()) return false;
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
      char c = s_[p_ + i];
      v <<= 4;
      if (c >= '0' && c <= '9') v |= static_cast<std::uint32_t>(c - '0');
      else if (c >= 'a' && c <= 'f') v |= static_cast<std::uint32_t>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') v |= static_cast<std::uint32_t>(c - 'A' + 10);
      else return false;
    }
    p_ += 4;
    out = v;
    return true;
  }

  bool parse_string(std::string& out) {
    if (!consume('"')) return false;
    for (;;) {
      if (p_ >= s_.size()) return false;
      unsigned char c = static_cast<unsigned char>(s_[p_++]);
      if (c == '"') break;
      if (c < 0x20) return false;
      if (c != '\\') {
        out += static_cast<char>(c);
        continue;
      }
      if (p_ >= s_.size()) return false;
      char e = s_[p_++];
      switch (e) {
        case '"': out += '"'; break;
        case '\\': out += '\\'; break;
        case '/': out += '/'; break;
        case 'b': out += '\b'; break;
        case 'f': out += '\f'; break;
        case 'n': out += '\n'; break;
        case 'r': out += '\r'; break;
        case 't': out += '\t'; break;
        case 'u': {
          std::uint32_t cp = 0;
          if (!hex4(cp)) return false;
          if (cp >= 0xD800 && cp <= 0xDBFF) {
            std::uint32_t lo = 0;
            if (!(consume('\\') && consume('u') && hex4(lo)) || lo < 0xDC00 || lo > 0xDFFF) return false;
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
          } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
            return false;
          }
          put_utf8(out, cp);
          break;
        }
        default: return false;
      }
    }
    return valid_utf8(out);
  }
};

inline std::optional<JsonObject> parse_json_object(std::string_view text) { return JsonParser(text).parse(); }

}  // namespace avhttpd
