// In-memory item storage: readers share a lock, writers are exclusive.
#pragma once
#include <atomic>
#include <cstdint>
#include <iterator>
#include <map>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <utility>
#include <vector>

namespace avhttpd {

struct Item {
  std::uint64_t id = 0;
  std::string name;
  std::int64_t value = 0;
  std::uint64_t version = 0;
};

enum class StoreStatus { Ok, NotFound, Conflict, Overflow };

struct StoreResult {
  StoreStatus status = StoreStatus::Ok;
  Item item;
};

struct ListResult {
  std::vector<Item> items;
  std::size_t total = 0;
};

class ItemStore {
 public:
  Item create(std::string name, std::int64_t value) {
    std::uint64_t id = next_id_.fetch_add(1, std::memory_order_relaxed);
    std::unique_lock lock(mu_);
    Item it{id, std::move(name), value, 1};
    items_.emplace(id, it);
    return it;
  }

  std::optional<Item> get(std::uint64_t id) const {
    std::shared_lock lock(mu_);
    auto f = items_.find(id);
    if (f == items_.end()) return std::nullopt;
    return f->second;
  }

  ListResult list(std::size_t offset, std::size_t limit) const {
    std::shared_lock lock(mu_);
    ListResult r;
    r.total = items_.size();
    if (offset >= items_.size()) return r;
    auto it = items_.begin();
    std::advance(it, static_cast<std::ptrdiff_t>(offset));
    for (; it != items_.end() && r.items.size() < limit; ++it) r.items.push_back(it->second);
    return r;
  }

  StoreResult replace(std::uint64_t id, std::string name, std::int64_t value, std::optional<std::uint64_t> expected) {
    std::unique_lock lock(mu_);
    auto f = items_.find(id);
    if (f == items_.end()) return {StoreStatus::NotFound, {}};
    if (expected && *expected != f->second.version) return {StoreStatus::Conflict, {}};
    f->second.name = std::move(name);
    f->second.value = value;
    ++f->second.version;
    return {StoreStatus::Ok, f->second};
  }

  StoreResult patch(std::uint64_t id, std::optional<std::string> name, std::optional<std::int64_t> value,
                    std::optional<std::uint64_t> expected) {
    std::unique_lock lock(mu_);
    auto f = items_.find(id);
    if (f == items_.end()) return {StoreStatus::NotFound, {}};
    if (expected && *expected != f->second.version) return {StoreStatus::Conflict, {}};
    if (name) f->second.name = std::move(*name);
    if (value) f->second.value = *value;
    ++f->second.version;
    return {StoreStatus::Ok, f->second};
  }

  bool erase(std::uint64_t id) {
    std::unique_lock lock(mu_);
    return items_.erase(id) > 0;
  }

  // Check, change and version bump happen under one writer lock, so no update is lost.
  StoreResult increment(std::uint64_t id, std::int64_t delta) {
    std::unique_lock lock(mu_);
    auto f = items_.find(id);
    if (f == items_.end()) return {StoreStatus::NotFound, {}};
    std::int64_t nv = 0;
    if (__builtin_add_overflow(f->second.value, delta, &nv)) return {StoreStatus::Overflow, {}};
    f->second.value = nv;
    ++f->second.version;
    return {StoreStatus::Ok, f->second};
  }

 private:
  mutable std::shared_mutex mu_;
  std::map<std::uint64_t, Item> items_;
  std::atomic<std::uint64_t> next_id_{1};
};

}  // namespace avhttpd
