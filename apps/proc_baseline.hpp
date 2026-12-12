#pragma once

#include "modkit.hpp"
#include "proc_authenticode.hpp"
#include "procscan.hpp"

#include <chrono>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <stop_token>
#include <stdexcept>

namespace proc_audit {

namespace json = av::json;
using av::modkit::Outcome;
using av::procscan::Entry;
using av::procscan::normalize;

inline long long filetime(FILETIME value) {
    return static_cast<long long>((static_cast<unsigned long long>(value.dwHighDateTime) << 32) | value.dwLowDateTime);
}

inline long long nowMillis() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

inline std::string fileStamp(const std::string& path) {
    if (path.empty()) return {};
    const auto local = av::modkit::fromUtf8(path);
    if (!localFilePath(local)) return {};
    const FileHandle file{CreateFileW(local.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    BY_HANDLE_FILE_INFORMATION info{};
    if (file.value == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(file.value, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return {};
    return std::to_string(info.dwVolumeSerialNumber) + "/" +
        std::to_string(info.nFileIndexHigh) + "/" + std::to_string(info.nFileIndexLow) + "/" +
        std::to_string(filetime(info.ftLastWriteTime)) + "/" +
        std::to_string(info.nFileSizeHigh) + "/" + std::to_string(info.nFileSizeLow);
}

inline json::Value snapshotEntry(const Entry& entry, std::map<std::string, std::string>& stamps) {
    const bool process = entry.kind == "process";
    const std::string key = process
        ? "process/" + std::to_string(entry.pid) + "/" + std::to_string(entry.created)
        : "autorun/" + normalize(entry.location) + "/" + normalize(entry.name);
    auto [stamp, inserted] = stamps.try_emplace(normalize(entry.path));
    if (inserted) stamp->second = fileStamp(entry.path);
    auto value = json::Value::object();
    value.set("key", json::Value::string(key));
    value.set("kind", json::Value::string(entry.kind));
    value.set("name", json::Value::string(entry.name));
    value.set("location", json::Value::string(entry.location));
    value.set("path", json::Value::string(entry.path));
    value.set("stamp", json::Value::string(stamp->second));
    if (process) {
        value.set("pid", json::Value::integer(entry.pid));
        value.set("started", json::Value::integer(entry.created));
    }
    return value;
}

class Baseline {
public:
    void start(fs::path directory) { directory_ = std::move(directory); }

    Outcome compare(const std::vector<Entry>& rows, std::size_t unreadable, std::stop_token stop) {
        std::lock_guard lock(mutex_);
        auto state = read();
        const auto active = state.getInt("active");
        const auto* previous = version(state, active);
        auto next = json::Value::array();
        std::map<std::string, std::string> stamps;
        std::set<std::string> keys;
        for (const auto& entry : rows) {
            auto row = snapshotEntry(entry, stamps);
            if (keys.insert(row.getString("key")).second) next.push(std::move(row));
        }
        auto report = differences(previous, next, stop);
        pending_ = std::move(next);
        pending_revision_ = state.getInt("revision");
        pending_token_ = std::to_string(nowMillis()) + "-" + std::to_string(++sequence_);
        report.set("token", json::Value::string(pending_token_));
        report.set("entries", json::Value::integer(static_cast<long long>(rows.size())));
        report.set("unreadable", json::Value::integer(static_cast<long long>(unreadable)));
        report.set("baseline", describe(state));
        return {true, {}, std::move(report)};
    }

    Outcome status() {
        std::lock_guard lock(mutex_);
        return {true, {}, describe(read())};
    }

    Outcome commit(const json::Value& args) {
        std::lock_guard lock(mutex_);
        auto state = read();
        if (pending_token_.empty() || pending_token_ != args.getString("token") ||
            pending_revision_ != state.getInt("revision"))
            return {false, "Снимок изменился. Повторите сравнение.", {}};
        const auto revision = state.getInt("revision") + 1;
        auto versions = *state.find("versions");
        auto item = json::Value::object();
        item.set("id", json::Value::integer(revision));
        item.set("saved_at_ms", json::Value::integer(nowMillis()));
        item.set("entries", pending_);
        versions.items.insert(versions.items.begin(), std::move(item));
        if (versions.items.size() > 5) versions.items.resize(5);
        state.set("versions", std::move(versions));
        state.set("revision", json::Value::integer(revision));
        state.set("active", json::Value::integer(revision));
        write(state);
        pending_token_.clear();
        pending_ = json::Value::null();
        return {true, {}, describe(state)};
    }

    Outcome rollback(const json::Value& args) {
        std::lock_guard lock(mutex_);
        auto state = read();
        const auto selected = args.getInt("version");
        if (!version(state, selected)) return {false, "Версия эталона не найдена.", {}};
        state.set("active", json::Value::integer(selected));
        state.set("revision", json::Value::integer(state.getInt("revision") + 1));
        write(state);
        pending_token_.clear();
        pending_ = json::Value::null();
        return {true, {}, describe(state)};
    }

private:
    static constexpr std::size_t maxState = 20u * 1024u * 1024u;
    static constexpr std::size_t maxRowsBytes = 256u * 1024u;

    static const json::Value* version(const json::Value& state, long long id) {
        for (const auto& item : state.find("versions")->items)
            if (id > 0 && item.getInt("id") == id) return &item;
        return nullptr;
    }

    static json::Value describe(const json::Value& state) {
        auto info = json::Value::object();
        info.set("active", json::Value::integer(state.getInt("active")));
        auto versions = json::Value::array();
        for (const auto& item : state.find("versions")->items) {
            auto description = json::Value::object();
            description.set("id", json::Value::integer(item.getInt("id")));
            description.set("saved_at_ms", json::Value::integer(item.getInt("saved_at_ms")));
            description.set("entries", json::Value::integer(static_cast<long long>(item.find("entries")->items.size())));
            versions.push(std::move(description));
        }
        info.set("versions", std::move(versions));
        return info;
    }

    static json::Value displayRow(const json::Value& row) {
        auto display = json::Value::object();
        for (const auto key : {"kind", "name", "path", "location", "pid"})
            if (const auto* field = row.find(key)) display.set(key, *field);
        return display;
    }

    static json::Value differences(const json::Value* previous, const json::Value& current, std::stop_token stop) {
        std::map<std::string, const json::Value*> before;
        std::set<std::pair<std::string, std::string>> oldFiles;
        if (previous) {
            for (const auto& row : previous->find("entries")->items) {
                before[row.getString("key")] = &row;
                oldFiles.emplace(normalize(row.getString("path")), row.getString("stamp"));
            }
        }
        std::map<std::string, Signature> signatures;
        auto changes = json::Value::array();
        std::size_t bytes = 0, added = 0, removed = 0, moved = 0, changed = 0, unknown = 0;
        const auto append = [&](const char* change, const json::Value& row, const std::string& previousPath, bool check) {
            auto display = displayRow(row);
            display.set("change", json::Value::string(change));
            if (!previousPath.empty()) display.set("previous_path", json::Value::string(previousPath));
            const auto path = row.getString("path");
            const auto stamp = row.getString("stamp");
            const auto key = normalize(path);
            if (check && !path.empty() && !oldFiles.contains({key, stamp})) {
                auto [it, inserted] = signatures.try_emplace(key, Signature{"unavailable", ""});
                if (inserted && !stamp.empty()) {
                    if (stop.stop_requested()) throw std::runtime_error("Сравнение остановлено.");
                    const auto file = av::modkit::fromUtf8(path);
                    it->second = authenticode(file);
                    if (fileStamp(path) != stamp) it->second = {"file_changed", ""};
                }
                display.set("signature", json::Value::string(it->second.status));
                display.set("signature_source", json::Value::string(it->second.source));
            }
            const auto size = json::dump(display).size() + 1;
            if (bytes + size <= maxRowsBytes) {
                bytes += size;
                changes.push(std::move(display));
            }
        };
        std::set<long long> unknownProcesses;
        for (const auto& row : current.items) {
            const auto pid = row.getInt("pid");
            if (pid != 0 && row.getInt("started") == 0) unknownProcesses.insert(pid);
        }
        for (const auto& row : current.items) {
            const auto key = row.getString("key");
            const auto found = before.find(key);
            const auto path = row.getString("path");
            const auto stamp = row.getString("stamp");
            if (row.getInt("pid") != 0 && row.getInt("started") == 0) {
                ++unknown;
                continue;
            }
            if (found == before.end()) {
                ++added;
                append(previous ? "added" : "initial", row, {}, true);
                continue;
            }
            const auto oldPath = found->second->getString("path");
            const auto oldStamp = found->second->getString("stamp");
            before.erase(found);
            if (path.empty()) {
                ++unknown;
            } else if (normalize(path) != normalize(oldPath)) {
                ++moved;
                append("path_changed", row, oldPath, true);
            } else if (!stamp.empty() && stamp != oldStamp) {
                ++changed;
                append("file_changed", row, {}, true);
            }
        }
        for (const auto& [key, row] : before) {
            if (row->getInt("pid") != 0 && (unknownProcesses.contains(row->getInt("pid")) || row->getInt("started") == 0)) continue;
            ++removed;
            append("removed", *row, {}, false);
        }
        auto report = json::Value::object();
        report.set("added", json::Value::integer(static_cast<long long>(added)));
        report.set("removed", json::Value::integer(static_cast<long long>(removed)));
        report.set("path_changed", json::Value::integer(static_cast<long long>(moved)));
        report.set("file_changed", json::Value::integer(static_cast<long long>(changed)));
        report.set("unresolved", json::Value::integer(static_cast<long long>(unknown)));
        report.set("truncated", json::Value::boolean(changes.items.size() < added + removed + moved + changed));
        report.set("changes", std::move(changes));
        return report;
    }

    fs::path statePath() const {
        if (!directory_.is_absolute()) throw std::runtime_error("Папка эталонов процессов недоступна.");
        fs::create_directories(directory_);
        if (!localFilePath(directory_)) throw std::runtime_error("Требуется локальная папка эталонов.");
        if (owner_.value == INVALID_HANDLE_VALUE) {
            const auto lock = directory_ / L"owner.lock";
            if (fs::exists(lock) && !localFilePath(lock)) throw std::runtime_error("Файл блокировки недоступен.");
            owner_.value = CreateFileW(lock.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (owner_.value == INVALID_HANDLE_VALUE) throw std::runtime_error("Эталоны заняты другим экземпляром AVScan.");
        }
        return directory_ / L"baselines.json";
    }

    json::Value read() const {
        const auto file = statePath();
        if (!fs::exists(file)) {
            auto empty = json::Value::object();
            empty.set("versions", json::Value::array());
            return empty;
        }
        if (!localFilePath(file)) throw std::runtime_error("Файл эталонов недоступен.");
        const auto size = fs::file_size(file);
        if (size > maxState) throw std::runtime_error("Файл эталонов превышает допустимый размер.");
        std::string bytes(static_cast<std::size_t>(size), '\0');
        std::ifstream input(file, std::ios::binary);
        if (!input.read(bytes.data(), static_cast<std::streamsize>(bytes.size())))
            throw std::runtime_error("Не удалось прочитать эталоны.");
        auto result = json::parse(bytes, maxState);
        if (!result.value || !result.value->find("versions") || !result.value->find("versions")->isArray())
            throw std::runtime_error("Файл эталонов повреждён.");
        for (const auto& item : result.value->find("versions")->items)
            if (!item.find("entries") || !item.find("entries")->isArray())
                throw std::runtime_error("Версия эталона повреждена.");
        return std::move(*result.value);
    }

    void write(const json::Value& state) const {
        const auto bytes = json::dump(state);
        if (bytes.size() > maxState) throw std::runtime_error("Размер эталонов превышает допустимый.");
        const auto target = statePath();
        auto temp = target;
        temp += L"." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(nowMillis()) + L".tmp";
        const HANDLE file = CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) throw std::runtime_error("Не удалось подготовить файл эталонов.");
        DWORD written = 0;
        const bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
            written == bytes.size() && FlushFileBuffers(file);
        CloseHandle(file);
        if (!ok || !MoveFileExW(temp.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DeleteFileW(temp.c_str());
            throw std::runtime_error("Не удалось сохранить эталоны.");
        }
    }

    fs::path directory_;
    mutable FileHandle owner_{INVALID_HANDLE_VALUE};
    std::mutex mutex_;
    json::Value pending_;
    std::string pending_token_;
    long long pending_revision_ = 0;
    unsigned long long sequence_ = 0;
};

} // namespace proc_audit
