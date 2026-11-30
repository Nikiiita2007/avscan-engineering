// Tests of libs/modkit: protocol flow over in-memory streams and the command_roots check.
#include "modkit.hpp"

#include <chrono>
#include <fstream>
#include <iostream>
#include <sstream>

namespace {

namespace fs = std::filesystem;
namespace json = av::json;
using av::host::Message;
using av::modkit::Outcome;

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { std::cerr << "FAIL line " << __LINE__ << ": " #cond << std::endl; ++failures; } } while (0)

Message make(const std::string& type, const std::string& id = std::string(), json::Value payload = json::Value::object()) {
    Message m;
    m.type = type;
    m.id = id;
    m.payload = std::move(payload);
    return m;
}

std::string frames(const std::vector<Message>& list) {
    std::string all;
    for (const auto& m : list) {
        const auto f = av::host::encodeFrame(m);
        if (f) all += *f;
    }
    return all;
}

std::vector<Message> decode(const std::string& bytes) {
    std::vector<Message> out;
    av::host::FrameReader reader;
    reader.feed(bytes.data(), bytes.size());
    Message m;
    while (reader.next(m) == av::host::FrameReader::Status::Frame) out.push_back(m);
    return out;
}

const Message* find(const std::vector<Message>& list, const std::string& type, const std::string& id = std::string()) {
    for (const auto& m : list)
        if (m.type == type && (id.empty() || m.id == id)) return &m;
    return nullptr;
}

json::Value commandPayload(const std::string& name) {
    json::Value p = json::Value::object();
    p.set("name", json::Value::string(name));
    json::Value args = json::Value::object();
    args.set("text", json::Value::string("hi"));
    p.set("args", std::move(args));
    return p;
}

void protocolFlow() {
    json::Value start = json::Value::object();
    json::Value config = json::Value::object();
    config.set("threads", json::Value::integer(2));
    start.set("config", std::move(config));
    const std::string input = frames({make("hello"), make("start", "", start), make("ping", "p1"),
                                      make("command", "c1", commandPayload("echo.test")),
                                      make("command", "c2", commandPayload("nope")), make("stop")});
    std::istringstream in(input);
    std::ostringstream out;
    av::modkit::Runtime rt("test_module", "1.2.3", in, out);
    rt.command("echo.test", [&rt](const json::Value& args) {
        rt.event("test_module.echo", args);
        return Outcome{};
    });
    CHECK(rt.run() == 0);

    const auto got = decode(out.str());
    CHECK(!got.empty());
    if (got.empty()) return;
    CHECK(got.front().type == "hello_ack");
    CHECK(got.back().type == "stopped");
    CHECK(got.front().module == "test_module");
    CHECK(got.front().payload.getString("module_version") == "1.2.3");
    const json::Value* caps = got.front().payload.find("capabilities");
    CHECK(caps && caps->isArray() && caps->items.size() == 1 && caps->items[0].s == "echo.test");
    CHECK(find(got, "started") != nullptr);
    CHECK(find(got, "pong", "p1") != nullptr);
    const Message* ev = find(got, "event");
    CHECK(ev && ev->payload.getString("topic") == "test_module.echo");
    const Message* r1 = find(got, "command_result", "c1");
    CHECK(r1 && r1->payload.find("ok") && r1->payload.find("ok")->b);
    const Message* r2 = find(got, "command_result", "c2");
    CHECK(r2 && r2->payload.find("ok") && !r2->payload.find("ok")->b);
    CHECK(r2 && r2->payload.getString("error").find("unknown") != std::string::npos);
}

void commandBeforeStart() {
    const std::string input = frames({make("hello"), make("command", "c1", commandPayload("echo.test"))});
    std::istringstream in(input);
    std::ostringstream out;
    av::modkit::Runtime rt("test_module", "1.2.3", in, out);
    rt.command("echo.test", [](const json::Value&) { return Outcome{}; });
    CHECK(rt.run() == 0);
    const auto got = decode(out.str());
    const Message* r = find(got, "command_result", "c1");
    CHECK(r && r->payload.find("ok") && !r->payload.find("ok")->b);
}

void failedStart() {
    const std::string input = frames({make("hello"), make("start")});
    std::istringstream in(input);
    std::ostringstream out;
    av::modkit::Runtime rt("test_module", "1.2.3", in, out);
    rt.onStart([](const json::Value&, std::string& error) {
        error = "no database";
        return false;
    });
    CHECK(rt.run() == 1);
    const auto got = decode(out.str());
    const Message* e = find(got, "error");
    CHECK(e && e->payload.getString("message") == "no database");
    CHECK(find(got, "started") == nullptr);
}

void brokenInput() {
    std::istringstream in(std::string("abc"));
    std::ostringstream out;
    av::modkit::Runtime rt("test_module", "1.2.3", in, out);
    CHECK(rt.run() == 1);
}

void pathChecks() {
    const fs::path base =
        fs::temp_directory_path() / ("avscan-modkit-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::error_code ec;
    fs::create_directories(base / "root" / "sub", ec);
    fs::create_directories(base / "root_evil", ec);
    std::ofstream(base / "root" / "sub" / "a.txt") << "a";
    std::ofstream(base / "root_evil" / "b.txt") << "b";

    const auto root = av::modkit::resolvePath(av::modkit::toUtf8(base / "root"));
    CHECK(root.has_value());
    if (root) {
        const std::vector<fs::path> roots{*root};
        auto allowed = [&](const fs::path& p) {
            const auto r = av::modkit::resolvePath(av::modkit::toUtf8(p));
            return r && av::modkit::insideRoots(*r, roots);
        };
        CHECK(allowed(base / "root"));
        CHECK(allowed(base / "root" / "sub" / "a.txt"));
        CHECK(allowed(base / "root" / "sub" / "missing.txt"));
        CHECK(!allowed(base / "root_evil" / "b.txt"));
        CHECK(!allowed(base / "root" / ".." / "root_evil" / "b.txt"));
        CHECK(!allowed(base));
        CHECK(!av::modkit::insideRoots(*root, std::vector<fs::path>{}));
    }
    CHECK(!av::modkit::resolvePath("relative.txt").has_value());
    CHECK(!av::modkit::resolvePath("").has_value());

    json::Value config = json::Value::object();
    json::Value list = json::Value::array();
    list.push(json::Value::string("relative"));
    config.set("command_roots", std::move(list));
    std::vector<fs::path> parsed;
    std::string error;
    CHECK(!av::modkit::parseRoots(config, parsed, error));
    CHECK(!error.empty());

    fs::remove_all(base, ec);
}

} // namespace

int main() {
    protocolFlow();
    commandBeforeStart();
    failedStart();
    brokenInput();
    pathChecks();
    if (failures == 0) std::cout << "modkit tests passed" << std::endl;
    return failures == 0 ? 0 : 1;
}
