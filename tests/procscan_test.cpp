// Tests of the pure rules in libs/procscan (no operating system calls, runs on every platform).
#include "procscan.hpp"

#include <iostream>

namespace {

namespace ps = av::procscan;

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { std::cerr << "FAIL line " << __LINE__ << ": " #cond << std::endl; ++failures; } } while (0)

std::string quoted(const std::string& s) { return std::string(1, '"') + s + std::string(1, '"'); }

ps::Entry entry(const std::string& kind, const std::string& path, const std::string& command = std::string()) {
    ps::Entry e;
    e.kind = kind;
    e.name = ps::fileName(ps::normalize(path));
    e.path = path;
    e.command = command;
    e.location = "test";
    return e;
}

const ps::Finding* find(const std::vector<ps::Finding>& list, const std::string& rule) {
    for (const auto& f : list)
        if (f.rule == rule) return &f;
    return nullptr;
}

void extraction() {
    CHECK(ps::extractExecutable(quoted("C:/Program Files/App/app.exe") + " --x") == "C:/Program Files/App/app.exe");
    CHECK(ps::extractExecutable("C:/Tools/run.exe /s") == "C:/Tools/run.exe");
    CHECK(ps::extractExecutable("rundll32.exe x.dll,Start") == "rundll32.exe");
    CHECK(ps::extractExecutable("  cmd /c start") == "cmd");
    CHECK(ps::extractExecutable("").empty());
}

void normalizing() {
    CHECK(ps::normalize(std::string("C:") + ps::kBackslash + "Users" + ps::kBackslash + "Me") == "c:/users/me");
    CHECK(ps::fileName("c:/a/b.exe") == "b.exe");
    CHECK(ps::dirName("c:/a/b.exe") == "c:/a/");
    CHECK(ps::withinOneEdit("svchost.exe", "svch0st.exe"));
    CHECK(ps::withinOneEdit("svchost.exe", "svchst.exe"));
    CHECK(ps::withinOneEdit("svchost.exe", "svchoost.exe"));
    CHECK(!ps::withinOneEdit("svchost.exe", "scvhost.exe"));
    CHECK(!ps::withinOneEdit("svchost.exe", "notepad.exe"));
}

void locations() {
    const auto tempAutorun = ps::evaluate(entry("autorun", "C:/Users/me/AppData/Local/Temp/x.exe"));
    const ps::Finding* t = find(tempAutorun, "location.temp");
    CHECK(t && t->severity == "high");
    const auto tempProcess = ps::evaluate(entry("process", "C:/Users/me/AppData/Local/Temp/x.exe"));
    const ps::Finding* p = find(tempProcess, "location.temp");
    CHECK(p && p->severity == "medium");
    const auto drop = ps::evaluate(entry("autorun", "C:/Users/me/Downloads/setup.exe"));
    const ps::Finding* d = find(drop, "location.user_drop");
    CHECK(d && d->severity == "high");
    const auto appdata = ps::evaluate(entry("process", "C:/Users/me/AppData/Local/App/app.exe"));
    const ps::Finding* a = find(appdata, "location.appdata");
    CHECK(a && a->severity == "low");
}

void missingFiles() {
    ps::Entry gone = entry("process", "C:/Tools/gone.exe");
    gone.exists = false;
    const auto deleted = ps::evaluate(gone);
    const ps::Finding* d = find(deleted, "proc.deleted_image");
    CHECK(d && d->severity == "high");
    ps::Entry stale = entry("autorun", "C:/Tools/gone.exe");
    stale.exists = false;
    const auto missing = ps::evaluate(stale);
    const ps::Finding* m = find(missing, "autorun.missing_file");
    CHECK(m && m->severity == "low");
}

void names() {
    const auto dbl = ps::evaluate(entry("process", "C:/Users/me/Documents/invoice.pdf.exe"));
    CHECK(find(dbl, "name.double_extension") != nullptr);
    CHECK(find(ps::evaluate(entry("process", "C:/Tools/my.report.exe")), "name.double_extension") == nullptr);
    CHECK(find(ps::evaluate(entry("process", "C:/Tools/archive.tar.gz")), "name.double_extension") == nullptr);

    CHECK(find(ps::evaluate(entry("process", "C:/Users/me/svchost.exe")), "name.system_mimic") != nullptr);
    CHECK(ps::evaluate(entry("process", "C:/Windows/System32/svchost.exe")).empty());
    CHECK(ps::evaluate(entry("process", "C:/Windows/explorer.exe")).empty());
    CHECK(find(ps::evaluate(entry("process", "C:/Windows/System32/explorer.exe")), "name.system_mimic") != nullptr);
    CHECK(find(ps::evaluate(entry("process", "C:/Users/me/svch0st.exe")), "name.lookalike") != nullptr);
}

void commands() {
    const auto hidden = ps::evaluate(entry("autorun", "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe", "powershell -w hidden -enc AAAA"));
    const ps::Finding* h = find(hidden, "autorun.obfuscated_command");
    CHECK(h && h->severity == "high");
    const auto web = ps::evaluate(entry("autorun", "C:/Windows/System32/mshta.exe", "mshta http://example.test/a.hta"));
    CHECK(find(web, "autorun.obfuscated_command") != nullptr);
    const auto script = ps::evaluate(entry("autorun", "C:/Windows/System32/wscript.exe", "wscript.exe //B x.vbs"));
    const ps::Finding* s = find(script, "autorun.script_host");
    CHECK(s && s->severity == "medium");
    CHECK(find(script, "autorun.obfuscated_command") == nullptr);
}

void cleanEntries() {
    CHECK(ps::evaluate(entry("autorun", "C:/Program Files/App/app.exe", quoted("C:/Program Files/App/app.exe") + " --background")).empty());
    CHECK(ps::evaluate(entry("process", "C:/Program Files/App/app.exe")).empty());
    ps::Entry unreadable;
    unreadable.kind = "process";
    unreadable.name = "System";
    CHECK(ps::evaluate(unreadable).empty());
}

} // namespace

int main() {
    extraction();
    normalizing();
    locations();
    missingFiles();
    names();
    commands();
    cleanEntries();
    if (failures == 0) std::cout << "procscan tests passed" << std::endl;
    return failures == 0 ? 0 : 1;
}
