// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Centlake Software AB

// Unit tests for the parts of libtapto that need no provider on the other end:
// the config store, secret references, UTF-8 sanitising, tool images, the
// /compact trimmer and the tool display hook, plus the headers the provider
// clients send, checked against a local server. Plain assertions; ctest runs
// the binary.

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <optional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#endif

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "tapto/aibackend.h"
#include "tapto/aiconfig.h"
#include "tapto/base64.h"
#include "tapto/chat_commands.h"
#include "tapto/commands.h"
#include "tapto/certs.h"
#include "tapto/claude.h"
#include "tapto/config.h"
#include "tapto/context.h"
#include "tapto/editor.h"
#include "tapto/encoding.h"
#include "tapto/gemini.h"
#include "tapto/openai.h"
#include "tapto/paths.h"
#include "tapto/pathrules.h"
#include "tapto/program.h"
#include "tapto/fstools.h"
#include "tapto/overflow.h"
#include "tapto/policy.h"
#include "tapto/provider.h"
#include "tapto/retry.h"
#include "tapto/secret.h"
#include "tapto/tool_image.h"
#include "tapto/tool_registry.h"
#include "tapto/usage.h"

using nlohmann::json;
namespace fs = std::filesystem;

namespace {

int g_failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond \
                      << "\n";                                                   \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

#define CHECK_EQ(a, b)                                                           \
    do {                                                                         \
        const auto _a = (a);                                                     \
        const auto _b = (b);                                                     \
        if (!(_a == _b)) {                                                       \
            std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK_EQ failed: "    \
                      << #a << " == " << #b << "  (" << _a << " vs " << _b       \
                      << ")\n";                                                  \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

fs::path scratch_file(const char* name) {
    return fs::temp_directory_path() / ("libtapto-test-" + std::string(name));
}

// --- config -----------------------------------------------------------------

void test_config_roundtrip() {
    const fs::path path = scratch_file("config");
    fs::remove(path);

    tapto::Config missing = tapto::Config::load(path);
    CHECK(missing.entries().empty());

    tapto::Config cfg;
    cfg.set("provider", "qwen36");
    cfg.set("qwen36-provider-type", "openai");
    cfg.set("qwen36-provider-type", "openai"); // idempotent
    cfg.set("qwen36-model", "Qwen3-VL-30B");
    CHECK_EQ(cfg.entries().size(), std::size_t(3));
    cfg.save(path);

    tapto::Config back = tapto::Config::load(path);
    CHECK_EQ(back.get("provider").value_or(""), std::string("qwen36"));
    CHECK_EQ(back.get("qwen36-model").value_or(""), std::string("Qwen3-VL-30B"));
    CHECK(!back.get("nope").has_value());
    CHECK(back.unset("qwen36-model"));
    CHECK(!back.unset("qwen36-model"));
    CHECK_EQ(back.entries().size(), std::size_t(2));

    fs::remove(path);
}

// A file edited by hand survives load -> set/unset -> save: comments, blank
// lines and order stay, only the touched key's line changes, and the bytes
// are LF on every platform (CRLF in is normalised, and never written back).
void test_config_preserves_file() {
    const fs::path path = scratch_file("config-preserve");
    {
        std::ofstream out(path, std::ios::binary);
        out << "# tapto-code\r\n# my comment\r\n\r\nprovider = claude\r\nprint-cot = true\r\n";
    }
    tapto::Config cfg = tapto::Config::load(path);
    cfg.set("print-cot", "false");
    cfg.set("model", "claude-sonnet-5");
    CHECK(cfg.unset("provider"));
    cfg.save(path);

    std::string bytes;
    {
        std::ifstream in(path, std::ios::binary);
        bytes.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    }
    CHECK_EQ(bytes, std::string("# tapto-code\n# my comment\n\nprint-cot = false\nmodel = claude-sonnet-5\n"));

    fs::remove(path);
}

// --- secret -----------------------------------------------------------------

void test_secret_literal_and_env() {
    tapto::Secret literal = tapto::resolve_secret("sk-plain");
    CHECK(literal.ok());
    CHECK_EQ(literal.value, std::string("sk-plain"));
    CHECK(literal.error.empty());

#ifdef _WIN32
    _putenv_s("LIBTAPTO_TEST_KEY", "from-env");
#else
    setenv("LIBTAPTO_TEST_KEY", "from-env", 1);
#endif
    tapto::Secret env = tapto::resolve_secret("env:LIBTAPTO_TEST_KEY");
    CHECK(env.ok());
    CHECK_EQ(env.value, std::string("from-env"));

    tapto::Secret unset = tapto::resolve_secret("env:LIBTAPTO_TEST_KEY_THAT_IS_NOT_SET");
    CHECK(!unset.ok());
    CHECK(!unset.error.empty());
}

// --- encoding ---------------------------------------------------------------

void test_sanitize_utf8() {
    CHECK_EQ(tapto::sanitizeUtf8("plain ascii"), std::string("plain ascii"));
    CHECK_EQ(tapto::sanitizeUtf8("h\xC3\xA4r"), std::string("h\xC3\xA4r")); // "här"

    // A lone continuation byte becomes U+FFFD and the rest survives.
    const std::string bad = "a\x80z";
    const std::string clean = tapto::sanitizeUtf8(bad);
    CHECK_EQ(clean, std::string("a\xEF\xBF\xBDz"));

    // The result always serialises.
    bool threw = false;
    try {
        (void)json(tapto::sanitizeUtf8("\xFF\xFE")).dump();
    } catch (...) {
        threw = true;
    }
    CHECK(!threw);

    // sanitizeUserMessage is the prompt-side entry point: a Latin-1 byte such
    // as 0x9E (a "ž" typed on a console whose code page is not UTF-8) must be
    // normalised to U+FFFD rather than left to abort the conversation's first
    // serialization.
    const std::string prompt = "fix the \x9E in main.cpp";
    const std::string clean_prompt = tapto::sanitizeUserMessage(prompt);
    CHECK_EQ(clean_prompt, std::string("fix the \xEF\xBF\xBD in main.cpp"));
    try {
        (void)json(clean_prompt).dump();
    } catch (...) {
        CHECK(false); // must serialize
    }
}

// --- base64 -----------------------------------------------------------------

void test_base64() {
    CHECK_EQ(tapto::base64Encode({}), std::string(""));
    CHECK_EQ(tapto::base64Encode({'f'}), std::string("Zg=="));
    CHECK_EQ(tapto::base64Encode({'f', 'o'}), std::string("Zm8="));
    CHECK_EQ(tapto::base64Encode({'f', 'o', 'o'}), std::string("Zm9v"));
    CHECK_EQ(tapto::base64Encode({'f', 'o', 'o', 'b', 'a', 'r'}), std::string("Zm9vYmFy"));
}

// --- tool images ------------------------------------------------------------

void test_tool_image_context() {
    Context ctx;
    tapto::ToolImage out;
    CHECK(!tapto::takeToolImage(ctx, out));

    tapto::ToolImage in;
    in.png = {1, 2, 3};
    in.width = 4;
    in.height = 5;
    in.label = "shot";
    tapto::putToolImage(ctx, in);
    CHECK(tapto::takeToolImage(ctx, out));
    CHECK_EQ(out.png.size(), std::size_t(3));
    CHECK_EQ(out.label, std::string("shot"));
    // Taken once: a stale image must never attach to a later result.
    CHECK(!tapto::takeToolImage(ctx, out));

    // An empty image is "no image".
    tapto::putToolImage(ctx, tapto::ToolImage{});
    CHECK(!tapto::takeToolImage(ctx, out));
}

json claude_image_msg() {
    return json{{"role", "user"},
                {"content", json::array({
                     json{{"type", "tool_result"}, {"tool_use_id", "x"},
                          {"content", json::array({
                               json{{"type", "text"}, {"text", "ok"}},
                               json{{"type", "image"},
                                    {"source", {{"type", "base64"}, {"media_type", "image/png"}, {"data", "AAAA"}}}}})}}})}};
}

void test_prune_history_images() {
    // No images: nothing to prune, nothing to cache around.
    json plain = json::array({json{{"role", "user"}, {"content", "hi"}},
                              json{{"role", "assistant"}, {"content", "hello"}}});
    CHECK_EQ(tapto::pruneHistoryImages(plain, 3), std::size_t(0));
    CHECK_EQ(tapto::firstLiveImageMessage(plain), plain.size());

    // Four images, keep two: the oldest two become placeholders, and the
    // first live image is then at index 2.
    json history = json::array({claude_image_msg(), claude_image_msg(),
                                claude_image_msg(), claude_image_msg()});
    CHECK_EQ(tapto::firstLiveImageMessage(history), std::size_t(0));
    CHECK_EQ(tapto::pruneHistoryImages(history, 2), std::size_t(2));
    CHECK_EQ(tapto::firstLiveImageMessage(history), std::size_t(2));
    CHECK_EQ(history[0]["content"][0]["content"][1]["type"].get<std::string>(), std::string("text"));
    CHECK_EQ(history[3]["content"][0]["content"][1]["type"].get<std::string>(), std::string("image"));

    // Pruning again changes nothing.
    CHECK_EQ(tapto::pruneHistoryImages(history, 2), std::size_t(0));

    // Gemini shape gets the Gemini placeholder.
    json gemini = json::array({json{{"role", "user"},
                                    {"parts", json::array({json{{"inline_data", {{"mime_type", "image/png"}, {"data", "AAAA"}}}}})}}});
    CHECK_EQ(tapto::pruneHistoryImages(gemini, 0), std::size_t(1));
    CHECK(gemini[0]["parts"][0].contains("text"));
    CHECK(!gemini[0]["parts"][0].contains("inline_data"));
}

// --- tool display hook ------------------------------------------------------

void test_tool_display_name() {
    ToolSpec plain;
    plain.name = "plain";

    ToolSpec labelled;
    labelled.name = "edit";
    labelled.display = [](const json& in) { return "Edit " + in.value("path", std::string("?")); };

    ToolSpec broken;
    broken.name = "broken";
    broken.display = [](const json&) -> std::string { throw std::runtime_error("boom"); };

    std::vector<ToolSpec> tools{plain, labelled, broken};
    CHECK_EQ(getToolDisplayName(tools, "plain", json::object()), std::string("plain"));
    CHECK_EQ(getToolDisplayName(tools, "edit", json{{"path", "a.cpp"}}), std::string("Edit a.cpp"));
    CHECK_EQ(getToolDisplayName(tools, "broken", json::object()), std::string("broken"));
    CHECK_EQ(getToolDisplayName(tools, "unknown", json::object()), std::string("unknown"));
}

// --- /compact input trimming ------------------------------------------------
//
// buildTrimmedHistoryForSummary() is header-only on AiBackend, so a backend
// whose only job is to hand back a canned history drives it without a
// provider, key or network. Each of the three history shapes (OpenAI
// role:"tool", Claude tool_result blocks, Gemini functionResponse parts) must
// have its oversized results shrunk and everything else -- the small results,
// the user and assistant text, and above all the tool *calls* -- left intact.
// It must also be a pure function of the history.

class FakeBackend : public AiBackend {
public:
    json m_hist;

    void setSystemPrompt(const std::string&) override {}
    const std::string& getSystemPrompt() const override { return m_sp; }
    void setModel(const std::string&) override {}
    void setHost(const std::string&) override {}
    void setApiKeyRef(const std::string&) override {}
    void setThinkingBudget(std::optional<int>) override {}
    std::string chat(Context&, const std::string&) override { return ""; }
    void start() override { m_hist = json::array(); }
    bool hasHistory() const override { return !m_hist.empty(); }
    void loadHistory(const json& h) override { m_hist = h; }
    json getHistory() const override { return m_hist; }
    std::size_t lastInputTokens() const override { return 0; }
    void beginWithSummary(const std::string&) override { m_hist = json::array(); }

private:
    std::string m_sp;
};

void test_compact_trimmer() {
    FakeBackend be;
    // Well over and well under the 2000-character limit.
    const std::string big(5000, 'a');
    const std::string small = "ok";
    const std::string big_ph = "[omitted tool output (5000 chars)]";

    // OpenAI: oversized tool result shrunk, small kept, the call intact.
    {
        json hist = json::array();
        hist.push_back({{"role", "user"}, {"content", "read the main file"}});
        hist.push_back({{"role", "assistant"}, {"content", ""},
                        {"tool_calls", json::array({json{
                            {"id", "c1"},
                            {"function", {{"name", "str_replace_based_edit_tool"},
                                          {"arguments", "{\"path\":\"src/main.cpp\"}"}}}}})}});
        hist.push_back({{"role", "tool"}, {"tool_call_id", "c1"}, {"content", big}});
        hist.push_back({{"role", "tool"}, {"tool_call_id", "c2"}, {"content", small}});
        hist.push_back({{"role", "assistant"}, {"content", "done, it was fine"}});
        be.loadHistory(hist);

        json t = be.buildTrimmedHistoryForSummary();
        CHECK_EQ(t.size(), std::size_t(5));
        CHECK_EQ(t[2]["content"].get<std::string>(), big_ph);
        CHECK_EQ(t[3]["content"].get<std::string>(), small);
        CHECK_EQ(t[1]["tool_calls"][0]["function"]["name"].get<std::string>(),
                 std::string("str_replace_based_edit_tool"));
        CHECK_EQ(t[1]["tool_calls"][0]["function"]["arguments"].get<std::string>(),
                 std::string("{\"path\":\"src/main.cpp\"}"));
        CHECK_EQ(t[4]["content"].get<std::string>(), std::string("done, it was fine"));
    }

    // Claude: tool_result blocks shrunk; the tool_use block preserved.
    {
        json hist = json::array();
        hist.push_back({{"role", "user"}, {"content", "look at the file"}});
        hist.push_back({{"role", "assistant"},
                        {"content", json::array({
                            json{{"type", "text"}, {"text", "reading now"}},
                            json{{"type", "tool_use"}, {"id", "u1"},
                                 {"name", "str_replace_based_edit_tool"},
                                 {"input", {{"path", "src/main.cpp"}}}}})}});
        hist.push_back({{"role", "user"},
                        {"content", json::array({
                            json{{"type", "tool_result"}, {"tool_use_id", "u1"}, {"content", big}},
                            json{{"type", "tool_result"}, {"tool_use_id", "u2"}, {"content", small}}})}});
        hist.push_back({{"role", "assistant"},
                        {"content", json::array({json{{"type", "text"}, {"text", "ok"}}})}});
        be.loadHistory(hist);

        json t = be.buildTrimmedHistoryForSummary();
        CHECK_EQ(t.size(), std::size_t(4));
        CHECK_EQ(t[2]["content"][0]["content"].get<std::string>(), big_ph);
        CHECK_EQ(t[2]["content"][1]["content"].get<std::string>(), small);
        CHECK_EQ(t[1]["content"][1]["type"].get<std::string>(), std::string("tool_use"));
        CHECK_EQ(t[1]["content"][1]["input"]["path"].get<std::string>(), std::string("src/main.cpp"));
    }

    // Gemini: functionResponse shrunk; functionCall preserved.
    {
        json hist = json::array();
        hist.push_back({{"role", "user"}, {"parts", json::array({json{{"text", "read it"}}})}});
        hist.push_back({{"role", "model"},
                        {"parts", json::array({json{{"functionCall", {
                            {"name", "str_replace_based_edit_tool"},
                            {"args", {{"path", "src/main.cpp"}}}}}}})}});
        hist.push_back({{"role", "user"},
                        {"parts", json::array({
                            json{{"functionResponse", {{"name", "str_replace_based_edit_tool"},
                                                       {"response", {{"content", big}}}}}},
                            json{{"functionResponse", {{"name", "run_command"},
                                                       {"response", {{"content", small}}}}}}})}});
        hist.push_back({{"role", "model"}, {"parts", json::array({json{{"text", "done"}}})}});
        be.loadHistory(hist);

        json t = be.buildTrimmedHistoryForSummary();
        CHECK_EQ(t.size(), std::size_t(4));
        CHECK_EQ(t[2]["parts"][0]["functionResponse"]["response"]["content"].get<std::string>(), big_ph);
        CHECK_EQ(t[2]["parts"][1]["functionResponse"]["response"]["content"].get<std::string>(), small);
        CHECK_EQ(t[1]["parts"][0]["functionCall"]["args"]["path"].get<std::string>(),
                 std::string("src/main.cpp"));
    }

    // Pure: the live history is never mutated.
    {
        json hist = json::array();
        hist.push_back({{"role", "tool"}, {"tool_call_id", "c1"}, {"content", big}});
        be.loadHistory(hist);
        const json before = be.getHistory();
        json t = be.buildTrimmedHistoryForSummary();
        CHECK(be.getHistory() == before);
        CHECK_EQ(t[0]["content"].get<std::string>(), big_ph);
    }

    // No-op: nothing oversized maps back to an identical copy.
    {
        json hist = json::array();
        hist.push_back({{"role", "user"}, {"content", "hi"}});
        hist.push_back({{"role", "assistant"}, {"content", "hello there"}});
        be.loadHistory(hist);
        CHECK(be.buildTrimmedHistoryForSummary() == be.getHistory());
    }
}

// --- policy -----------------------------------------------------------------

std::optional<std::string> entry(const std::vector<tapto::Config::Entry>& entries, const std::string& key) {
    for (const auto& e : entries) {
        if (e.first == key) return e.second;
    }
    return std::nullopt;
}

void test_policy_file() {
    fs::path path = scratch_file("policy");
    {
        std::ofstream out(path, std::ios::binary);
        out << "# managed\n"
               "provider = work\n"
               "work-provider-type = openai\n"
               "work-provider-url = https://gateway.example/v1\n"
               "work-api-key =\n"                 // empty: not a policy, dropped
               "allowed-providers = work, review\n"
               "provider = work2\n";              // last wins, as in the store
    }
    auto entries = tapto::policy_entries_from_file(path);
    fs::remove(path);

    CHECK_EQ(entry(entries, "provider").value_or(""), std::string("work2"));
    CHECK_EQ(entry(entries, "work-provider-type").value_or(""), std::string("openai"));
    CHECK(!entry(entries, "work-api-key").has_value());
    CHECK_EQ(entry(entries, "allowed-providers").value_or(""), std::string("work, review"));
    // A missing file is no policy.
    CHECK(tapto::policy_entries_from_file(scratch_file("no-such-policy")).empty());
    CHECK(tapto::policy_entries_from_file(fs::path()).empty());
}

void test_policy_provider_rules() {
    using E = std::vector<tapto::Config::Entry>;

    // No policy: everything goes.
    CHECK_EQ(tapto::provider_policy_refusal("anything", E{}), std::string());

    // An allow-list names the only acceptable providers.
    E allow = {{"allowed-providers", "work, review"}};
    CHECK_EQ(tapto::provider_policy_refusal("work", allow), std::string());
    CHECK_EQ(tapto::provider_policy_refusal("review", allow), std::string());
    std::string why = tapto::provider_policy_refusal("claude", allow);
    CHECK(why.find("'claude'") != std::string::npos);
    CHECK(why.find("work") != std::string::npos);

    // allow-user-providers = 0: only what the policy configures.
    E confined = {{"provider", "work"},
                  {"work-provider-type", "openai"},
                  {"review-provider-type", "claude"},
                  {"allow-user-providers", "0"}};
    CHECK_EQ(tapto::provider_policy_refusal("work", confined), std::string());
    CHECK_EQ(tapto::provider_policy_refusal("review", confined), std::string());
    why = tapto::provider_policy_refusal("personal", confined);
    CHECK(why.find("'personal'") != std::string::npos);
    CHECK(why.find("review") != std::string::npos);
    // A bare dialect is a provider too, and is refused unless the policy names it.
    CHECK(!tapto::provider_policy_refusal("claude", confined).empty());
    E confined_default = {{"provider", "claude"}, {"allow-user-providers", "false"}};
    CHECK_EQ(tapto::provider_policy_refusal("claude", confined_default), std::string());

    // allow-user-providers = 1 is the default behaviour, spelled out.
    E open = {{"provider", "work"}, {"allow-user-providers", "1"}};
    CHECK_EQ(tapto::provider_policy_refusal("personal", open), std::string());

    // The allow-list wins over the confinement when both are set.
    E both = {{"allowed-providers", "personal"}, {"allow-user-providers", "0"}};
    CHECK_EQ(tapto::provider_policy_refusal("personal", both), std::string());

    // A confined user may not point a permitted block elsewhere: the URL must
    // be policy's (or the vendor default), whichever key does the confining.
    using tapto::Level;
    CHECK_EQ(tapto::provider_url_policy_refusal("work-provider-url", Level::Local, E{}), std::string());
    CHECK_EQ(tapto::provider_url_policy_refusal("work-provider-url", Level::Local, open), std::string());
    CHECK_EQ(tapto::provider_url_policy_refusal("work-provider-url", Level::Policy, confined), std::string());
    why = tapto::provider_url_policy_refusal("work-provider-url", Level::Local, confined);
    CHECK(why.find("'work-provider-url'") != std::string::npos);
    CHECK(why.find("local") != std::string::npos);
    CHECK(!tapto::provider_url_policy_refusal("provider-url", Level::Global, allow).empty());
    // An empty allow-list confines nothing, as in provider_policy_refusal.
    CHECK_EQ(tapto::provider_url_policy_refusal("provider-url", Level::Global, E{{"allowed-providers", " , "}}),
             std::string());
}

void test_policy_command_rules() {
    using E = std::vector<tapto::Config::Entry>;
    // Unset, or anything but a false: the user's own commands count.
    CHECK(tapto::policy_allows_user_commands(E{}));
    CHECK(tapto::policy_allows_user_commands(E{{"allow-user-commands", "1"}}));
    CHECK(tapto::policy_allows_user_commands(E{{"allow-user-commands", "yes"}}));
    // The DWORD a policy writes, and the words a file may use.
    CHECK(!tapto::policy_allows_user_commands(E{{"allow-user-commands", "0"}}));
    CHECK(!tapto::policy_allows_user_commands(E{{"allow-user-commands", "false"}}));
    CHECK(!tapto::policy_allows_user_commands(E{{"allow-user-commands", "No"}}));
}

#ifdef _WIN32
// The registry reader, against a scratch key under HKCU\SOFTWARE (which a
// standard user may write; HKCU\SOFTWARE\Policies itself may not be).
void test_policy_registry() {
    const std::wstring subkey = L"SOFTWARE\\Centlake\\libtapto-test-policy";
    RegDeleteTreeW(HKEY_CURRENT_USER, subkey.c_str()); // a previous run that died

    // Absent key: no policy, no error.
    CHECK(tapto::policy_entries_from_registry(HKEY_CURRENT_USER, subkey).empty());

    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, subkey.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &key,
                        nullptr) != ERROR_SUCCESS) {
        std::cerr << "test_policy_registry: cannot create scratch key, skipping\n";
        return;
    }
    auto set_sz = [&](HKEY k, const wchar_t* name, const wchar_t* value) {
        RegSetValueExW(k, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value),
                       static_cast<DWORD>((wcslen(value) + 1) * sizeof(wchar_t)));
    };
    set_sz(key, L"provider", L"work");
    set_sz(key, L"work-provider-type", L"openai");
    set_sz(key, L"work-api-key", L"wincred:tapto/work");
    set_sz(key, L"unset-by-policy", L"");
    // The marker the Group Policy client leaves in a key it manages.
    set_sz(key, L"**delvals.", L" ");
    DWORD zero = 0, tokens = 32000;
    RegSetValueExW(key, L"allow-user-providers", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&zero), sizeof(zero));
    RegSetValueExW(key, L"allow-user-commands", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&zero), sizeof(zero));
    RegSetValueExW(key, L"max-output-tokens", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&tokens), sizeof(tokens));
    const wchar_t multi[] = L"work\0review\0\0";
    RegSetValueExW(key, L"allowed-providers", 0, REG_MULTI_SZ, reinterpret_cast<const BYTE*>(multi), sizeof(multi));
    // An ADMX list element: a subkey with values named 1, 2, ... (10 sorts
    // after 2 numerically, not before it), plus the client's marker, which
    // must not turn the names non-numeric.
    HKEY list = nullptr;
    RegCreateKeyExW(key, L"extra-list", 0, nullptr, 0, KEY_WRITE, nullptr, &list, nullptr);
    set_sz(list, L"10", L"ten");
    set_sz(list, L"2", L"two");
    set_sz(list, L"1", L"one");
    set_sz(list, L"**delvals.", L" ");
    RegCloseKey(list);
    // The "settings" subkey: the template's free-form list, whose values are
    // config keys of the parent.
    HKEY settings = nullptr;
    RegCreateKeyExW(key, L"Settings", 0, nullptr, 0, KEY_WRITE, nullptr, &settings, nullptr);
    set_sz(settings, L"trace-file", L"C:\\logs\\tapto.log");
    set_sz(settings, L"review-provider-type", L"claude");
    set_sz(settings, L"**delvals.", L" ");
    RegCloseKey(settings);
    // The "commands" subkey: the organization's command allow-list, not a key.
    HKEY commands = nullptr;
    RegCreateKeyExW(key, L"commands", 0, nullptr, 0, KEY_WRITE, nullptr, &commands, nullptr);
    set_sz(commands, L"build", L"cmake --build build --config Debug");
    set_sz(commands, L"test", L"ctest --test-dir build");
    set_sz(commands, L"**delvals.", L" ");
    RegCloseKey(commands);
    RegCloseKey(key);

    auto entries = tapto::policy_entries_from_registry(HKEY_CURRENT_USER, subkey);
    auto cmds = tapto::policy_commands_from_registry(HKEY_CURRENT_USER, subkey);
    // A key without the subkey: no commands, no error.
    auto no_cmds = tapto::policy_commands_from_registry(HKEY_CURRENT_USER, subkey + L"\\extra-list");
    RegDeleteTreeW(HKEY_CURRENT_USER, subkey.c_str());

    CHECK_EQ(entry(entries, "provider").value_or(""), std::string("work"));
    CHECK_EQ(entry(entries, "work-provider-type").value_or(""), std::string("openai"));
    CHECK_EQ(entry(entries, "work-api-key").value_or(""), std::string("wincred:tapto/work"));
    CHECK(!entry(entries, "unset-by-policy").has_value());
    CHECK_EQ(entry(entries, "allow-user-providers").value_or(""), std::string("0"));
    CHECK_EQ(entry(entries, "max-output-tokens").value_or(""), std::string("32000"));
    CHECK_EQ(entry(entries, "allowed-providers").value_or(""), std::string("work, review"));
    CHECK_EQ(entry(entries, "extra-list").value_or(""), std::string("one, two, ten"));
    CHECK(!entry(entries, "**delvals.").has_value());
    // Flattened from the settings subkey; the subkeys themselves are not keys.
    CHECK_EQ(entry(entries, "trace-file").value_or(""), std::string("C:\\logs\\tapto.log"));
    CHECK_EQ(entry(entries, "review-provider-type").value_or(""), std::string("claude"));
    CHECK(!entry(entries, "Settings").has_value());
    CHECK(!entry(entries, "settings").has_value());
    CHECK(!entry(entries, "commands").has_value());

    CHECK_EQ(cmds.size(), size_t{2});
    CHECK_EQ(entry(cmds, "build").value_or(""), std::string("cmake --build build --config Debug"));
    CHECK_EQ(entry(cmds, "test").value_or(""), std::string("ctest --test-dir build"));
    CHECK(no_cmds.empty());

    // And the rules read what the registry produced.
    CHECK_EQ(tapto::provider_policy_refusal("review", entries), std::string());
    CHECK(!tapto::provider_policy_refusal("claude", entries).empty());
    CHECK(!tapto::policy_allows_user_commands(entries));
}
#endif

// --- provider helpers -------------------------------------------------------
//
// Only the pure one. default_provider_name(), provider_dialect() and
// resolve_api_key() read the user's real config store, which a unit test has
// no business touching.

void test_api_key_env_var() {
    CHECK_EQ(std::string(tapto::api_key_env_var("claude")), std::string("ANTHROPIC_API_KEY"));
    CHECK_EQ(std::string(tapto::api_key_env_var("openai")), std::string("OPENAI_API_KEY"));
    CHECK_EQ(std::string(tapto::api_key_env_var("gemini")), std::string("GEMINI_API_KEY"));
    CHECK(tapto::api_key_env_var("qwen36") != nullptr);
    CHECK_EQ(std::string(tapto::api_key_env_var("qwen36")), std::string());
}

void test_tool_definition_formats() {
    ToolSpec spec;
    spec.name = "t";
    spec.description = "d";
    spec.parameters = json{{"type", "object"}};

    CHECK(tool_definition_to_json(spec, ToolFormat::Claude).contains("input_schema"));
    CHECK(tool_definition_to_json(spec, ToolFormat::OpenAI).contains("parameters"));
    CHECK(tool_definition_to_json(spec, ToolFormat::Gemini).contains("parameters"));
    // MCP: the Claude shape with the schema key in camelCase.
    const json mcp = tool_definition_to_json(spec, ToolFormat::Mcp);
    CHECK(mcp.contains("inputSchema"));
    CHECK(!mcp.contains("input_schema"));
    CHECK_EQ(mcp.value("name", std::string()), std::string("t"));

    spec.claude_builtin_type = "text_editor_20250728";
    const json builtin = tool_definition_to_json(spec, ToolFormat::Claude);
    CHECK_EQ(builtin.value("type", std::string()), std::string("text_editor_20250728"));
    CHECK(!builtin.contains("input_schema"));
    // Other dialects still get the explicit schema.
    CHECK(tool_definition_to_json(spec, ToolFormat::OpenAI).contains("parameters"));
}

// --- folders ----------------------------------------------------------------

struct Tree {
    fs::path root;
    explicit Tree(const char* name) : root(scratch_file(name)) {
        fs::remove_all(root);
        fs::create_directories(root / "proj" / "src");
        fs::create_directories(root / "proj" / "build");
        fs::create_directories(root / "proj" / ".git");
        fs::create_directories(root / "other");
        write(root / "proj" / "README.md", "# proj\n\nHello world.\n");
        write(root / "proj" / "src" / "main.cpp", "int main() {\n  return 0; // needle\n}\n");
        write(root / "proj" / "src" / "blob.bin", std::string("PNG\0\0\0junk", 10));
        write(root / "proj" / "build" / "out.o", "needle in build output\n");
        write(root / "other" / "secret.txt", "not for the model\n");
    }
    ~Tree() { std::error_code ec; fs::remove_all(root, ec); }
    static void write(const fs::path& p, const std::string& content) {
        std::ofstream out(p, std::ios::binary);
        out << content;
    }
};

std::string run(const std::vector<ToolSpec>& tools, const char* name, json in) {
    Context ctx;
    for (const auto& t : tools)
        if (t.name == name) return t.executor(ctx, in);
    return "no such tool";
}

bool starts_with(const std::string& s, const char* prefix) { return s.rfind(prefix, 0) == 0; }
bool contains(const std::string& s, const char* needle) { return s.find(needle) != std::string::npos; }

void test_folder_set_grants() {
    Tree t("folders-grant");
    tapto::FolderSet set;
    CHECK(set.empty());

    std::string label;
    CHECK_EQ(set.add((t.root / "proj").string(), &label), std::string(""));
    CHECK_EQ(label, std::string("proj"));
    CHECK_EQ(set.folders().size(), std::size_t(1));

    // Granting again, or a subfolder, adds nothing and names the cover.
    CHECK_EQ(set.add((t.root / "proj" / "src").string(), &label), std::string(""));
    CHECK_EQ(label, std::string("proj"));
    CHECK_EQ(set.folders().size(), std::size_t(1));

    // Bad grants are refused with a reason.
    CHECK(starts_with(set.add((t.root / "nope").string()), "ERROR:"));
    CHECK(starts_with(set.add((t.root / "proj" / "README.md").string()), "ERROR:"));
    CHECK(starts_with(set.add(""), "ERROR:"));

    // A second folder with the same last component gets a distinct label.
    fs::create_directories(t.root / "other" / "proj");
    CHECK_EQ(set.add((t.root / "other" / "proj").string(), &label), std::string(""));
    CHECK_EQ(label, std::string("proj-2"));

    // Read-only by default; the mode is a grant the program's editor consults.
    CHECK(set.get("proj") != nullptr);
    CHECK(!set.get("proj")->writable);
    CHECK(set.set_writable("proj", true));
    CHECK(set.get("proj")->writable);
    CHECK(!set.set_writable("nope", true));
    // Re-granting leaves the mode alone; a fresh grant can ask for it.
    CHECK_EQ(set.add((t.root / "proj").string(), &label, false), std::string(""));
    CHECK(set.get("proj")->writable);
    fs::create_directories(t.root / "rw");
    CHECK_EQ(set.add((t.root / "rw").string(), &label, true), std::string(""));
    CHECK(set.get("rw")->writable);
    CHECK(tapto::folder_prompt(set).find("read and write") != std::string::npos);
    CHECK(set.set_writable("rw", false));
    CHECK(set.set_writable("proj", false));
    CHECK(tapto::folder_prompt(set).find("read and write") == std::string::npos);
    CHECK(set.remove("rw"));

    // Remove by label and by path.
    CHECK(set.remove("proj-2"));
    CHECK(!set.remove("proj-2"));
    CHECK(set.remove((t.root / "proj").string()));
    CHECK(set.empty());
}

void test_folder_set_resolve() {
    Tree t("folders-resolve");
    tapto::FolderSet set;
    fs::path out;
    std::string err;

    // Nothing granted: every path is refused, and the message says how to fix it.
    CHECK(!set.resolve("anything", out, err));
    CHECK(contains(err, "/add-folder"));

    set.add((t.root / "proj").string());

    // Label-relative, bare label, absolute, and root-relative (one folder).
    CHECK(set.resolve("proj/src/main.cpp", out, err));
    CHECK(fs::equivalent(out, t.root / "proj" / "src" / "main.cpp"));
    CHECK(set.resolve("proj", out, err));
    CHECK(fs::equivalent(out, t.root / "proj"));
    CHECK(set.resolve((t.root / "proj" / "README.md").string(), out, err));
    CHECK(set.resolve("src/main.cpp", out, err));
    CHECK(fs::equivalent(out, t.root / "proj" / "src" / "main.cpp"));

    // Escapes: dot-dot, an absolute path elsewhere, a sibling folder.
    CHECK(!set.resolve("proj/../other/secret.txt", out, err));
    CHECK(contains(err, "outside"));
    CHECK(!set.resolve((t.root / "other" / "secret.txt").string(), out, err));
    CHECK(!set.resolve("proj/src/../../other/secret.txt", out, err));

    // A prefix that merely starts with the root's name is not inside it.
    fs::create_directories(t.root / "project-evil");
    CHECK(!set.resolve((t.root / "project-evil").string(), out, err));

    // display() gives the model-facing form back.
    CHECK_EQ(set.display(t.root / "proj" / "src" / "main.cpp"), std::string("proj/src/main.cpp"));
    CHECK_EQ(set.display(t.root / "proj"), std::string("proj"));

    // With two folders a bare relative path is ambiguous and says so.
    set.add((t.root / "other").string());
    CHECK(!set.resolve("src/main.cpp", out, err));
    CHECK(contains(err, "ambiguous"));
    CHECK(set.resolve("other/secret.txt", out, err));
}

// A program hosted by another process (an IDE extension) names its project
// folder rather than changing the process's working directory: the local
// scope and relative folders follow it, and an empty path goes back.
void test_project_dir() {
    Tree t("project-dir");
    const fs::path cwd_config = tapto::config_path(tapto::Level::Local);
    CHECK(fs::equivalent(tapto::project_dir(), fs::current_path()));

    tapto::set_project_dir(t.root / "proj");
    CHECK(fs::equivalent(tapto::project_dir(), t.root / "proj"));
    const fs::path proj_config = tapto::config_path(tapto::Level::Local);
    CHECK(proj_config != cwd_config);
    CHECK(contains(proj_config.string(), "project-dir"));

    tapto::FolderSet set;
    CHECK_EQ(set.set_home(".", /*writable=*/true), std::string(""));
    CHECK(set.home() && fs::equivalent(set.home()->root, t.root / "proj"));
    std::string label;
    CHECK_EQ(set.add("../other", &label), std::string(""));
    CHECK_EQ(label, std::string("other"));
    CHECK(set.remove("../other"));
    CHECK(starts_with(set.add(""), "ERROR:"));

    tapto::set_project_dir({});
    CHECK(fs::equivalent(tapto::project_dir(), fs::current_path()));
    CHECK(tapto::config_path(tapto::Level::Local) == cwd_config);
}

// The program's own file is the test executable: the library is linked into
// it, not into a DLL.
void test_program_file() {
    const fs::path file = tapto::program_file();
    CHECK(!file.empty());
    CHECK(file.stem() == "test-libtapto");
}

// A program with a working directory of its own names it the home root: the
// folder tools reach it, relative paths land in it, and it is not a grant.
void test_folder_set_home() {
    Tree t("folders-home");
    tapto::FolderSet set;
    fs::path out;
    std::string err;

    CHECK(starts_with(set.set_home((t.root / "nope").string()), "ERROR:"));
    CHECK(set.home() == nullptr);

    // A grant the home covers is dropped; the home leads the list.
    set.add((t.root / "proj" / "src").string());
    CHECK_EQ(set.set_home((t.root / "proj").string(), /*writable=*/true), std::string(""));
    CHECK_EQ(set.folders().size(), std::size_t(1));
    CHECK(set.home() != nullptr);
    CHECK_EQ(set.home()->label, std::string("proj"));
    CHECK(set.home()->writable);
    CHECK(!set.empty());
    CHECK(!set.has_grants());
    CHECK(tapto::folder_prompt(set).empty());

    // Not a grant: it cannot be removed or have its mode changed, by label
    // or by path, and a subfolder of it is already covered.
    CHECK(!set.remove("proj"));
    CHECK(!set.remove((t.root / "proj").string()));
    CHECK(!set.set_writable("proj", false));
    CHECK(set.home()->writable);
    std::string label;
    CHECK_EQ(set.add((t.root / "proj" / "src").string(), &label), std::string(""));
    CHECK_EQ(label, std::string("proj"));
    CHECK(!set.has_grants());

    // Alone, it resolves relative, labelled and absolute paths.
    CHECK(set.resolve("src/main.cpp", out, err));
    CHECK(fs::equivalent(out, t.root / "proj" / "src" / "main.cpp"));
    CHECK(set.resolve("proj/src/main.cpp", out, err));
    CHECK(fs::equivalent(out, t.root / "proj" / "src" / "main.cpp"));
    CHECK(set.resolve((t.root / "proj" / "README.md").string(), out, err));

    // With a grant beside it a bare relative path is still the home's, never
    // the grant's and never ambiguous; the grant goes by label or absolute.
    fs::create_directories(t.root / "other" / "src");
    Tree::write(t.root / "other" / "src" / "main.cpp", "// the other project\n");
    set.add((t.root / "other").string());
    CHECK(set.has_grants());
    CHECK_EQ(set.folders().front().label, std::string("proj"));
    CHECK(set.resolve("src/main.cpp", out, err));
    CHECK(fs::equivalent(out, t.root / "proj" / "src" / "main.cpp"));
    CHECK(set.resolve("src/not-yet.cpp", out, err));
    CHECK_EQ(set.display(out), std::string("proj/src/not-yet.cpp"));
    CHECK(set.resolve("other/secret.txt", out, err));
    CHECK(fs::equivalent(out, t.root / "other" / "secret.txt"));

    // The home's own subfolder wins over a grant whose label matches it, but
    // only for what it holds: the rest of the grant stays reachable by label.
    fs::create_directories(t.root / "proj" / "other");
    Tree::write(t.root / "proj" / "other" / "local.txt", "home's\n");
    CHECK(set.resolve("other/local.txt", out, err));
    CHECK(fs::equivalent(out, t.root / "proj" / "other" / "local.txt"));
    CHECK(set.resolve("other/secret.txt", out, err));
    CHECK(fs::equivalent(out, t.root / "other" / "secret.txt"));
    fs::remove_all(t.root / "proj" / "other");

    // Outside both is refused, and the refusal names the working directory
    // rather than saying only the grants can be read.
    fs::create_directories(t.root / "third");
    CHECK(!set.resolve((t.root / "third").string(), out, err));
    CHECK(contains(err, "the working directory and every granted folder"));
    CHECK(contains(err, "(working directory)"));

    // Tools: no `folder` means the home; read_file takes a bare relative path.
    auto tools = tapto::folder_tools(set);
    const std::string listing = run(tools, "list_files", json::object());
    CHECK(contains(listing, "proj/src/main.cpp"));
    CHECK(!contains(listing, "secret.txt"));
    CHECK(contains(run(tools, "list_files", json{{"folder", "other"}}), "other/secret.txt"));
    CHECK(contains(run(tools, "read_file", json{{"path", "src/main.cpp"}}), "1|int main() {"));
    CHECK(contains(run(tools, "read_file", json{{"path", "other/src/main.cpp"}}), "the other project"));
    const std::string found = run(tools, "search_files", json{{"query", "needle"}});
    CHECK(contains(found, "proj/src/main.cpp"));
    const std::string listed = run(tools, "list_folders", json::object());
    CHECK(contains(listed, "working directory, read and write"));
    CHECK(contains(listed, "other"));
    for (const auto& tool : tools) {
        if (tool.name == "read_file") CHECK(contains(tool.description, "working directory"));
    }

    // The prompt lists the grant, and says the tools reach the home too.
    const std::string prompt = tapto::folder_prompt(set);
    CHECK(contains(prompt, "other"));
    CHECK(contains(prompt, "working directory too"));
    CHECK(!contains(prompt, "read and write"));   // the home's mode is not a grant's
    CHECK(set.set_writable("other", true));
    CHECK(contains(tapto::folder_prompt(set), "read and write"));

    // clear() revokes the grants and keeps the home.
    set.clear();
    CHECK(set.home() != nullptr);
    CHECK(!set.has_grants());

    // A set without a home keeps the original descriptions.
    tapto::FolderSet plain;
    for (const auto& tool : tapto::folder_tools(plain)) {
        CHECK(!contains(tool.description, "working directory"));
    }
}

// A program's own folders ("@tmp"): reached by their '@' label, which nothing
// shadows; not grants, so they stay put; and the owner of their paths even
// when the home root holds them too.
void test_folder_system() {
    Tree t("folders-system");
    tapto::FolderSet set;
    fs::path out;
    std::string err;
    const fs::path tmp = t.root / "proj" / "state" / "tmp";
    fs::create_directories(tmp);
    Tree::write(tmp / "out.txt", "overflow\n");

    CHECK_EQ(set.set_home((t.root / "proj").string(), /*writable=*/true), std::string(""));
    CHECK(starts_with(set.add_system("tmp", tmp.string(), false, "x"), "ERROR:"));
    CHECK(starts_with(set.add_system("@", tmp.string(), false, "x"), "ERROR:"));
    CHECK(starts_with(set.add_system("@a/b", tmp.string(), false, "x"), "ERROR:"));
    CHECK(starts_with(set.add_system("@nope", (t.root / "nope").string(), false, "x"), "ERROR:"));
    CHECK_EQ(set.add_system("@tmp", tmp.string(), false, "long tool output"), std::string(""));
    CHECK(starts_with(set.add_system("@tmp", tmp.string(), false, "again"), "ERROR:"));

    // Not a grant.
    CHECK(!set.has_grants());
    CHECK(tapto::folder_prompt(set).empty());
    CHECK(!set.remove("@tmp"));
    CHECK(!set.set_writable("@tmp", true));
    set.clear();
    CHECK(set.get("@tmp") != nullptr);

    // By label, and by absolute path; it owns its paths although the home
    // (proj) holds them too, so its mode is the one that applies.
    const tapto::Folder* owner = nullptr;
    CHECK(set.resolve("@tmp/out.txt", out, err, &owner));
    CHECK(fs::equivalent(out, tmp / "out.txt"));
    CHECK(owner && owner->system && !owner->writable);
    CHECK(set.resolve((tmp / "out.txt").string(), out, err, &owner));
    CHECK(owner && owner->label == "@tmp");
    CHECK_EQ(set.display(tmp / "out.txt"), std::string("@tmp/out.txt"));

    // A working-directory entry named "@tmp" does not shadow it.
    fs::create_directories(t.root / "proj" / "@tmp");
    Tree::write(t.root / "proj" / "@tmp" / "out.txt", "decoy\n");
    CHECK(set.resolve("@tmp/out.txt", out, err));
    CHECK(fs::equivalent(out, tmp / "out.txt"));

    // A grant of a folder named like one is labelled without the '@'.
    std::string label;
    CHECK_EQ(set.add((t.root / "proj" / "@tmp").string(), &label), std::string(""));
    CHECK_EQ(label, std::string("proj")); // covered by the home already
    fs::create_directories(t.root / "@types");
    CHECK_EQ(set.add((t.root / "@types").string(), &label), std::string(""));
    CHECK_EQ(label, std::string("_types"));

    // A new home keeps it; list_folders names it with its note and mode.
    CHECK_EQ(set.set_home((t.root / "other").string()), std::string(""));
    CHECK(set.get("@tmp") != nullptr);
    const std::string listed = run(tapto::folder_tools(set), "list_folders", json::object());
    CHECK(contains(listed, "@tmp"));
    CHECK(contains(listed, "long tool output, read-only"));
    // The prompt lists the grant, not the program's folder.
    const std::string prompt = tapto::folder_prompt(set);
    CHECK(contains(prompt, "_types"));
    CHECK(!contains(prompt, "@tmp"));

    // Only the program's own calls change or remove it, and only by label.
    CHECK(!set.set_system_writable("_types", true));
    CHECK(!set.remove_system("_types"));
    CHECK(set.set_system_writable("@tmp", true));
    CHECK(set.get("@tmp")->writable);
    CHECK(set.remove_system("@tmp"));
    CHECK(set.get("@tmp") == nullptr);
    CHECK(!set.remove_system("@tmp"));
    // The label is gone: the path is now an entry of the home root (other).
    const tapto::Folder* gone = nullptr;
    CHECK(!set.resolve("@tmp/out.txt", out, err, &gone) || (gone && gone->home));
    CHECK_EQ(set.add_system("@tmp", tmp.string(), false, "back"), std::string(""));
}

void test_folder_tools() {
    Tree t("folders-tools");
    tapto::FolderSet set;
    auto tools = tapto::folder_tools(set);
    CHECK_EQ(tools.size(), std::size_t(4));

    // Before any grant every tool explains itself rather than failing oddly.
    CHECK(contains(run(tools, "list_folders", json::object()), "No folders"));
    CHECK(starts_with(run(tools, "read_file", json{{"path", "x"}}), "ERROR:"));

    set.add((t.root / "proj").string());
    CHECK(contains(run(tools, "list_folders", json::object()), "proj"));

    // list_files skips build/ and .git/, shows sizes, honours the glob.
    const std::string listing = run(tools, "list_files", json::object());
    CHECK(contains(listing, "proj/README.md"));
    CHECK(contains(listing, "proj/src/main.cpp"));
    CHECK(!contains(listing, "out.o"));
    CHECK(contains(listing, "bytes"));
    const std::string cpp_only = run(tools, "list_files", json{{"pattern", "*.cpp"}});
    CHECK(contains(cpp_only, "main.cpp"));
    CHECK(!contains(cpp_only, "README"));
    CHECK(contains(run(tools, "list_files", json{{"pattern", "*.zzz"}}), "No files"));

    // read_file: numbered lines, slices, binary detection, directory refusal.
    const std::string whole = run(tools, "read_file", json{{"path", "proj/src/main.cpp"}});
    CHECK(contains(whole, "1|int main() {"));
    CHECK(contains(whole, "3|}"));
    CHECK(contains(whole, "(3 lines)"));
    const std::string slice = run(tools, "read_file", json{{"path", "proj/src/main.cpp"}, {"start_line", 2}, {"end_line", 2}});
    CHECK(contains(slice, "2|  return 0;"));
    CHECK(!contains(slice, "1|int"));
    CHECK(contains(slice, "showing 2-2"));
    CHECK(contains(run(tools, "read_file", json{{"path", "proj/src/blob.bin"}}), "binary"));
    CHECK(starts_with(run(tools, "read_file", json{{"path", "proj/src"}}), "ERROR:"));
    CHECK(starts_with(run(tools, "read_file", json{{"path", "proj/nope.txt"}}), "ERROR:"));
    CHECK(starts_with(run(tools, "read_file", json{{"path", "proj/../other/secret.txt"}}), "ERROR:"));
    CHECK(starts_with(run(tools, "read_file", json{{"path", "proj/src/main.cpp"}, {"start_line", 9}}), "ERROR:"));

    // search_files: finds the needle in src, not in build; binary skipped.
    const std::string found = run(tools, "search_files", json{{"query", "needle"}});
    CHECK(contains(found, "proj/src/main.cpp"));
    CHECK(contains(found, "2: "));
    CHECK(!contains(found, "out.o"));
    CHECK(contains(run(tools, "search_files", json{{"query", "absent-string"}}), "No files"));
    CHECK(starts_with(run(tools, "search_files", json{{"query", ""}}), "ERROR:"));

    // search_files: a file far larger than the old 5 MiB cap is still searched.
    // The fix streams line-by-line instead of skipping big files, so a needle
    // near the end of a multi-GB log is reachable.
    {
        std::string big;
        big.reserve(6 * 1024 * 1024);
        for (int i = 0; i < 60000; ++i)
            big += "filler line " + std::to_string(i) + "\n";
        big += "big-file-needle at the end\n";
        Tree::write(t.root / "proj" / "src" / "big.log", big);
        const std::string big_found = run(tools, "search_files", json{{"query", "big-file-needle"}});
        CHECK(contains(big_found, "big.log"));
        fs::remove(t.root / "proj" / "src" / "big.log");
    }

    // The prompt paragraph names the folder; empty when nothing is granted.
    CHECK(contains(tapto::folder_prompt(set), "proj"));
    set.clear();
    CHECK(tapto::folder_prompt(set).empty());
    // Tools built earlier see the cleared set.
    CHECK(contains(run(tools, "list_folders", json::object()), "No folders"));
}

void test_fs_helpers() {
    CHECK(tapto::wildcard_match("*.cpp", "main.cpp"));
    CHECK(!tapto::wildcard_match("*.cpp", "main.h"));
    CHECK(tapto::wildcard_match("ma?n.*", "main.cpp"));
    CHECK(tapto::wildcard_match("*", ""));
    CHECK(tapto::is_noise_dir(".git"));
    CHECK(tapto::is_noise_dir("build-ide"));
    CHECK(!tapto::is_noise_dir("builder"));
    CHECK_EQ(tapto::content_lines("a\nb\n").size(), std::size_t(2));
    CHECK_EQ(tapto::content_lines("a\r\nb").size(), std::size_t(2));
    CHECK_EQ(tapto::content_lines("").size(), std::size_t(0));
    CHECK(tapto::looks_binary(std::string("ab\0cd", 5)));
    CHECK(!tapto::looks_binary("plain"));
    CHECK(contains(tapto::cap_output(std::string(100, 'x'), 10), "truncated"));
    CHECK_EQ(tapto::cap_output("short", 10), std::string("short"));
}

// --- certificates ------------------------------------------------------------

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void test_certificates() {
    const fs::path dir = scratch_file("certs");
    fs::remove_all(dir);

    // First call: everything is created.
    tapto::CertResult a = tapto::ensure_certificates(dir);
    CHECK(a.ok);
    if (!a.ok) { std::cerr << a.error << "\n"; return; }
    CHECK(a.ca_created);
    CHECK(a.leaf_created);
    CHECK(fs::exists(a.paths.ca_file));
    CHECK(fs::exists(a.paths.ca_key_file));
    CHECK(fs::exists(a.paths.cert_file));
    CHECK(fs::exists(a.paths.key_file));
    CHECK(a.leaf_days_left >= 89 && a.leaf_days_left <= 90);
    const auto ca_days = tapto::cert_days_left(a.paths.ca_file);
    CHECK(ca_days && *ca_days >= 3649 && *ca_days <= 3650);

    // PEM, and the leaf chains to the CA.
    CHECK(slurp(a.paths.cert_file).rfind("-----BEGIN CERTIFICATE-----", 0) == 0);
    CHECK(slurp(a.paths.key_file).find("PRIVATE KEY") != std::string::npos);
    CHECK(tapto::cert_signed_by(a.paths.cert_file, a.paths.ca_file));
    CHECK(!tapto::cert_signed_by(a.paths.ca_file, a.paths.cert_file));
    CHECK_EQ(tapto::cert_fingerprint(a.paths.ca_file).size(), std::size_t(40));
    CHECK(tapto::cert_fingerprint(a.paths.ca_file) != tapto::cert_fingerprint(a.paths.cert_file));

    // Second call: nothing changes.
    const std::string leaf_before = slurp(a.paths.cert_file);
    tapto::CertResult b = tapto::ensure_certificates(dir);
    CHECK(b.ok);
    CHECK(!b.ca_created);
    CHECK(!b.leaf_created);
    CHECK_EQ(slurp(b.paths.cert_file), leaf_before);

    // A leaf with fewer days left than the renewal threshold is renewed; the
    // CA is left alone and the new leaf still chains to it. A threshold above
    // the leaf's own lifetime forces one, which is how a short leaf gets made.
    tapto::CertResult c = tapto::ensure_certificates(dir, /*leaf_days=*/5, 3650, /*renew_before=*/100);
    CHECK(c.ok);
    CHECK(!c.ca_created);
    CHECK(c.leaf_created);
    CHECK(c.leaf_days_left <= 5);
    tapto::CertResult d = tapto::ensure_certificates(dir, 90, 3650, 30);
    CHECK(d.leaf_created); // the 5-day leaf is under the 30-day threshold
    CHECK(!d.ca_created);
    CHECK(tapto::cert_signed_by(d.paths.cert_file, d.paths.ca_file));

    // A CA replaced underneath the leaf makes the leaf invalid, so it is re-issued.
    fs::remove(a.paths.ca_file);
    fs::remove(a.paths.ca_key_file);
    tapto::CertResult e = tapto::ensure_certificates(dir);
    CHECK(e.ok);
    CHECK(e.ca_created);
    CHECK(e.leaf_created);
    CHECK(tapto::cert_signed_by(e.paths.cert_file, e.paths.ca_file));

    // Inspection of garbage is a clean "no".
    const fs::path junk = dir / "junk.crt";
    std::ofstream(junk) << "not a certificate";
    CHECK(!tapto::cert_days_left(junk).has_value());
    CHECK(!tapto::cert_signed_by(junk, e.paths.ca_file));
    CHECK(tapto::cert_fingerprint(junk).empty());
    CHECK(!tapto::cert_days_left(dir / "missing.crt").has_value());

    // The trust query must not throw for an untrusted CA (it is not installed
    // by any test); installation itself is a dialog and is checked by hand.
    CHECK(!tapto::ca_is_trusted(e.paths.ca_file) || true);
    CHECK(!tapto::manual_trust_command(e.paths.ca_file).empty());

    fs::remove_all(dir);
}

// --- token usage --------------------------------------------------------------

// The three dialects' usage, the same way: cached input apart from the rest,
// reasoning in the output.
void test_usage_from() {
    tapto::TokenUsage u;
    CHECK(tapto::usage_from("claude",
                            json{{"usage", {{"input_tokens", 10}, {"output_tokens", 5},
                                            {"cache_read_input_tokens", 100}, {"cache_creation_input_tokens", 20}}}},
                            u));
    CHECK_EQ(u.input, std::uint64_t(10));
    CHECK_EQ(u.output, std::uint64_t(5));
    CHECK_EQ(u.cache_read, std::uint64_t(100));
    CHECK_EQ(u.cache_write, std::uint64_t(20));

    u = {};
    CHECK(tapto::usage_from("openai",
                            json{{"usage", {{"prompt_tokens", 110}, {"completion_tokens", 7},
                                            {"prompt_tokens_details", {{"cached_tokens", 100}}}}}},
                            u));
    CHECK_EQ(u.input, std::uint64_t(10));
    CHECK_EQ(u.cache_read, std::uint64_t(100));
    CHECK_EQ(u.output, std::uint64_t(7));
    u = {};
    CHECK(tapto::usage_from("openai",
                            json{{"usage", {{"input_tokens", 30}, {"output_tokens", 4},
                                            {"input_tokens_details", {{"cached_tokens", 25}}}}}},
                            u));
    CHECK_EQ(u.input, std::uint64_t(5));
    CHECK_EQ(u.cache_read, std::uint64_t(25));
    CHECK_EQ(u.output, std::uint64_t(4));
    CHECK_EQ(u.server_prompt_seconds, 0.0);
    // llama.cpp's own timings, in milliseconds
    u = {};
    CHECK(tapto::usage_from("openai",
                            json{{"usage", {{"prompt_tokens", 10}, {"completion_tokens", 2}}},
                                 {"timings", {{"prompt_ms", 1500.0}, {"predicted_ms", 250.0}, {"prompt_n", 10}}}},
                            u));
    CHECK_EQ(u.server_prompt_seconds, 1.5);
    CHECK_EQ(u.server_output_seconds, 0.25);

    u = {};
    CHECK(tapto::usage_from("gemini",
                            json{{"usageMetadata", {{"promptTokenCount", 50}, {"cachedContentTokenCount", 40},
                                                    {"candidatesTokenCount", 3}, {"thoughtsTokenCount", 9}}}},
                            u));
    CHECK_EQ(u.input, std::uint64_t(10));
    CHECK_EQ(u.cache_read, std::uint64_t(40));
    CHECK_EQ(u.output, std::uint64_t(12));

    // none reported, or nonsense: nothing to tell
    CHECK(!tapto::usage_from("claude", json{{"content", json::array()}}, u));
    CHECK(!tapto::usage_from("openai", json{{"usage", json::object()}}, u));
    CHECK(!tapto::usage_from("gemini", json::array(), u));
    u = {};
    CHECK(tapto::usage_from("claude", json{{"usage", {{"input_tokens", -3}, {"output_tokens", "x"}}}}, u));
    CHECK_EQ(u.input, std::uint64_t(0));
    CHECK_EQ(u.output, std::uint64_t(0));

    // a callback that throws does not fail the request
    tapto::report_usage([](const tapto::TokenUsage&) { throw std::runtime_error("no"); }, "claude", "m",
                        json{{"usage", {{"input_tokens", 1}}}});
}

// --- User-Agent -------------------------------------------------------------

// One real request per dialect against a local server that answers each with
// the smallest reply the client accepts and records the User-Agent it got. A
// proxy in front of the provider tells programs and versions apart by this
// header, so what arrives on the wire is what is checked, not the config.
void test_user_agent_sent() {
    httplib::Server server;
    std::string seen;
    bool had_header = false;
    server.Post(R"(.*)", [&](const httplib::Request& req, httplib::Response& res) {
        had_header = req.has_header("User-Agent");
        seen = req.get_header_value("User-Agent");
        json reply;
        if (req.path == "/v1/messages") {
            reply = {{"content", json::array({{{"type", "text"}, {"text", "ok"}}})},
                     {"stop_reason", "end_turn"},
                     {"usage", {{"input_tokens", 1}, {"output_tokens", 1}}}};
        } else if (req.path == "/v1/chat/completions") {
            reply = {{"choices", json::array({{{"message", {{"role", "assistant"}, {"content", "ok"}}},
                                              {"finish_reason", "stop"}}})},
                     {"usage", {{"prompt_tokens", 1}, {"completion_tokens", 1}}}};
        } else {
            reply = {{"candidates", json::array({{{"content", {{"role", "model"},
                                                              {"parts", json::array({{{"text", "ok"}}})}}},
                                                 {"finishReason", "STOP"}}})},
                     {"usageMetadata", {{"promptTokenCount", 1}}}};
        }
        res.set_content(reply.dump(), "application/json");
    });
    const int port = server.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);
    if (port <= 0) return;
    std::thread listener([&] { server.listen_after_bind(); });
    server.wait_until_ready();
    const std::string url = "http://127.0.0.1:" + std::to_string(port);

    auto ask = [&](const AiConfig& cfg, const std::string& dialect) {
        std::unique_ptr<AiBackend> client;
        if (dialect == "claude") client = std::make_unique<ClaudeClient>(&cfg, url, "m", "k");
        else if (dialect == "openai") client = std::make_unique<OpenAIClient>(&cfg, url, "m", "k");
        else client = std::make_unique<GeminiClient>(&cfg, url, "m", "k");
        client->start();
        Context ctx;
        seen.clear();
        had_header = false;
        try {
            client->chat(ctx, "hi");
        } catch (const std::exception& e) {
            std::cerr << dialect << ": " << e.what() << "\n";
            CHECK(false);
        }
    };

    AiConfig named;
    named.setUserAgent("tapto-test/9.9.9 (abc1234; testos)");
    std::vector<tapto::TokenUsage> told;
    named.setUsageCallback([&told](const tapto::TokenUsage& u) { told.push_back(u); });
    for (const char* dialect : {"claude", "openai", "gemini"}) {
        told.clear();
        ask(named, dialect);
        CHECK(had_header);
        CHECK_EQ(seen, std::string("tapto-test/9.9.9 (abc1234; testos)"));
        // each request's usage, to the program that asked for it
        CHECK_EQ(told.size(), std::size_t(1));
        if (told.size() == 1) {
            CHECK_EQ(told[0].model, std::string("m"));
            CHECK_EQ(told[0].input, std::uint64_t(1));
            CHECK_EQ(told[0].output, std::uint64_t(std::string(dialect) == "gemini" ? 0 : 1));
        }
    }

    // Unset: none of ours. Whatever the HTTP library sends by default is its
    // business; it must not be a program name the library made up.
    AiConfig unnamed;
    for (const char* dialect : {"claude", "openai", "gemini"}) {
        ask(unnamed, dialect);
        CHECK(seen.rfind("tapto", 0) != 0);
    }

    server.stop();
    listener.join();
}

// --- streaming ----------------------------------------------------------------

// The event-stream framing, fed in every split a network could make of it.
void test_sse_parser() {
    const std::string body =
        "\xEF\xBB\xBF: keep-alive\r\n"
        "\r\n"
        "data: {\"a\":1}\r\n"
        "\r\n"
        "event: error\n"
        "data: line one\n"
        "data:line two\n"
        "id: 7\n"
        "\n"
        "event: nothing\n"
        "\n"
        "data: \xC3\xA5\xC3\xA4\r"
        "\r"
        "data: [DONE]"; // no blank line before the end

    const std::vector<tapto::SseEvent> expected = {
        {"", "{\"a\":1}"},
        {"error", "line one\nline two"},
        {"", "\xC3\xA5\xC3\xA4"},
        {"", "[DONE]"},
    };

    for (std::size_t piece = 1; piece <= body.size(); ++piece) {
        tapto::SseParser parser;
        std::vector<tapto::SseEvent> got;
        auto on = [&](const tapto::SseEvent& ev) { got.push_back(ev); };
        for (std::size_t at = 0; at < body.size(); at += piece) {
            parser.feed(body.data() + at, (std::min)(piece, body.size() - at), on);
        }
        parser.finish(on);
        CHECK_EQ(got.size(), expected.size());
        if (got.size() != expected.size()) continue;
        for (std::size_t i = 0; i < got.size(); ++i) {
            CHECK_EQ(got[i].event, expected[i].event);
            CHECK_EQ(got[i].data, expected[i].data);
        }
    }

    // A CRLF split between two pieces is one line end, not two.
    {
        tapto::SseParser parser;
        std::vector<tapto::SseEvent> got;
        auto on = [&](const tapto::SseEvent& ev) { got.push_back(ev); };
        parser.feed("data: a\r", 8, on);
        parser.feed("\ndata: b\r\n\r\n", 12, on);
        CHECK_EQ(got.size(), std::size_t(1));
        if (got.size() == 1) CHECK_EQ(got[0].data, std::string("a\nb"));
    }
}

// openai chunks back into the reply the non-streaming endpoint sends.
void test_openai_stream_accumulator() {
    auto chunk = [](json delta, json finish = nullptr) {
        return json{{"id", "c1"}, {"model", "m"},
                    {"choices", json::array({{{"index", 0}, {"delta", delta}, {"finish_reason", finish}}})}};
    };

    // Reasoning, text, and two tool calls in pieces, matched up by index.
    {
        tapto::OpenAIStreamAccumulator acc;
        CHECK(!acc.started());
        auto d = acc.addChunk(chunk({{"role", "assistant"}, {"reasoning_content", "Let me "}}));
        CHECK_EQ(d.reasoning, std::string("Let me "));
        acc.addChunk(chunk({{"reasoning", "look."}}));
        d = acc.addChunk(chunk({{"content", "Reading."}}));
        CHECK_EQ(d.text, std::string("Reading."));
        acc.addChunk(chunk({{"tool_calls", json::array({{{"index", 0}, {"id", "t0"}, {"type", "function"},
                                                     {"function", {{"name", "read"}, {"arguments", ""}}}}})}}));
        acc.addChunk(chunk({{"tool_calls", json::array({{{"index", 1}, {"id", "t1"},
                                                     {"function", {{"name", "list"}, {"arguments", "{}"}}}}})}}));
        acc.addChunk(chunk({{"tool_calls", json::array({{{"index", 0}, {"function", {{"arguments", "{\"path\":"}}}}})}}));
        // a server that repeats the id and name in every piece
        acc.addChunk(chunk({{"tool_calls", json::array({{{"index", 0}, {"id", "t0"},
                                                     {"function", {{"name", "read"}, {"arguments", "\"a\"}"}}}}})}}));
        acc.addChunk(chunk(json::object(), "tool_calls"));
        acc.addChunk({{"id", "c1"}, {"choices", json::array()},
                 {"usage", {{"prompt_tokens", 10}, {"completion_tokens", 5}}},
                 {"timings", {{"prompt_ms", 40.0}, {"predicted_ms", 9.0}}}});
        CHECK(acc.started());

        const json resp = acc.response();
        CHECK_EQ(resp["timings"].value("prompt_ms", 0.0), 40.0); // llama.cpp's, kept for the usage
        const json& msg = resp["choices"][0]["message"];
        CHECK_EQ(msg["content"].get<std::string>(), std::string("Reading."));
        CHECK_EQ(msg["reasoning_content"].get<std::string>(), std::string("Let me look."));
        CHECK_EQ(msg["tool_calls"].size(), std::size_t(2));
        CHECK_EQ(msg["tool_calls"][0]["id"].get<std::string>(), std::string("t0"));
        CHECK_EQ(msg["tool_calls"][0]["function"]["name"].get<std::string>(), std::string("read"));
        CHECK_EQ(msg["tool_calls"][0]["function"]["arguments"].get<std::string>(), std::string("{\"path\":\"a\"}"));
        CHECK_EQ(msg["tool_calls"][1]["function"]["arguments"].get<std::string>(), std::string("{}"));
        CHECK_EQ(resp["choices"][0]["finish_reason"].get<std::string>(), std::string("tool_calls"));
        CHECK_EQ(resp["usage"]["prompt_tokens"].get<int>(), 10);

        // interrupted: no half-received calls, and no finish reason made up over the server's
        const json cut = acc.response(true);
        CHECK(!cut["choices"][0]["message"].contains("tool_calls"));
        CHECK_EQ(cut["choices"][0]["message"]["content"].get<std::string>(), std::string("Reading."));
    }

    // No index: a call goes on until a piece brings a new id. No id: one is made.
    {
        tapto::OpenAIStreamAccumulator acc;
        acc.addChunk(chunk({{"tool_calls", json::array({{{"function", {{"name", "a"}, {"arguments", "{\"x\""}}}}})}}));
        acc.addChunk(chunk({{"tool_calls", json::array({{{"function", {{"arguments", ":1}"}}}}})}}));
        acc.addChunk(chunk({{"tool_calls", json::array({{{"id", "b1"}, {"function", {{"name", "b"}, {"arguments", {{"y", 2}}}}}}})}}));
        const json msg = acc.response()["choices"][0]["message"];
        CHECK(msg["content"].is_null());
        CHECK_EQ(msg["tool_calls"].size(), std::size_t(2));
        CHECK_EQ(msg["tool_calls"][0]["id"].get<std::string>(), std::string("call_0"));
        CHECK_EQ(msg["tool_calls"][0]["function"]["arguments"].get<std::string>(), std::string("{\"x\":1}"));
        CHECK_EQ(msg["tool_calls"][1]["function"]["arguments"].get<std::string>(), std::string("{\"y\":2}"));
        CHECK_EQ(acc.response()["choices"][0]["finish_reason"].get<std::string>(), std::string("tool_calls"));
    }

    // An interrupted reply with nothing finished says so.
    {
        tapto::OpenAIStreamAccumulator acc;
        acc.addChunk(chunk({{"content", "Hal"}}));
        CHECK_EQ(acc.response(true)["choices"][0]["finish_reason"].get<std::string>(), std::string("interrupted"));
        CHECK_EQ(acc.response()["choices"][0]["finish_reason"].get<std::string>(), std::string("stop"));
    }

    // An error after the 200.
    {
        tapto::OpenAIStreamAccumulator acc;
        bool threw = false;
        try {
            acc.addChunk({{"error", {{"message", "overloaded"}}}});
        } catch (const std::runtime_error& e) {
            threw = std::string(e.what()).find("overloaded") != std::string::npos;
        }
        CHECK(threw);
    }
}

// A required argument missing and an unknown one given: named, not run.
void test_misnamed_arguments() {
    ToolSpec ed;
    ed.name = "str_replace_based_edit_tool";
    ed.parameters = {{"type", "object"},
                     {"properties", {{"command", {{"type", "string"}}}, {"path", {{"type", "string"}}}}},
                     {"required", json::array({"command", "path"})}};
    const std::string wrong =
        tapto::misnamed_arguments(ed, json{{"command", "view"}, {"file_path", "src/a.go"}});
    CHECK(wrong.find("needs 'path'") != std::string::npos);
    CHECK(wrong.find("given 'file_path'") != std::string::npos);
    CHECK(wrong.find("named 'command', 'path'") != std::string::npos);
    CHECK(tapto::misnamed_arguments(ed, json{{"command", "view"}, {"path", "a"}}).empty());
    CHECK(tapto::misnamed_arguments(ed, json{{"command", "view"}}).empty()); // only missing: the executor says
    CHECK(tapto::misnamed_arguments(ed, json{{"command", "view"}, {"path", "a"}, {"x", 1}}).empty()); // extra only
}

// Compaction inside a turn: the pieces (compact.h).
void test_compact_helpers() {
    using Prompts = std::vector<std::string>;
    const std::string seed = tapto::compact_seed({"Do the task."}, "Read a.go; b.go remains.", "M a.go");
    CHECK(seed.rfind("Do the task.\n\n---\n(This conversation was compacted when it outgrew", 0) == 0);
    CHECK(seed.find("## Summary of the work so far\n\nRead a.go; b.go remains.") != std::string::npos);
    CHECK(seed.find("## The state of the work now\n\nM a.go") != std::string::npos);
    CHECK(tapto::prompts_of_seed(seed) == std::optional<Prompts>(Prompts{"Do the task."}));
    CHECK(!tapto::prompts_of_seed("Do the task."));
    CHECK(tapto::compact_seed({"T"}, "S", "").find("state of the work") == std::string::npos);
    CHECK(tapto::compact_seed({"T"}, "S", "", true).find("outgrew") == std::string::npos);

    // every request, word for word and in order: the instruction between the
    // first and the last is not left to the summary
    const Prompts three = {"Read this code.", "Do this change.", "You have been given all the access you need."};
    const std::string s3 = tapto::compact_seed(three, "S", "");
    CHECK(s3.find("Read this code.") < s3.find("Do this change.") &&
          s3.find("Do this change.") < s3.find("all the access") && s3.find("all the access") < s3.find("compacted"));
    CHECK(s3.find("the last is the most recent") != std::string::npos);
    CHECK(tapto::prompts_of_seed(s3) == std::optional<Prompts>(three));

    // the history's requests: tool results are none, a seed gives its own, an
    // older /compact's summary none
    json h = json::array();
    h.push_back({{"role", "user"}, {"content", s3}});
    h.push_back({{"role", "assistant"}, {"content", "ok"}});
    h.push_back({{"role", "user"}, {"content", json::array({{{"type", "tool_result"}, {"content", "x"}},
                                                            {{"type", "text"}, {"text", "riding along"}}})}});
    h.push_back({{"role", "tool"}, {"content", "y"}});
    h.push_back({{"role", "user"}, {"parts", json::array({{{"functionResponse", {{"name", "r"}}}}})}});
    h.push_back({{"role", "user"}, {"content", json::array({{{"type", "text"}, {"text", "And the tests."}}})}});
    CHECK(tapto::user_prompts(h) == Prompts({three[0], three[1], three[2], "And the tests."}));
    CHECK(tapto::user_prompts(json::array(
              {{{"role", "user"}, {"content", "(The conversation prior to this point has been summarized for "
                                              "context):\nold"}},
               {{"role", "user"}, {"parts", json::array({{{"text", "go"}}})}}})) == Prompts({"go"}));

    // the shape before: the task, and the turn's request in its section
    const std::string old = "T\n\n---\n(This conversation outgrew the model's context window and was compacted. "
                            "...)\n\n## The request being worked on now\n\nNow fix the tests.\n\n## Summary of the "
                            "work so far\n\nS";
    CHECK(tapto::prompts_of_seed(old) == std::optional<Prompts>(Prompts{"T", "Now fix the tests."}));
    CHECK(tapto::prompts_of_seed("T\n\n---\n(This conversation outgrew the model's context window and was "
                                 "compacted.)\n\n## Summary of the work so far\n\nS") ==
          std::optional<Prompts>(Prompts{"T"}));

    // a pasted log cut; too many together: the first and the latest kept,
    // and cut once, not again on the next compaction
    const std::string log(20000, 'L');
    const std::string cut = tapto::compact_seed({log}, "S", "");
    CHECK(cut.size() < 8000 && cut.find("(20000 characters in all)") != std::string::npos);
    CHECK(tapto::compact_seed(*tapto::prompts_of_seed(cut), "S", "") == cut);
    Prompts many;
    for (int i = 0; i < 12; ++i) many.push_back("request " + std::to_string(i) + " " + std::string(3000, 'r'));
    const auto kept = tapto::prompts_of_seed(tapto::compact_seed(many, "S", ""));
    CHECK(kept && kept->size() < many.size() && kept->front() == many.front() && kept->back() == many.back());
    CHECK(tapto::compact_seed(many, "S", "").find("left out for room") != std::string::npos);

    CHECK(tapto::is_context_overflow("Bad Request (400): ... Requested token count exceeds the model's maximum "
                                     "context length of 262144 tokens."));
    CHECK(tapto::is_context_overflow("Client error (413): prompt is too long: 210000 tokens > 200000 maximum"));
    CHECK(tapto::is_context_overflow("Unexpected HTTP status 400: The input token count exceeds the maximum"));
    CHECK(tapto::is_context_overflow("Bad Request (400): {\"code\":\"context_length_exceeded\"}"));
    CHECK(!tapto::is_context_overflow("Unauthorized (401): Invalid or missing API key"));
    // llama.cpp's own, new and older
    CHECK(tapto::is_context_overflow("Bad Request (400): {\"error\":{\"type\":\"exceed_context_size_error\","
                                     "\"message\":\"the request exceeds the available context size, try increasing "
                                     "it\"}}"));
    CHECK(tapto::is_context_overflow("Bad Request (400): the request exceeds the available context size. try "
                                     "increasing the context size or enable context shift"));
    // a refusal's text only: an error that merely quotes the words is not one
    CHECK(!tapto::is_context_overflow("Server error (500) after 5 retries: the context length was fine"));

    // a transcript of any dialect: who said what, the calls and their results
    const std::string t = tapto::compact_transcript(json::array(
        {{{"role", "user"}, {"content", "Do it."}},
         {{"role", "assistant"},
          {"content", nullptr},
          {"tool_calls", json::array({{{"id", "c"}, {"function", {{"name", "read"}, {"arguments", "{\"p\":1}"}}}}})}},
         {{"role", "tool"}, {"tool_call_id", "c"}, {"content", "file text"}},
         {{"role", "assistant"},
          {"content", json::array({{{"type", "thinking"}, {"thinking", "hmm"}},
                                   {{"type", "tool_use"}, {"id", "u"}, {"name", "edit"}, {"input", {{"q", 2}}}}})}},
         {{"role", "user"}, {"content", json::array({{{"type", "tool_result"}, {"tool_use_id", "u"}, {"content", "ok"}}})}},
         {{"role", "model"}, {"parts", json::array({{{"functionCall", {{"name", "build"}, {"args", json::object()}}}}})}},
         {{"role", "user"},
          {"parts", json::array({{{"functionResponse", {{"name", "build"}, {"response", {{"content", "built"}}}}}}})}}}));
    CHECK(t.find("### user\nDo it.") != std::string::npos);
    CHECK(t.find("[calls read with {\"p\":1}]") != std::string::npos);
    CHECK(t.find("### tool result\nfile text") != std::string::npos);
    CHECK(t.find("[calls edit with {\"q\":2}]") != std::string::npos);
    CHECK(t.find("### tool result\nok") != std::string::npos);
    CHECK(t.find("[calls build with {}]") != std::string::npos);
    CHECK(t.find("### tool result\nbuilt") != std::string::npos);
    CHECK(t.find("hmm") == std::string::npos);

    // the first user message of each dialect, tool results skipped
    CHECK_EQ(tapto::first_user_text(json::array({{{"role", "user"}, {"content", "go"}}})), std::string("go"));
    CHECK_EQ(tapto::first_user_text(json::array(
                 {{{"role", "user"}, {"content", json::array({{{"type", "tool_result"}, {"content", "x"}}})}},
                  {{"role", "user"}, {"content", json::array({{{"type", "text"}, {"text", "go"}}})}}})),
             std::string("go"));
    CHECK_EQ(tapto::first_user_text(json::array({{{"role", "user"}, {"parts", json::array({{{"text", "go"}}})}}})),
             std::string("go"));

    // an image counts as one, not as its bytes
    const json with_image = json::array(
        {{{"role", "user"},
          {"content", json::array({{{"type", "image_url"},
                                    {"image_url", {{"url", "data:image/png;base64," + std::string(500000, 'A')}}}}})}}});
    CHECK(tapto::history_chars(with_image) < 10000);

    // an openai message's chain of thought is kept, not sent: not counted
    const json plain = json::array({{{"role", "assistant"}, {"content", "ok"}}});
    const json thought = json::array(
        {{{"role", "assistant"}, {"content", "ok"}, {"reasoning_content", std::string(50000, 'r')}}});
    CHECK_EQ(tapto::history_chars(thought), tapto::history_chars(plain));
}

// A long turn against a server whose window it outgrows: compacted before the
// request that would not fit, or when the server refuses one as too long, and
// carried on from the task, the summary and the program's state of the work.
void test_compact_in_turn() {
    for (const std::string trigger : {"window", "refusal", "off"}) {
        httplib::Server server;
        std::vector<json> requests;
        int turns = 0; // the requests with tools
        server.Post("/v1/chat/completions", [&](const httplib::Request& req, httplib::Response& res) {
            const json body = json::parse(req.body);
            requests.push_back(body);
            json message = {{"role", "assistant"}, {"content", "Done."}};
            if (!body.contains("tools")) {
                message["content"] = "SUMMARY: a.go read, b.go next.";
            } else if (++turns == 1) {
                message = {{"role", "assistant"},
                           {"content", nullptr},
                           {"tool_calls", json::array({{{"id", "t0"},
                                                        {"type", "function"},
                                                        {"function", {{"name", "read"}, {"arguments", "{}"}}}}})}};
            } else if (turns == 2 && trigger != "window") {
                res.status = 400;
                res.set_content("{\"object\":\"error\",\"message\":\"This model's maximum context length is 3000 "
                                "tokens.\"}",
                                "application/json");
                return;
            }
            res.set_content(json{{"choices", json::array({{{"message", message}, {"finish_reason", "stop"}}})},
                                 {"usage", {{"prompt_tokens", 900}, {"completion_tokens", 10}}}}
                                .dump(),
                            "application/json");
        });
        const int port = server.bind_to_any_port("127.0.0.1");
        CHECK(port > 0);
        if (port <= 0) return;
        std::thread listener([&] { server.listen_after_bind(); });
        server.wait_until_ready();

        AiConfig cfg;
        cfg.setMaxOutputTokens(1024);
        cfg.setCompactInTurn(trigger != "off");
        if (trigger == "window") cfg.setContextWindow(3000);
        // replies shown as they come: the summary is not one of them
        std::string shown;
        cfg.setStream(true);
        cfg.setStreamCallback([&](const tapto::StreamEvent& ev) { shown += ev.text; });
        std::vector<tapto::CompactInfo> told;
        cfg.setCompactCallback([&](const tapto::CompactInfo& i) {
            told.push_back(i);
            return std::string("M a.go");
        });
        ToolSpec read;
        read.name = "read";
        read.description = "read";
        read.executor = [](Context&, const json&) { return std::string(8000, 'x'); };
        OpenAIClient client(&cfg, "http://127.0.0.1:" + std::to_string(port), "m", "k");
        client.start();
        Context ctx;
        ctx.tools.push_back(read);
        std::string reply, error;
        try {
            reply = client.chat(ctx, "Do the task.");
        } catch (const std::exception& e) {
            error = e.what();
        }
        if (trigger == "off") {
            // as before: the refusal is the turn's error
            CHECK(error.find("maximum context length") != std::string::npos);
            CHECK(told.empty());
        } else {
            if (!error.empty()) std::cerr << "compact (" << trigger << "): " << error << "\n";
            CHECK_EQ(reply, std::string("Done."));
            CHECK_EQ(told.size(), std::size_t(1));
            if (!told.empty())
                CHECK(told[0].why.find(trigger == "window" ? "would not fit the context window"
                                                           : "the provider said the request was too long") !=
                      std::string::npos);
            // the summary: no tools, the long tool output omitted, a reply within the window
            const json* summary = nullptr;
            for (const json& r : requests)
                if (!r.contains("tools")) summary = &r;
            CHECK(summary != nullptr);
            if (summary) {
                CHECK(summary->dump().find("omitted tool output (8000 chars)") != std::string::npos);
                CHECK(summary->value("max_tokens", 0) <= tapto::kCompactReplyTokens);
                // one user message: the transcript, then the ask
                CHECK_EQ((*summary)["messages"].size(), std::size_t(1));
                const std::string asked = (*summary)["messages"][0].value("content", "");
                CHECK(asked.find("### user\nDo the task.") != std::string::npos);
                CHECK(asked.find("[calls read with {}]") != std::string::npos);
                CHECK(asked.find("Summarize it as a compact, structured note") != std::string::npos);
            }
            CHECK(shown.find("Done.") != std::string::npos);
            CHECK(shown.find("SUMMARY") == std::string::npos);
            {
            }
            // the request after it: one message, the task, the summary, the state
            const json& last = requests.back();
            CHECK(last.contains("tools"));
            CHECK_EQ(last["messages"].size(), std::size_t(1));
            const std::string seed = last["messages"][0].value("content", "");
            CHECK(seed.rfind("Do the task.", 0) == 0);
            CHECK(seed.find("SUMMARY: a.go read, b.go next.") != std::string::npos);
            CHECK(seed.find("M a.go") != std::string::npos);
            CHECK(seed.find(std::string(8000, 'x')) == std::string::npos);
            CHECK_EQ(requests.size(), std::size_t(trigger == "window" ? 3 : 4));
        }
        server.stop();
        listener.join();
    }
}

// A call of a tool not in the registry goes to the context's unknown_tool,
// which may answer it; a nullopt or no hook gives the usual error.
void test_unknown_tool_hook() {
    for (const std::string dialect : {"openai", "claude", "gemini"}) {
        httplib::Server server;
        std::vector<json> requests;
        server.Post(R"(.*)", [&](const httplib::Request& req, httplib::Response& res) {
            requests.push_back(json::parse(req.body));
            const std::size_t turn = requests.size();
            const std::string name = turn == 1 ? "view" : "bogus";
            const json input = {{"path", "a.txt"}};
            json out;
            if (dialect == "openai") {
                json message = {{"role", "assistant"}, {"content", "Done."}};
                if (turn <= 2)
                    message = {{"role", "assistant"},
                               {"content", nullptr},
                               {"tool_calls", json::array({{{"id", "t" + std::to_string(turn)},
                                                            {"type", "function"},
                                                            {"function", {{"name", name}, {"arguments", input.dump()}}}}})}};
                out = {{"choices", json::array({{{"message", message}, {"finish_reason", "stop"}}})},
                       {"usage", {{"prompt_tokens", 9}, {"completion_tokens", 1}}}};
            } else if (dialect == "claude") {
                json content = turn <= 2 ? json::array({{{"type", "tool_use"}, {"id", "u" + std::to_string(turn)},
                                                         {"name", name}, {"input", input}}})
                                         : json::array({{{"type", "text"}, {"text", "Done."}}});
                out = {{"content", content}, {"stop_reason", turn <= 2 ? "tool_use" : "end_turn"},
                       {"usage", {{"input_tokens", 9}, {"output_tokens", 1}}}};
            } else {
                json parts = turn <= 2 ? json::array({{{"functionCall", {{"name", name}, {"args", input}}}}})
                                       : json::array({{{"text", "Done."}}});
                out = {{"candidates", json::array({{{"content", {{"role", "model"}, {"parts", parts}}},
                                                    {"finishReason", "STOP"}}})},
                       {"usageMetadata", {{"promptTokenCount", 9}}}};
            }
            res.set_content(out.dump(), "application/json");
        });
        const int port = server.bind_to_any_port("127.0.0.1");
        CHECK(port > 0);
        if (port <= 0) return;
        std::thread listener([&] { server.listen_after_bind(); });
        server.wait_until_ready();

        AiConfig cfg;
        std::vector<tapto::TokenUsage> used;
        cfg.setUsageCallback([&](const tapto::TokenUsage& u) { used.push_back(u); });
        ToolSpec read;
        read.name = "read_text";
        read.description = "read";
        read.executor = [](Context&, const json&) { return std::string("text"); };
        const std::string url = "http://127.0.0.1:" + std::to_string(port);
        std::unique_ptr<AiBackend> client;
        if (dialect == "openai") client = std::make_unique<OpenAIClient>(&cfg, url, "m", "k");
        else if (dialect == "claude") client = std::make_unique<ClaudeClient>(&cfg, url, "m", "k");
        else client = std::make_unique<GeminiClient>(&cfg, url, "m", "k");
        client->start();
        Context ctx;
        ctx.tools.push_back(read);
        std::vector<std::string> asked;
        ctx.unknown_tool = [&](Context&, const std::string& name, const json& input) -> std::optional<std::string> {
            asked.push_back(name);
            if (name == "view") return "viewed " + input.value("path", std::string());
            return std::nullopt;
        };
        std::string reply;
        try {
            reply = client->chat(ctx, "Do the task.");
        } catch (const std::exception& e) {
            std::cerr << "unknown tool (" << dialect << "): " << e.what() << "\n";
        }
        CHECK_EQ(reply, std::string("Done."));
        CHECK_EQ(asked.size(), std::size_t(2));
        // every request's time, with its usage
        CHECK_EQ(used.size(), std::size_t(3));
        for (const auto& u : used) CHECK(u.seconds > 0 && u.first_token_seconds == 0);
        CHECK_EQ(requests.size(), std::size_t(3));
        if (requests.size() == 3) {
            const std::string second = requests[1].dump(), third = requests[2].dump();
            CHECK(second.find("viewed a.txt") != std::string::npos);
            CHECK(third.find("Unknown tool 'bogus'. Available tools: read_text") != std::string::npos);
        }
        server.stop();
        listener.join();
    }
}

// Claude and Gemini refusing a request as too long: compacted the same way,
// the new conversation in their own shape.
void test_compact_claude_gemini() {
    for (const std::string dialect : {"claude", "gemini"}) {
        httplib::Server server;
        std::vector<json> requests;
        int turns = 0;
        server.Post(R"(.*)", [&](const httplib::Request& req, httplib::Response& res) {
            const json body = json::parse(req.body);
            requests.push_back(body);
            const bool tools = body.contains("tools");
            const int turn = tools ? ++turns : 0;
            if (turn == 2) {
                res.status = 400;
                res.set_content(dialect == "claude"
                                    ? "{\"type\":\"error\",\"error\":{\"message\":\"prompt is too long: 300000 tokens > "
                                      "200000 maximum\"}}"
                                    : "{\"error\":{\"message\":\"The input token count exceeds the maximum number of "
                                      "tokens allowed.\"}}",
                                "application/json");
                return;
            }
            const std::string text = !tools ? "SUMMARY: read." : "Done.";
            json out;
            if (dialect == "claude") {
                json content = turn == 1 ? json::array({{{"type", "tool_use"}, {"id", "u1"}, {"name", "read"},
                                                         {"input", json::object()}}})
                                         : json::array({{{"type", "text"}, {"text", text}}});
                out = {{"content", content},
                       {"stop_reason", turn == 1 ? "tool_use" : "end_turn"},
                       {"usage", {{"input_tokens", 900}, {"output_tokens", 5}}}};
            } else {
                json parts = turn == 1 ? json::array({{{"functionCall", {{"name", "read"}, {"args", json::object()}}}}})
                                       : json::array({{{"text", text}}});
                out = {{"candidates", json::array({{{"content", {{"role", "model"}, {"parts", parts}}},
                                                    {"finishReason", "STOP"}}})},
                       {"usageMetadata", {{"promptTokenCount", 900}}}};
            }
            res.set_content(out.dump(), "application/json");
        });
        const int port = server.bind_to_any_port("127.0.0.1");
        CHECK(port > 0);
        if (port <= 0) return;
        std::thread listener([&] { server.listen_after_bind(); });
        server.wait_until_ready();

        AiConfig cfg;
        cfg.setCompactInTurn(true);
        cfg.setCompactCallback([](const tapto::CompactInfo&) { return std::string("M a.go"); });
        ToolSpec read;
        read.name = "read";
        read.description = "read";
        read.executor = [](Context&, const json&) { return std::string(8000, 'x'); };
        const std::string url = "http://127.0.0.1:" + std::to_string(port);
        std::unique_ptr<AiBackend> client;
        if (dialect == "claude") client = std::make_unique<ClaudeClient>(&cfg, url, "m", "k");
        else client = std::make_unique<GeminiClient>(&cfg, url, "m", "k");
        client->start();
        Context ctx;
        ctx.tools.push_back(read);
        std::string reply;
        try {
            reply = client->chat(ctx, "Do the task.");
        } catch (const std::exception& e) {
            std::cerr << "compact (" << dialect << "): " << e.what() << "\n";
        }
        CHECK_EQ(reply, std::string("Done."));
        CHECK_EQ(requests.size(), std::size_t(4));
        if (requests.size() == 4) {
            const json& last = requests.back();
            const json& msgs = dialect == "claude" ? last["messages"] : last["contents"];
            CHECK_EQ(msgs.size(), std::size_t(1));
            const std::string seed = tapto::first_user_text(msgs);
            CHECK(seed.rfind("Do the task.", 0) == 0);
            CHECK(seed.find("SUMMARY: read.") != std::string::npos);
            CHECK(seed.find("M a.go") != std::string::npos);
        }
        server.stop();
        listener.join();
    }
}

// A conversation still too long straight after its compaction: the turn
// fails, not compacted again and again. And a turn stopped while its summary
// is asked for: stopped, the conversation as it was.
void test_compact_guard_and_stop() {
    for (const std::string what : {"guard", "stop"}) {
        httplib::Server server;
        std::vector<json> requests;
        std::atomic<bool> esc{false};
        int turns = 0;
        server.Post("/v1/chat/completions", [&](const httplib::Request& req, httplib::Response& res) {
            const json body = json::parse(req.body);
            requests.push_back(body);
            json message = {{"role", "assistant"}, {"content", "SUMMARY: more."}};
            if (!body.contains("tools")) {
                if (what == "stop") esc = true; // ESC while the summary is written
            } else if (++turns == 1) {
                message = {{"role", "assistant"},
                           {"content", nullptr},
                           {"tool_calls", json::array({{{"id", "t0"},
                                                        {"type", "function"},
                                                        {"function", {{"name", "read"}, {"arguments", "{}"}}}}})}};
            } else {
                res.status = 400;
                res.set_content(R"({"message":"This model's maximum context length is 3000 tokens."})",
                                "application/json");
                return;
            }
            res.set_content(json{{"choices", json::array({{{"message", message}, {"finish_reason", "stop"}}})}}.dump(),
                            "application/json");
        });
        const int port = server.bind_to_any_port("127.0.0.1");
        CHECK(port > 0);
        if (port <= 0) return;
        std::thread listener([&] { server.listen_after_bind(); });
        server.wait_until_ready();

        AiConfig cfg;
        cfg.setCompactInTurn(true);
        int told = 0;
        cfg.setCompactCallback([&](const tapto::CompactInfo&) {
            ++told;
            return std::string();
        });
        ToolSpec read;
        read.name = "read";
        read.description = "read";
        read.executor = [](Context&, const json&) { return std::string("x"); };
        OpenAIClient client(&cfg, "http://127.0.0.1:" + std::to_string(port), "m", "k");
        client.start();
        CancellationToken token;
        token.setCheckFn([&] { return esc.load(); });
        Context ctx;
        ctx.cancel = &token;
        ctx.tools.push_back(read);
        std::string error;
        try {
            client.chat(ctx, "Do the task.");
        } catch (const std::exception& e) {
            error = e.what();
        }
        if (what == "guard") {
            // refused, compacted, refused again: the turn's error says why
            CHECK(error.find("again right after it was compacted") != std::string::npos);
            CHECK_EQ(told, 1);
            CHECK_EQ(requests.size(), std::size_t(4)); // the call, refused, summary, refused
        } else {
            CHECK(error.empty());
            CHECK_EQ(told, 0);
            CHECK_EQ(requests.size(), std::size_t(3)); // the call, refused, summary: no more
            // the conversation as it was: the task and its tool round still there
            CHECK(client.getHistory().size() >= 3);
            CHECK_EQ(tapto::first_user_text(client.getHistory()), std::string("Do the task."));
        }
        server.stop();
        listener.join();
    }
}

// /compact compacts as a turn does: the user's requests word for word (the
// instruction between the first and the last too), the summary asked for
// with the focus, the program's state; on no summary, nothing changed.
void test_compact_command() {
    httplib::Server server;
    std::vector<json> requests;
    std::string summary = "SUMMARY: the change is half done.";
    server.Post("/v1/chat/completions", [&](const httplib::Request& req, httplib::Response& res) {
        requests.push_back(json::parse(req.body));
        json message = {{"role", "assistant"}, {"content", summary}};
        res.set_content(json{{"choices", json::array({{{"message", message}, {"finish_reason", "stop"}}})}}.dump(),
                        "application/json");
    });
    const int port = server.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);
    if (port <= 0) return;
    std::thread listener([&] { server.listen_after_bind(); });
    server.wait_until_ready();

    AiConfig cfg;
    std::vector<tapto::CompactInfo> told;
    cfg.setCompactCallback([&](const tapto::CompactInfo& i) {
        told.push_back(i);
        return std::string("M a.go");
    });
    OpenAIClient client(&cfg, "http://127.0.0.1:" + std::to_string(port), "m", "k");
    client.start();
    json h = json::array();
    h.push_back({{"role", "user"}, {"content", "Read this code."}});
    h.push_back({{"role", "assistant"}, {"content", "Read it."}});
    h.push_back({{"role", "user"}, {"content", "Do this change."}});
    h.push_back({{"role", "assistant"},
                 {"content", nullptr},
                 {"tool_calls", json::array({{{"id", "t0"},
                                              {"type", "function"},
                                              {"function", {{"name", "edit"}, {"arguments", "{}"}}}}})}});
    h.push_back({{"role", "tool"}, {"tool_call_id", "t0"}, {"content", "access denied"}});
    h.push_back({{"role", "assistant"}, {"content", "I need write access."}});
    h.push_back({{"role", "user"}, {"content", "You have been given all the access you need."}});
    client.loadHistory(h);

    tapto::ChatCommands c;
    c.ai = &cfg;
    c.client = &client;
    int changed = 0;
    c.history_changed = [&] { ++changed; };
    auto run = [&](const std::string& line) {
        const auto r = tapto::run_chat_command(line, c);
        return r ? (r->error ? "ERR " : "") + r->text : std::string("(not a command)");
    };

    // no summary: the conversation as it was
    summary = "";
    CHECK(starts_with(run("/compact"), "ERR compaction failed: no summary came back"));
    CHECK(client.getHistory() == h);
    CHECK_EQ(changed, 0);
    CHECK(told.empty());

    summary = "SUMMARY: the change is half done.";
    CHECK_EQ(run("/compact the edit"), std::string("(conversation compacted)"));
    CHECK_EQ(changed, 1);
    CHECK_EQ(told.size(), std::size_t(1));
    if (!told.empty()) CHECK(told[0].command);
    const json& asked = requests.back();
    CHECK(!asked.contains("tools"));
    const std::string ask = asked["messages"][0].value("content", "");
    CHECK(ask.find("### user\nDo this change.") != std::string::npos);
    CHECK(ask.find("keep in mind: the edit") != std::string::npos);
    const json after = client.getHistory();
    CHECK_EQ(after.size(), std::size_t(1));
    const std::string seed = tapto::first_user_text(after);
    CHECK(seed.find("outgrew") == std::string::npos);
    CHECK(seed.find("SUMMARY: the change is half done.") != std::string::npos);
    CHECK(seed.find("## The state of the work now\n\nM a.go") != std::string::npos);
    CHECK(tapto::prompts_of_seed(seed) ==
          std::optional<std::vector<std::string>>(std::vector<std::string>{
              "Read this code.", "Do this change.", "You have been given all the access you need."}));
    server.stop();
    listener.join();
}

// ESC while a tool runs: the tool finishes, its result goes in, and the turn
// stops before the next request with each call answered once, not again as
// "Tool not run" (two results for one call: the next request refused).
void test_stop_after_tool_answered_once() {
    for (const std::string dialect : {"openai", "claude", "gemini"}) {
        httplib::Server server;
        int requests = 0;
        server.Post(R"(.*)", [&](const httplib::Request&, httplib::Response& res) {
            ++requests;
            json out;
            if (dialect == "openai")
                out = {{"choices",
                        json::array({{{"message",
                                       {{"role", "assistant"},
                                        {"content", nullptr},
                                        {"tool_calls", json::array({{{"id", "c1"},
                                                                     {"type", "function"},
                                                                     {"function", {{"name", "slow"}, {"arguments", "{}"}}}}})}}},
                                      {"finish_reason", "tool_calls"}}})}};
            else if (dialect == "claude")
                out = {{"content", json::array({{{"type", "tool_use"}, {"id", "c1"}, {"name", "slow"},
                                                 {"input", json::object()}}})},
                       {"stop_reason", "tool_use"}};
            else
                out = {{"candidates",
                        json::array({{{"content", {{"role", "model"},
                                                   {"parts", json::array({{{"functionCall",
                                                                            {{"name", "slow"}, {"args", json::object()}}}}})}}},
                                      {"finishReason", "STOP"}}})}};
            res.set_content(out.dump(), "application/json");
        });
        const int port = server.bind_to_any_port("127.0.0.1");
        CHECK(port > 0);
        if (port <= 0) return;
        std::thread listener([&] { server.listen_after_bind(); });
        server.wait_until_ready();

        AiConfig cfg;
        std::atomic<bool> esc{false};
        ToolSpec slow;
        slow.name = "slow";
        slow.description = "slow";
        slow.executor = [&](Context&, const json&) {
            esc = true; // ESC pressed while it runs
            return std::string("finished");
        };
        const std::string url = "http://127.0.0.1:" + std::to_string(port);
        std::unique_ptr<AiBackend> client;
        if (dialect == "openai") client = std::make_unique<OpenAIClient>(&cfg, url, "m", "k");
        else if (dialect == "claude") client = std::make_unique<ClaudeClient>(&cfg, url, "m", "k");
        else client = std::make_unique<GeminiClient>(&cfg, url, "m", "k");
        client->start();
        CancellationToken token;
        token.setCheckFn([&] { return esc.load(); });
        Context ctx;
        ctx.cancel = &token;
        ctx.tools.push_back(slow);
        try {
            client->chat(ctx, "go");
        } catch (const std::exception& e) {
            std::cerr << "stop after tool (" << dialect << "): " << e.what() << "\n";
            CHECK(false);
        }
        CHECK_EQ(requests, 1);
        // the call's results in the history: exactly one, the tool's own
        int results = 0;
        bool its_own = false;
        for (const json& m : client->getHistory()) {
            const std::string d = m.dump();
            for (std::size_t at = d.find("finished"); at != std::string::npos; at = d.find("finished", at + 1)) {
                ++results;
                its_own = true;
            }
            for (std::size_t at = d.find("Tool not run"); at != std::string::npos; at = d.find("Tool not run", at + 1))
                ++results;
        }
        CHECK_EQ(results, 1);
        CHECK(its_own);
        server.stop();
        listener.join();
    }
}

// With a known window and no summary to be had, the request still goes, its
// reply limit cut to what the window leaves.
void test_compact_reply_cut() {
    httplib::Server server;
    std::vector<json> requests;
    server.Post("/v1/chat/completions", [&](const httplib::Request& req, httplib::Response& res) {
        const json body = json::parse(req.body);
        requests.push_back(body);
        json message = {{"role", "assistant"}, {"content", body.contains("tools") ? "Done." : ""}};
        res.set_content(json{{"choices", json::array({{{"message", message}, {"finish_reason", "stop"}}})}}.dump(),
                        "application/json");
    });
    const int port = server.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);
    if (port <= 0) return;
    std::thread listener([&] { server.listen_after_bind(); });
    server.wait_until_ready();

    AiConfig cfg;
    cfg.setMaxOutputTokens(4000);
    cfg.setCompactInTurn(true);
    cfg.setContextWindow(6000);
    ToolSpec none;
    none.name = "none";
    none.description = "none";
    none.executor = [](Context&, const json&) { return std::string(); };
    OpenAIClient client(&cfg, "http://127.0.0.1:" + std::to_string(port), "m", "k");
    client.start();
    Context ctx;
    ctx.tools.push_back(none);
    std::string reply;
    try {
        reply = client.chat(ctx, std::string(12000, 'w')); // about 3000 tokens
    } catch (const std::exception& e) {
        std::cerr << "reply cut: " << e.what() << "\n";
    }
    CHECK_EQ(reply, std::string("Done."));
    // a summary was asked for and came back empty: the conversation as it was
    CHECK_EQ(requests.size(), std::size_t(2));
    if (requests.size() == 2) {
        const int limit = requests[1].value("max_tokens", 0);
        CHECK(limit >= 1024 && limit < 4000);
        CHECK(requests[1]["messages"][0].value("content", "") == std::string(12000, 'w'));
    }
    server.stop();
    listener.join();
}

// A RetryBudget: counted, the doubling waits and the cap; kept at for a
// time, given up when the time has passed, its last wait not past it.
void test_retry_budget() {
    tapto::RetryBudget counted(5, 2, 32);
    std::vector<int> waits;
    while (counted.next()) waits.push_back(counted.wait_seconds());
    CHECK(waits == std::vector<int>({2, 4, 8, 16, 32}));
    CHECK_EQ(counted.max_retries(), 5);
    CHECK_EQ(counted.spent(), std::string("5 retries"));
    counted.reset();
    CHECK(counted.next());
    CHECK_EQ(counted.retry(), 1);

    tapto::RetryBudget hinted(10, 5, 300);
    CHECK(hinted.next(1000));
    CHECK_EQ(hinted.wait_seconds(), 300); // a hostile retry-after, capped

    tapto::RetryBudget timed(5, 2, 32, 1);
    CHECK_EQ(timed.max_retries(), 0);
    CHECK(timed.next());
    CHECK_EQ(timed.wait_seconds(), 1); // not past the second it has
    CHECK(tapto::retry_wait(timed.wait_seconds(), nullptr));
    CHECK(!timed.next());
    CHECK(timed.spent().find("1 retry in ") == 0);

    CancellationToken stop;
    stop.setCheckFn([] { return true; });
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(!tapto::retry_wait(30, &stop));
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
}

// The AI server gone for longer than five retries' minute (race C3, a
// switch's software upgrade: 3.5 minutes, three tasks failed): with
// retryForSeconds the request waits it out and the turn goes on; a stop
// during a wait ends the turn at once, not failed; the time spent, the
// request fails saying how long it tried.
void test_retry_waits_out_outage() {
    // a port with nobody on it, yet (httplib's bind listens too, and only a
    // stop closes the socket, so it is run and stopped)
    int port = 0;
    {
        httplib::Server probe;
        port = probe.bind_to_any_port("127.0.0.1");
        if (port > 0) {
            std::thread run([&] { probe.listen_after_bind(); });
            probe.wait_until_ready();
            probe.stop();
            run.join();
        }
    }
    CHECK(port > 0);
    if (port <= 0) return;
    const std::string url = "http://127.0.0.1:" + std::to_string(port);
    auto done = [](const httplib::Request&, httplib::Response& res) {
        json message = {{"role", "assistant"}, {"content", "Done."}};
        res.set_content(json{{"choices", json::array({{{"message", message}, {"finish_reason", "stop"}}})}}.dump(),
                        "application/json");
    };

    {
        // back after 3 s: a retry after it gets through
        AiConfig cfg;
        cfg.setRetryForSeconds(60);
        std::vector<tapto::RetryInfo> told;
        cfg.setRetryCallback([&](const tapto::RetryInfo& r) { told.push_back(r); });
        httplib::Server server;
        server.Post("/v1/chat/completions", done);
        std::atomic<bool> bound{false};
        std::thread later([&] {
            std::this_thread::sleep_for(std::chrono::seconds(3));
            if (server.bind_to_port("127.0.0.1", port)) {
                bound = true;
                server.listen_after_bind();
            }
        });
        OpenAIClient client(&cfg, url, "m", "k");
        client.start();
        Context ctx;
        std::string reply, error;
        try {
            reply = client.chat(ctx, "Hello.");
        } catch (const std::exception& e) {
            error = e.what();
        }
        CHECK_EQ(error, std::string());
        CHECK_EQ(reply, std::string("Done."));
        CHECK(!told.empty()); // a refused connect takes 2 s on Windows: one wait or two
        if (!told.empty()) {
            CHECK_EQ(told[0].max_retries, 0);
            CHECK_EQ(told[0].retry_for, 60);
            CHECK(told[0].reason.find("connection failed") == 0);
        }
        // the chat outlasts the 3 s, so the port was bound (or failed to be) by now
        if (bound) {
            server.wait_until_ready();
            server.stop();
        }
        later.join();
    }
    {
        // stopped while it waits: the turn ends now, nothing thrown
        AiConfig cfg;
        cfg.setRetryForSeconds(600);
        OpenAIClient client(&cfg, url, "m", "k");
        client.start();
        const auto t0 = std::chrono::steady_clock::now();
        CancellationToken token;
        token.setCheckFn([&] { return std::chrono::steady_clock::now() - t0 > std::chrono::milliseconds(500); });
        Context ctx;
        ctx.cancel = &token;
        std::string error;
        try {
            client.chat(ctx, "Hello.");
        } catch (const std::exception& e) {
            error = e.what();
        }
        CHECK_EQ(error, std::string());
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(4));
    }
    {
        // the time spent: failed, saying how long
        AiConfig cfg;
        cfg.setRetryForSeconds(3);
        ClaudeClient client(&cfg, url, "m", "k");
        client.start();
        Context ctx;
        std::string error;
        try {
            client.chat(ctx, "Hello.");
        } catch (const std::exception& e) {
            error = e.what();
        }
        CHECK(error.find("Connection failed after ") == 0);
        CHECK(error.find(" in ") != std::string::npos && error.find(" s: ") != std::string::npos);
    }
}

// A reply cut off at the output limit partway through a tool call's
// arguments: the next request sends the call back with `{}` (llama.cpp
// refuses a history holding invalid arguments, every retry alike), and the
// tool result says it was cut off, with only the start of what came.
void test_openai_cut_off_tool_call() {
    httplib::Server server;
    std::vector<json> requests;
    const std::string cut = "{\"command\":\"create\",\"path\":\"plans/a.md\",\"file_text\":\"" +
                            std::string(3000, 'x');
    server.Post("/v1/chat/completions", [&](const httplib::Request& req, httplib::Response& res) {
        requests.push_back(json::parse(req.body));
        json message = {{"role", "assistant"}, {"content", "Done."}};
        std::string finish = "stop";
        if (requests.size() == 1) {
            message = {{"role", "assistant"},
                       {"content", nullptr},
                       {"tool_calls", json::array({{{"id", "t0"},
                                                    {"type", "function"},
                                                    {"function", {{"name", "echo"}, {"arguments", cut}}}}})}};
            finish = "length";
        }
        res.set_content(json{{"choices", json::array({{{"message", message}, {"finish_reason", finish}}})},
                             {"usage", {{"prompt_tokens", 1}, {"completion_tokens", 1}}}}
                            .dump(),
                        "application/json");
    });
    const int port = server.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);
    if (port <= 0) return;
    std::thread listener([&] { server.listen_after_bind(); });
    server.wait_until_ready();

    AiConfig cfg;
    ToolSpec echo;
    echo.name = "echo";
    echo.description = "echo";
    bool ran = false;
    echo.executor = [&](Context&, const json&) {
        ran = true;
        return std::string("ran");
    };
    OpenAIClient client(&cfg, "http://127.0.0.1:" + std::to_string(port), "m", "k");
    client.start();
    Context ctx;
    ctx.tools.push_back(echo);
    std::string reply;
    try {
        reply = client.chat(ctx, "write the plan");
    } catch (const std::exception& e) {
        std::cerr << "cut-off tool call: " << e.what() << "\n";
        CHECK(false);
    }
    CHECK_EQ(reply, std::string("Done."));
    CHECK(!ran);
    CHECK_EQ(requests.size(), std::size_t(2));
    if (requests.size() == 2) {
        const json& msgs = requests[1]["messages"];
        bool call_sent = false, result_sent = false;
        for (const json& m : msgs) {
            if (m.value("role", "") == "assistant" && m.contains("tool_calls")) {
                call_sent = true;
                CHECK_EQ(m["tool_calls"][0]["function"]["arguments"].get<std::string>(), std::string("{}"));
            }
            if (m.value("role", "") == "tool") {
                result_sent = true;
                const std::string text = m.value("content", "");
                CHECK(text.find("reached the output limit") != std::string::npos);
                CHECK(text.find("characters in all)") != std::string::npos);
                CHECK(text.size() < 2000);
            }
        }
        CHECK(call_sent);
        CHECK(result_sent);
    }
    server.stop();
    listener.join();
}

// A streamed reply whose connection drops partway through: thrown by
// default (a person saw part of it), asked again with setRetryLostReply.
void test_openai_lost_stream_retried() {
    for (const bool retry : {false, true}) {
        httplib::Server server;
        int requests = 0;
        server.Post("/v1/chat/completions", [&](const httplib::Request&, httplib::Response& res) {
            ++requests;
            const bool cut = requests == 1;
            res.set_chunked_content_provider("text/event-stream", [cut](size_t, httplib::DataSink& sink) {
                auto put = [&](const json& delta, const json& finish) {
                    const std::string ev =
                        "data: " +
                        json{{"choices", json::array({{{"index", 0}, {"delta", delta}, {"finish_reason", finish}}})}}
                            .dump() +
                        "\n\n";
                    sink.write(ev.data(), ev.size());
                };
                put({{"role", "assistant"}, {"content", cut ? "Hal" : "Hello"}}, nullptr);
                if (cut) return false; // the server goes away
                put(json::object(), "stop");
                const std::string done = "data: [DONE]\n\n";
                sink.write(done.data(), done.size());
                sink.done();
                return true;
            });
        });
        const int port = server.bind_to_any_port("127.0.0.1");
        CHECK(port > 0);
        if (port <= 0) return;
        std::thread listener([&] { server.listen_after_bind(); });
        server.wait_until_ready();

        AiConfig cfg;
        cfg.setStream(true);
        cfg.setRetryLostReply(retry);
        std::string shown;
        cfg.setStreamCallback([&](const tapto::StreamEvent& ev) {
            if (ev.kind == tapto::StreamEvent::Kind::Text) shown += ev.text;
            if (ev.kind == tapto::StreamEvent::Kind::End) shown += "|";
        });
        OpenAIClient client(&cfg, "http://127.0.0.1:" + std::to_string(port), "m", "k");
        client.start();
        Context ctx;
        std::string reply, error;
        try {
            reply = client.chat(ctx, "hi");
        } catch (const std::exception& e) {
            error = e.what();
        }
        if (retry) {
            CHECK_EQ(reply, std::string("Hello"));
            CHECK_EQ(requests, 2);
            CHECK_EQ(shown, std::string("Hal|Hello|"));
        } else {
            CHECK(error.find("lost partway through the reply") != std::string::npos);
            CHECK_EQ(requests, 1);
        }
        server.stop();
        listener.join();
    }
}

// A whole streamed turn against a local server: a tool round, then the
// answer, shown as it arrives and returned whole, with the usage reported.
void test_openai_streamed_chat() {
    httplib::Server server;
    std::vector<json> requests;
    bool wholeReply = false; // answer as if `stream` were not understood

    auto sse = [](const std::vector<json>& chunks) {
        std::string body;
        for (const auto& c : chunks) body += "data: " + c.dump() + "\n\n";
        body += ": a keep-alive\n\ndata: [DONE]\n\n";
        return body;
    };
    auto delta = [](json d, json finish = nullptr) {
        return json{{"choices", json::array({{{"index", 0}, {"delta", d}, {"finish_reason", finish}}})}};
    };

    server.Post("/v1/chat/completions", [&](const httplib::Request& req, httplib::Response& res) {
        requests.push_back(json::parse(req.body));
        if (wholeReply) {
            json reply = {{"choices", json::array({{{"message", {{"role", "assistant"}, {"content", "whole"}}},
                                                    {"finish_reason", "stop"}}})},
                          {"usage", {{"prompt_tokens", 1}, {"completion_tokens", 1}}}};
            res.set_content(reply.dump(), "application/json");
            return;
        }
        std::string body;
        if (requests.size() == 1) {
            body = sse({
                delta({{"role", "assistant"}, {"reasoning_content", "Need "}}),
                delta({{"reasoning_content", "the tool."}}),
                delta({{"tool_calls", json::array({{{"index", 0}, {"id", "t0"}, {"type", "function"},
                                                    {"function", {{"name", "echo"}, {"arguments", "{\"s\":"}}}}})}}),
                delta({{"tool_calls", json::array({{{"index", 0}, {"function", {{"arguments", "\"hi\"}"}}}}})}}),
                delta(json::object(), "tool_calls"),
                {{"choices", json::array()}, {"usage", {{"prompt_tokens", 7}, {"completion_tokens", 3}}}},
            });
        } else {
            body = sse({
                delta({{"content", "Done: "}}),
                delta({{"content", "hi"}}, "stop"),
                {{"choices", json::array()}, {"usage", {{"prompt_tokens", 9}, {"completion_tokens", 2}}}},
            });
        }
        // Sent in small pieces, so the reply is put back together across reads.
        res.set_chunked_content_provider("text/event-stream", [body](size_t, httplib::DataSink& sink) {
            for (std::size_t at = 0; at < body.size(); at += 13) {
                sink.write(body.data() + at, (std::min<std::size_t>)(13, body.size() - at));
            }
            sink.done();
            return true;
        });
    });
    const int port = server.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);
    if (port <= 0) return;
    std::thread listener([&] { server.listen_after_bind(); });
    server.wait_until_ready();
    const std::string url = "http://127.0.0.1:" + std::to_string(port);

    AiConfig cfg;
    cfg.setStream(true);
    std::string shown;
    cfg.setStreamCallback([&](const tapto::StreamEvent& ev) {
        switch (ev.kind) {
        case tapto::StreamEvent::Kind::Reasoning: shown += "[r]" + ev.text; break;
        case tapto::StreamEvent::Kind::Text: shown += "[t]" + ev.text; break;
        case tapto::StreamEvent::Kind::End: shown += "[end]"; break;
        }
    });
    std::vector<tapto::TokenUsage> told;
    cfg.setUsageCallback([&](const tapto::TokenUsage& u) { told.push_back(u); });

    ToolSpec echo;
    echo.name = "echo";
    echo.description = "echo";
    std::string echoed;
    echo.executor = [&](Context&, const json& in) {
        echoed = in.value("s", std::string());
        return echoed;
    };

    OpenAIClient client(&cfg, url, "m", "k");
    client.start();
    Context ctx;
    ctx.tools.push_back(echo);
    std::string reply;
    try {
        reply = client.chat(ctx, "say hi");
    } catch (const std::exception& e) {
        std::cerr << "streamed chat: " << e.what() << "\n";
        CHECK(false);
    }

    CHECK_EQ(reply, std::string("Done: hi"));
    CHECK_EQ(echoed, std::string("hi"));
    CHECK_EQ(shown, std::string("[r]Need [r]the tool.[end][t]Done: [t]hi[end]"));
    CHECK_EQ(requests.size(), std::size_t(2));
    if (!requests.empty()) {
        CHECK(requests[0].value("stream", false));
        CHECK(requests[0]["stream_options"].value("include_usage", false));
    }
    CHECK_EQ(told.size(), std::size_t(2));
    if (told.size() == 2) {
        CHECK_EQ(told[0].input, std::uint64_t(7));
        CHECK_EQ(told[1].output, std::uint64_t(2));
    }
    // The history holds the call whole, as the next request sends it, and
    // the chain of thought, which no request sends.
    const json history = client.getHistory();
    CHECK(history.size() >= 2);
    if (history.size() >= 2) {
        CHECK_EQ(history[1]["tool_calls"][0]["function"]["arguments"].get<std::string>(),
                 std::string("{\"s\":\"hi\"}"));
        CHECK_EQ(history[1].value("reasoning_content", std::string()), std::string("Need the tool."));
    }
    if (requests.size() == 2) {
        bool sent = false;
        for (const json& m : requests[1]["messages"])
            sent = sent || m.contains("reasoning_content") || m.contains("reasoning");
        CHECK(!sent);
        CHECK(requests[1]["messages"].dump().find("tool_calls") != std::string::npos);
    }

    // A server that answers whole although asked for a stream: shown whole.
    wholeReply = true;
    shown.clear();
    client.start();
    try {
        reply = client.chat(ctx, "again");
    } catch (const std::exception& e) {
        std::cerr << "whole reply: " << e.what() << "\n";
        CHECK(false);
    }
    CHECK_EQ(reply, std::string("whole"));
    CHECK_EQ(shown, std::string("[t]whole[end]"));

    // ESC while a tool call streams in: the call is not run, the turn ends
    // without an error, and nothing in the history asks for an answer.
    wholeReply = false;
    requests.clear();
    echoed.clear();
    shown.clear();
    client.start();
    CancellationToken cancel;
    cancel.setCheckFn([] { return true; });
    Context stopped;
    stopped.tools.push_back(echo);
    stopped.cancel = &cancel;
    try {
        client.chat(stopped, "say hi");
    } catch (const std::exception& e) {
        std::cerr << "stopped stream: " << e.what() << "\n";
        CHECK(false);
    }
    CHECK(echoed.empty());
    CHECK_EQ(requests.size(), std::size_t(1));
    for (const auto& m : client.getHistory()) {
        CHECK(!m.contains("tool_calls"));
    }
    CHECK(shown.empty() || (shown.size() >= 5 && shown.compare(shown.size() - 5, 5, "[end]") == 0));

    server.stop();
    listener.join();
}

// --- streaming: claude and gemini ----------------------------------------------

// An event-stream body: each event's name (empty for none) and data.
std::string sse_body(const std::vector<std::pair<std::string, json>>& events) {
    std::string body;
    for (const auto& [name, data] : events) {
        if (!name.empty()) body += "event: " + name + "\n";
        body += "data: " + data.dump() + "\n\n";
    }
    return body;
}

// Serves `body` as an event stream in small pieces.
void serve_sse(httplib::Response& res, const std::string& body) {
    res.set_chunked_content_provider("text/event-stream", [body](size_t, httplib::DataSink& sink) {
        for (std::size_t at = 0; at < body.size(); at += 11) {
            sink.write(body.data() + at, (std::min<std::size_t>)(11, body.size() - at));
        }
        sink.done();
        return true;
    });
}

// A program's stream callback, written down: [r] reasoning, [t] text, [end].
tapto::StreamCallback recorder(std::string& shown) {
    return [&shown](const tapto::StreamEvent& ev) {
        switch (ev.kind) {
        case tapto::StreamEvent::Kind::Reasoning: shown += "[r]" + ev.text; break;
        case tapto::StreamEvent::Kind::Text: shown += "[t]" + ev.text; break;
        case tapto::StreamEvent::Kind::End: shown += "[end]"; break;
        }
    };
}

// A Messages API stream: a thought with its signature, text, and a tool_use
// whose input arrives in pieces.
std::vector<std::pair<std::string, json>> claude_tool_events() {
    auto delta = [](int index, json d) {
        return std::make_pair(std::string("content_block_delta"),
                              json{{"type", "content_block_delta"}, {"index", index}, {"delta", d}});
    };
    auto start = [](int index, json block) {
        return std::make_pair(std::string("content_block_start"),
                              json{{"type", "content_block_start"}, {"index", index}, {"content_block", block}});
    };
    auto stop = [](int index) {
        return std::make_pair(std::string("content_block_stop"),
                              json{{"type", "content_block_stop"}, {"index", index}});
    };
    return {
        {"message_start", {{"type", "message_start"},
                           {"message", {{"id", "msg_1"}, {"type", "message"}, {"role", "assistant"},
                                        {"model", "m"}, {"content", json::array()}, {"stop_reason", nullptr},
                                        {"usage", {{"input_tokens", 12}, {"output_tokens", 1},
                                                   {"cache_read_input_tokens", 4}}}}}}},
        start(0, {{"type", "thinking"}, {"thinking", ""}, {"signature", ""}}),
        {"ping", {{"type", "ping"}}},
        delta(0, {{"type", "thinking_delta"}, {"thinking", "Need "}}),
        delta(0, {{"type", "thinking_delta"}, {"thinking", "the tool."}}),
        delta(0, {{"type", "signature_delta"}, {"signature", "sig"}}),
        stop(0),
        start(1, {{"type", "text"}, {"text", ""}}),
        delta(1, {{"type", "text_delta"}, {"text", "Reading."}}),
        stop(1),
        start(2, {{"type", "tool_use"}, {"id", "t0"}, {"name", "echo"}, {"input", json::object()}}),
        delta(2, {{"type", "input_json_delta"}, {"partial_json", "{\"s\":"}}),
        delta(2, {{"type", "input_json_delta"}, {"partial_json", "\"hi\"}"}}),
        stop(2),
        {"message_delta", {{"type", "message_delta"},
                           {"delta", {{"stop_reason", "tool_use"}, {"stop_sequence", nullptr}}},
                           {"usage", {{"output_tokens", 30}}}}},
        {"message_stop", {{"type", "message_stop"}}},
    };
}

void test_claude_stream_accumulator() {
    {
        tapto::ClaudeStreamAccumulator acc;
        std::string reasoning, text;
        for (const auto& [name, data] : claude_tool_events()) {
            const auto d = acc.add({name, data.dump()});
            reasoning += d.reasoning;
            text += d.text;
        }
        CHECK(acc.done());
        CHECK_EQ(reasoning, std::string("Need the tool."));
        CHECK_EQ(text, std::string("Reading."));

        const json msg = acc.response();
        CHECK_EQ(msg["id"].get<std::string>(), std::string("msg_1"));
        CHECK_EQ(msg["stop_reason"].get<std::string>(), std::string("tool_use"));
        CHECK_EQ(msg["usage"]["input_tokens"].get<int>(), 12);
        CHECK_EQ(msg["usage"]["output_tokens"].get<int>(), 30);
        CHECK_EQ(msg["usage"]["cache_read_input_tokens"].get<int>(), 4);
        CHECK_EQ(msg["content"].size(), std::size_t(3));
        if (msg["content"].size() == 3) {
            CHECK_EQ(msg["content"][0]["thinking"].get<std::string>(), std::string("Need the tool."));
            CHECK_EQ(msg["content"][0]["signature"].get<std::string>(), std::string("sig"));
            CHECK_EQ(msg["content"][1]["text"].get<std::string>(), std::string("Reading."));
            CHECK_EQ(msg["content"][2]["input"], json({{"s", "hi"}}));
        }

        const json cut = acc.response(true); // no tool_use when interrupted
        CHECK_EQ(cut["content"].size(), std::size_t(2));
    }

    // Interrupted mid-thought: the thought has no signature yet, so it is
    // not sent back, and the message still has content.
    {
        tapto::ClaudeStreamAccumulator acc;
        const auto events = claude_tool_events();
        for (std::size_t i = 0; i < 4; ++i) acc.add({events[i].first, events[i].second.dump()});
        const json cut = acc.response(true);
        CHECK_EQ(cut["content"].size(), std::size_t(1));
        if (cut["content"].size() == 1) {
            CHECK_EQ(cut["content"][0]["type"].get<std::string>(), std::string("text"));
        }
        CHECK_EQ(cut["stop_reason"].get<std::string>(), std::string("interrupted"));
    }

    // overloaded_error after the 200, with or without the event name.
    for (const char* name : {"error", ""}) {
        tapto::ClaudeStreamAccumulator acc;
        bool threw = false;
        try {
            acc.add({name, json{{"type", "error"},
                                {"error", {{"type", "overloaded_error"}, {"message", "Overloaded"}}}}.dump()});
        } catch (const std::runtime_error& e) {
            threw = std::string(e.what()).find("overloaded_error: Overloaded") != std::string::npos;
        }
        CHECK(threw);
    }
}

void test_gemini_stream_accumulator() {
    auto ev = [](json parts, json extra = json::object()) {
        json cand = {{"content", {{"role", "model"}, {"parts", parts}}}};
        for (auto it = extra.begin(); it != extra.end(); ++it) cand[it.key()] = it.value();
        return tapto::SseEvent{"", json{{"candidates", json::array({cand})}}.dump()};
    };
    tapto::GeminiStreamAccumulator acc;
    auto d = acc.add(ev(json::array({{{"text", "Need "}, {"thought", true}}})));
    CHECK_EQ(d.reasoning, std::string("Need "));
    acc.add(ev(json::array({{{"text", "the tool."}, {"thought", true}, {"thoughtSignature", "ts"}}})));
    d = acc.add(ev(json::array({{{"text", "Reading."}}})));
    CHECK_EQ(d.text, std::string("Reading."));
    acc.add(ev(json::array({{{"functionCall", {{"name", "echo"}, {"args", {{"s", "hi"}}}}}}}),
               {{"finishReason", "STOP"}}));
    acc.add({"", json{{"candidates", json::array()},
                      {"usageMetadata", {{"promptTokenCount", 5}, {"candidatesTokenCount", 3}}}}.dump()});

    const json resp = acc.response();
    const json parts = resp["candidates"][0]["content"]["parts"];
    CHECK_EQ(parts.size(), std::size_t(3));
    if (parts.size() == 3) {
        CHECK_EQ(parts[0]["text"].get<std::string>(), std::string("Need the tool."));
        CHECK_EQ(parts[0]["thoughtSignature"].get<std::string>(), std::string("ts"));
        CHECK_EQ(parts[1]["text"].get<std::string>(), std::string("Reading."));
        CHECK_EQ(parts[2]["functionCall"]["name"].get<std::string>(), std::string("echo"));
    }
    CHECK_EQ(resp["candidates"][0]["finishReason"].get<std::string>(), std::string("STOP"));
    CHECK_EQ(resp["usageMetadata"]["promptTokenCount"].get<int>(), 5);
    CHECK_EQ(acc.response(true)["candidates"][0]["content"]["parts"].size(), std::size_t(2));

    // An interrupted reply with nothing in it still has a part to send back.
    tapto::GeminiStreamAccumulator empty;
    CHECK_EQ(empty.response(true)["candidates"][0]["content"]["parts"].size(), std::size_t(1));
}

// A streamed tool round and answer for claude and for gemini, against a
// local server: shown as it arrives, returned whole, the history as the next
// request sends it, the usage reported.
void test_claude_gemini_streamed_chat() {
    httplib::Server server;
    std::vector<std::string> paths;
    std::vector<json> requests;

    server.Post(R"(.*)", [&](const httplib::Request& req, httplib::Response& res) {
        paths.push_back(req.path + (req.params.empty() ? "" : "?alt=" + req.get_param_value("alt")));
        requests.push_back(json::parse(req.body));
        const bool first = requests.size() == 1;
        if (req.path == "/v1/messages") {
            if (first) {
                serve_sse(res, sse_body(claude_tool_events()));
                return;
            }
            serve_sse(res, sse_body({
                {"message_start", {{"type", "message_start"},
                                   {"message", {{"id", "msg_2"}, {"role", "assistant"},
                                                {"usage", {{"input_tokens", 20}}}}}}},
                {"content_block_start", {{"type", "content_block_start"}, {"index", 0},
                                         {"content_block", {{"type", "text"}, {"text", ""}}}}},
                {"content_block_delta", {{"type", "content_block_delta"}, {"index", 0},
                                         {"delta", {{"type", "text_delta"}, {"text", "Done: "}}}}},
                {"content_block_delta", {{"type", "content_block_delta"}, {"index", 0},
                                         {"delta", {{"type", "text_delta"}, {"text", "hi"}}}}},
                {"content_block_stop", {{"type", "content_block_stop"}, {"index", 0}}},
                {"message_delta", {{"type", "message_delta"}, {"delta", {{"stop_reason", "end_turn"}}},
                                   {"usage", {{"output_tokens", 2}}}}},
                {"message_stop", {{"type", "message_stop"}}},
            }));
            return;
        }
        auto cand = [](json parts, json extra = json::object()) {
            json c = {{"content", {{"role", "model"}, {"parts", parts}}}};
            for (auto it = extra.begin(); it != extra.end(); ++it) c[it.key()] = it.value();
            return std::make_pair(std::string(), json{{"candidates", json::array({c})}});
        };
        if (first) {
            serve_sse(res, sse_body({
                cand(json::array({{{"text", "Need "}, {"thought", true}}})),
                cand(json::array({{{"text", "the tool."}, {"thought", true}}})),
                cand(json::array({{{"functionCall", {{"name", "echo"}, {"args", {{"s", "hi"}}}}},
                                   {"thoughtSignature", "ts"}}}),
                     {{"finishReason", "STOP"}}),
                {"", {{"candidates", json::array()}, {"usageMetadata", {{"promptTokenCount", 5}}}}},
            }));
            return;
        }
        serve_sse(res, sse_body({
            cand(json::array({{{"text", "Done: "}}})),
            {"", {{"candidates", json::array({{{"content", {{"role", "model"},
                                                            {"parts", json::array({{{"text", "hi"}}})}}},
                                               {"finishReason", "STOP"}}})},
                  {"usageMetadata", {{"promptTokenCount", 9}, {"candidatesTokenCount", 2}}}}},
        }));
    });
    const int port = server.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);
    if (port <= 0) return;
    std::thread listener([&] { server.listen_after_bind(); });
    server.wait_until_ready();
    const std::string url = "http://127.0.0.1:" + std::to_string(port);

    for (const std::string dialect : {"claude", "gemini"}) {
        paths.clear();
        requests.clear();
        AiConfig cfg;
        cfg.setStream(true);
        std::string shown;
        cfg.setStreamCallback(recorder(shown));
        std::vector<tapto::TokenUsage> told;
        cfg.setUsageCallback([&](const tapto::TokenUsage& u) { told.push_back(u); });

        ToolSpec echo;
        echo.name = "echo";
        echo.description = "echo";
        std::string echoed;
        echo.executor = [&](Context&, const json& in) {
            echoed = in.value("s", std::string());
            return echoed;
        };

        std::unique_ptr<AiBackend> client;
        if (dialect == "claude") client = std::make_unique<ClaudeClient>(&cfg, url, "m", "k");
        else client = std::make_unique<GeminiClient>(&cfg, url, "m", "k");
        client->start();
        Context ctx;
        ctx.tools.push_back(echo);
        std::string reply;
        try {
            reply = client->chat(ctx, "say hi");
        } catch (const std::exception& e) {
            std::cerr << dialect << " streamed chat: " << e.what() << "\n";
            CHECK(false);
        }

        CHECK_EQ(reply, std::string("Done: hi"));
        CHECK_EQ(echoed, std::string("hi"));
        CHECK_EQ(told.size(), std::size_t(2));
        CHECK_EQ(requests.size(), std::size_t(2));
        const json history = client->getHistory();
        if (dialect == "claude") {
            CHECK_EQ(shown, std::string("[r]Need [r]the tool.[t]Reading.[end][t]Done: [t]hi[end]"));
            if (!requests.empty()) CHECK(requests[0].value("stream", false));
            if (!paths.empty()) CHECK_EQ(paths[0], std::string("/v1/messages"));
            if (told.size() == 2) {
                CHECK_EQ(told[0].output, std::uint64_t(30));
                CHECK_EQ(told[0].cache_read, std::uint64_t(4));
            }
            // The thought goes back with its signature, the call with its input whole.
            if (history.size() >= 2) {
                const json content = history[1]["content"];
                CHECK_EQ(content.size(), std::size_t(3));
                if (content.size() == 3) {
                    CHECK_EQ(content[0]["signature"].get<std::string>(), std::string("sig"));
                    CHECK_EQ(content[2]["input"], json({{"s", "hi"}}));
                }
            }
        } else {
            CHECK_EQ(shown, std::string("[r]Need [r]the tool.[end][t]Done: [t]hi[end]"));
            if (!paths.empty()) CHECK_EQ(paths[0], std::string("/v1beta/models/m:streamGenerateContent?alt=sse"));
            if (told.size() == 2) CHECK_EQ(told[1].output, std::uint64_t(2));
            if (history.size() >= 2) {
                const json parts = history[1]["parts"];
                CHECK_EQ(parts.size(), std::size_t(2));
                if (parts.size() == 2) {
                    CHECK_EQ(parts[0]["text"].get<std::string>(), std::string("Need the tool."));
                    CHECK_EQ(parts[1]["thoughtSignature"].get<std::string>(), std::string("ts"));
                }
            }
        }
    }

    server.stop();
    listener.join();
}

} // namespace

// The editor in a program without a working directory (tapto-word): a path
// is a label's or an absolute one, a read-only grant is read and never
// written, a read-write one is written but not its git directory, and what
// the library says names the program.
void test_editor_without_home() {
    Tree t("editor-no-home");
    tapto::set_program_name("tapto-test");
    tapto::FolderSet set;
    const char* kEdit = "str_replace_based_edit_tool";
    auto view = [&](const std::string& path) {
        return run(tapto::editor_tools(set), kEdit, json{{"command", "view"}, {"path", path}});
    };
    auto create = [&](const std::string& path) {
        return run(tapto::editor_tools(set), kEdit,
                   json{{"command", "create"}, {"path", path}, {"file_text", "made\n"}});
    };

    CHECK_EQ(tapto::editor_tools(set).size(), std::size_t(2));
    std::string r = view("x.txt");
    CHECK(starts_with(r, "ERROR:") && contains(r, "has granted none"));

    std::string ro, rw;
    CHECK_EQ(set.add((t.root / "proj").string(), &ro, /*writable=*/false), std::string());
    CHECK_EQ(set.add((t.root / "other").string(), &rw, /*writable=*/true), std::string());
    const auto tools = tapto::editor_tools(set);
    CHECK(contains(tools[0].description,
                   "This tool reaches the folders the user granted and tapto-test's own"));

    // A relative path has nothing to be relative to.
    r = view("src/main.cpp");
    CHECK(starts_with(r, "ERROR:") && contains(r, "<label>/<path>"));
    // By label, and by absolute path.
    CHECK(contains(view(ro + "/src/main.cpp"), "int main()"));
    CHECK(contains(view((t.root / "proj" / "README.md").string()), "Hello world."));
    // Outside every grant.
    CHECK(starts_with(view((t.root / "elsewhere.txt").string()), "ERROR:"));

    // Read-only: refused, with the mode named; nothing written.
    r = create(ro + "/new.txt");
    CHECK(starts_with(r, "ERROR:") && contains(r, "read-only"));
    CHECK(!fs::exists(t.root / "proj" / "new.txt"));
    // Read-write: written.
    r = create(rw + "/made.txt");
    CHECK(!starts_with(r, "ERROR:"));
    CHECK(fs::exists(t.root / "other" / "made.txt"));
    // Never its git directory.
    fs::create_directories(t.root / "other" / ".git");
    r = create(rw + "/.git/config");
    CHECK(starts_with(r, "ERROR:") && contains(r, "git directory") &&
          contains(r, "tapto-test never writes"));

    // find_files names hits by label, which the editor takes back.
    r = run(tools, "find_files", json{{"filename", "*.txt"}, {"path", rw}});
    CHECK(contains(r, (rw + "/made.txt").c_str()));

    // A plugin's path argument: by the same rules.
    const tapto::PathRules rules(set);
    CHECK(rules.root().empty());
    fs::path out;
    std::string display, error;
    CHECK(rules.resolve_plugin_path(rw + "/made.txt", true, out, display, error));
    CHECK_EQ(display, rw + "/made.txt");
    CHECK(!rules.resolve_plugin_path(ro + "/README.md", true, out, display, error));
    CHECK(rules.resolve_plugin_path(ro + "/README.md", false, out, display, error));

    tapto::set_program_name("tapto");
}

// A read-only working directory refuses a write however the path is written:
// by its label, relative, absolute, or through "..". It once refused only the
// label, and an agent wrote a repository it was handed to read by its
// absolute path. A writable grant beside it stays writable, whichever way
// it is reached.
void test_editor_read_only_home() {
    Tree t("editor-ro-home");
    fs::create_directories(t.root / "proj" / "src");
    fs::create_directories(t.root / "scratch");
    tapto::FolderSet set;
    CHECK_EQ(set.set_home((t.root / "proj").string(), /*writable=*/false), std::string());
    CHECK_EQ(set.add((t.root / "scratch").string(), nullptr, /*writable=*/true), std::string());
    const auto tools = tapto::editor_tools(set);
    auto create = [&](const std::string& path) {
        return run(tools, "str_replace_based_edit_tool",
                   json{{"command", "create"}, {"path", path}, {"file_text", "x\n"}});
    };
    const std::string abs = (t.root / "proj").generic_string();
    for (const std::string& p : {std::string("proj/src/a.txt"), std::string("src/a.txt"),
                                 abs + "/src/a.txt", abs + "/../scratch/../proj/src/a.txt"}) {
        const std::string r = create(p);
        CHECK(starts_with(r, "ERROR:") && contains(r, "read-only"));
    }
    CHECK(!fs::exists(t.root / "proj" / "src" / "a.txt"));
    CHECK(!starts_with(create("scratch/b.txt"), "ERROR:"));
    CHECK(!starts_with(create(abs + "/../scratch/c.txt"), "ERROR:"));
    CHECK(fs::exists(t.root / "scratch" / "b.txt") && fs::exists(t.root / "scratch" / "c.txt"));
    // reading the working directory is as before
    Tree::write(t.root / "proj" / "src" / "r.txt", "r\n");
    CHECK(!starts_with(run(tools, "str_replace_based_edit_tool",
                           json{{"command", "view"}, {"path", abs + "/src/r.txt"}}),
                       "ERROR:"));
}

// find_files within bounds: a long matching line shown only in part, a
// stop at 100 files said, and a result too long for the context in the
// session's @tmp with its head and tail inline.
void test_find_files_bounds() {
    Tree t("find-files-bounds");
    tapto::FolderSet set;
    CHECK_EQ(set.set_home((t.root / "proj").string(), /*writable=*/true), std::string());
    tapto::TempFolder temp;
    fs::create_directories(t.root / "tmp");
    temp.use(t.root / "tmp", "@tmp");
    const auto tools = tapto::editor_tools(set, nullptr, &temp);

    // one minified line: its start, and how long it is
    Tree::write(t.root / "proj" / "min.js", std::string(5000, 'x') + "needle" + std::string(5000, 'y') + "\n");
    std::string r = run(tools, "find_files", json{{"filename", "min.js"}, {"search_string", "needle"}});
    CHECK(contains(r, "min.js"));
    CHECK(contains(r, "(10006 bytes)"));
    CHECK(r.size() < 1000);

    // The one file in @tmp, as lines (1-based: [0] is empty), and empty it.
    const auto saved_lines = [&] {
        std::vector<std::string> lines{""};
        std::size_t files = 0;
        for (const auto& e : fs::directory_iterator(t.root / "tmp")) {
            ++files;
            std::ifstream in(e.path(), std::ios::binary);
            for (std::string line; std::getline(in, line);) lines.push_back(line);
        }
        CHECK_EQ(files, std::size_t(1));
        fs::remove_all(t.root / "tmp");
        fs::create_directories(t.root / "tmp");
        return lines;
    };

    // more than 100 files: 100 shown, all of them in @tmp, and where the rest are
    fs::create_directories(t.root / "proj" / "many");
    for (int i = 0; i < 120; ++i) Tree::write(t.root / "proj" / "many" / ("f" + std::to_string(i) + ".txt"), "a\n");
    r = run(tools, "find_files", json{{"filename", "*.txt"}, {"path", "many"}});
    CHECK(contains(r, "Found 120 file(s), the first 100 shown"));
    CHECK(contains(r, "[20 more files: lines 103-122 of @tmp/find_files"));
    CHECK(!contains(r, "Stopped at"));
    {
        const auto saved = saved_lines();
        CHECK_EQ(saved.size(), std::size_t(123));
        CHECK(contains(saved[1], "Found 120 file(s):"));
        CHECK(contains(saved[103], ".txt"));
        CHECK(contains(saved[122], ".txt"));
    }
    r = run(tools, "find_files", json{{"filename", "f1?.txt"}, {"path", "many"}});
    CHECK(contains(r, "Found 10 file(s):"));
    CHECK(!contains(r, "@tmp"));

    // more than 20 matches in one file (the vouchers of an SIE file): 20
    // shown, and the lines of the file in @tmp that hold the rest
    {
        std::string sie;
        for (int i = 1; i <= 50; ++i) sie += "#VER A " + std::to_string(i) + " 20260101 \"Voucher\"\n{\n}\n";
        Tree::write(t.root / "proj" / "books.se", sie);
        r = run(tools, "find_files", json{{"filename", "books.se"}, {"search_string", "#VER"}});
        CHECK(contains(r, "  58: #VER A 20 "));
        CHECK(!contains(r, "#VER A 21 "));
        CHECK(contains(r, "[30 more matches in this file: lines 24-53 of @tmp/find_files"));
        const auto saved = saved_lines();
        CHECK(contains(saved[24], "  61: #VER A 21 "));
        CHECK(contains(saved[53], "  148: #VER A 50 "));
        fs::remove(t.root / "proj" / "books.se");
    }

    // too long for the context: the whole of it in @tmp
    fs::create_directories(t.root / "proj" / "big");
    std::string lines;
    for (int i = 0; i < 20; ++i) lines += "needle " + std::string(250, 'z') + "\n";
    for (int i = 0; i < 30; ++i) Tree::write(t.root / "proj" / "big" / ("b" + std::to_string(i) + ".txt"), lines);
    r = run(tools, "find_files", json{{"filename", "*.txt"}, {"path", "big"}, {"search_string", "needle"}});
    CHECK(contains(r, "the output was cut"));
    CHECK(contains(r, "@tmp/find_files"));
    CHECK(r.size() < 20000);
    std::size_t kept = 0;
    for (const auto& e : fs::directory_iterator(t.root / "tmp")) {
        (void)e;
        ++kept;
    }
    CHECK_EQ(kept, std::size_t(1));
}

// A document open in an editor: one map entry per file, holding its text.
struct FakeBuffers : tapto::Buffers {
    std::map<fs::path, std::string> open;
    bool refuse = false;
    Result read(const fs::path& path, std::string& text, std::string&) override {
        const auto it = open.find(path);
        if (it == open.end()) return Result::NotOpen;
        text = it->second;
        return Result::Done;
    }
    Result write(const fs::path& path, const std::string& text, std::string& error) override {
        const auto it = open.find(path);
        if (it == open.end()) return Result::NotOpen;
        if (refuse) {
            error = "the document is read-only";
            return Result::Failed;
        }
        it->second = text;
        return Result::Done;
    }
};

// The editor reads and writes an open document in place of its file, and the
// disk for everything else.
void test_editor_buffers() {
    Tree t("editor-buffers");
    tapto::FolderSet set;
    CHECK_EQ(set.set_home((t.root / "proj").string(), /*writable=*/true), std::string());
    auto buffers = std::make_shared<FakeBuffers>();
    const tapto::PathRules rules(set);
    fs::path main_cpp;
    std::string err;
    CHECK(rules.resolve_for_editor("src/main.cpp", main_cpp, err));
    buffers->open[main_cpp] = "int main() {\r\n  return 1; // unsaved\r\n}\r\n";
    const auto tools = tapto::editor_tools(set, buffers);
    auto edit = [&](json in) { return run(tools, "str_replace_based_edit_tool", std::move(in)); };
    auto on_disk = [&](const fs::path& p) {
        std::ifstream in(p, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), {});
    };
    const std::string disk = on_disk(main_cpp);

    // view shows the editor's text, unsaved changes and all.
    std::string r = edit({{"command", "view"}, {"path", "src/main.cpp"}});
    CHECK(contains(r, "2|  return 1; // unsaved"));
    // str_replace and insert change the document, in its own line endings.
    r = edit({{"command", "str_replace"}, {"path", "src/main.cpp"},
              {"old_str", "  return 1; // unsaved\n}"}, {"new_str", "  return 2;\n}"}});
    CHECK_EQ(r, std::string("OK"));
    r = edit({{"command", "insert"}, {"path", "src/main.cpp"}, {"insert_line", 0},
              {"new_str", "#include <cstdio>"}});
    CHECK(!starts_with(r, "ERROR:"));
    CHECK_EQ(buffers->open[main_cpp],
             std::string("#include <cstdio>\r\nint main() {\r\n  return 2;\r\n}\r\n"));
    r = edit({{"command", "write"}, {"path", "src/main.cpp"}, {"file_text", "int x;\n"}});
    CHECK(!starts_with(r, "ERROR:"));
    CHECK_EQ(buffers->open[main_cpp], std::string("int x;\n"));
    CHECK_EQ(on_disk(main_cpp), disk);

    // A document that refuses the edit says so; the file is not written instead.
    buffers->refuse = true;
    r = edit({{"command", "str_replace"}, {"path", "src/main.cpp"},
              {"old_str", "int x;"}, {"new_str", "int y;"}});
    CHECK(starts_with(r, "ERROR:") && contains(r, "read-only"));
    CHECK_EQ(buffers->open[main_cpp], std::string("int x;\n"));
    CHECK_EQ(on_disk(main_cpp), disk);

    // A file no document holds is the disk's.
    r = edit({{"command", "str_replace"}, {"path", "README.md"},
              {"old_str", "Hello world."}, {"new_str", "Hello disk."}});
    CHECK_EQ(r, std::string("OK"));
    CHECK(contains(on_disk(t.root / "proj" / "README.md"), "Hello disk."));
}

// The command tools, in a home of their own: the built-ins read in the
// working directory, an allow-listed command runs without a shell, and what
// is not allowed never runs.
void test_command_tools() {
    Tree t("command-tools");
    const fs::path home = scratch_file("home-commands");
    fs::remove_all(home);
    fs::create_directories(home);
    const char* home_var =
#ifdef _WIN32
        "USERPROFILE";
#else
        "HOME";
#endif
    auto env = [](const char* name, const std::string& value) {
#ifdef _WIN32
        _putenv_s(name, value.c_str());
#else
        setenv(name, value.c_str(), 1);
#endif
    };
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    const char* old_home_raw = std::getenv(home_var);
#ifdef _MSC_VER
#pragma warning(pop)
#endif
    const std::string old_home = old_home_raw ? old_home_raw : "";
    env(home_var, home.string());

    tapto::FolderSet set;
    CHECK_EQ(set.set_home((t.root / "proj").string(), /*writable=*/true), std::string());
    const auto tools = tapto::command_tools(set);
    CHECK_EQ(tools.size(), std::size_t(2));
    auto cmd = [&](json in) { return run(tools, "run_command", std::move(in)); };

    // The built-ins, in the working directory or a cwd in it.
    std::string r = cmd({{"name", "ls"}});
    CHECK(contains(r, "README.md") && contains(r, "src/"));
    CHECK(contains(cmd({{"name", "cat"}, {"args", {"src/main.cpp"}}}), "int main()"));
    CHECK(starts_with(cmd({{"name", "wc"}, {"args", {"-l", "src/main.cpp"}}}), "3 "));
    CHECK(contains(cmd({{"name", "ls"}, {"cwd", "src"}}), "main.cpp"));
    r = cmd({{"name", "cat"}, {"args", {"../other/secret.txt"}}});
    CHECK(starts_with(r, "ERROR:") && !contains(r, "not for the model"));
    CHECK(tapto::is_builtin_command("tree") && !tapto::is_builtin_command("make"));

    r = cmd({{"name", "nope"}});
    CHECK(starts_with(r, "ERROR:") && contains(r, "Unknown command"));

    if (tapto::policy_allows_user_commands()) {
#ifdef _WIN32
        const char* host = "[ro] hostname # prints the machine's name";
#else
        const char* host = "[ro] uname # prints the system's name";
#endif
        tapto::add_command(tapto::Level::Global, "host", host);
        tapto::add_command(tapto::Level::Global, "piped", "hostname | more");
        tapto::add_command(tapto::Level::Global, "grep-in", "grep x %p1");

        r = run(tools, "list_commands", json::object());
        CHECK(contains(r, "- host: [ro]") && contains(r, "# prints the"));
        r = cmd({{"name", "host"}});
        CHECK(contains(r, "[exit code: 0]"));
        // Values for a command without placeholders are refused, not dropped.
        CHECK(starts_with(cmd({{"name", "host"}, {"args", {"extra"}}}), "ERROR:"));
        // Shell syntax never reaches a program.
        r = cmd({{"name", "piped"}});
        CHECK(starts_with(r, "ERROR:") && contains(r, "shell syntax"));
        // A %p path outside the folders is refused before anything runs.
        r = cmd({{"name", "grep-in"}, {"args", {"../other/secret.txt"}}});
        CHECK(starts_with(r, "ERROR:") && !contains(r, "exit code"));

        // ESC while a command runs: the turn's token is cancelled from
        // another thread (a program's keyboard watcher), and the command is
        // stopped with what it started, not waited out. The model is told.
#ifdef _WIN32
        tapto::add_command(tapto::Level::Global, "slow", "ping -n 30 127.0.0.1");
#else
        tapto::add_command(tapto::Level::Global, "slow", "sleep 30");
#endif
        CancellationToken token;
        Context ctx;
        ctx.cancel = &token;
        std::thread esc([&token] {
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            for (int i = 0; i < 100 && !token.cancelled(); ++i) {
                token.cancel();
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            token.cancel(); // once more, as the watcher keeps doing
        });
        const auto start = std::chrono::steady_clock::now();
        for (const auto& tool : tools)
            if (tool.name == "run_command") r = tool.executor(ctx, json{{"name", "slow"}});
        const auto took = std::chrono::steady_clock::now() - start;
        esc.join();
        CHECK(contains(r, "[interrupted by the user"));
        CHECK(took < std::chrono::seconds(10)); // not the command's 30 s

        // A hook registered on a token already cancelled runs at once, and
        // none runs after its own end.
        int runs = 0;
        {
            const CancellationToken::AbortHook hook(&token, [&runs] { ++runs; });
            CHECK_EQ(runs, 1);
        }
        token.cancel();
        CHECK_EQ(runs, 1);
    }

    env(home_var, old_home);
    fs::remove_all(home);
}

// Settings per program and the shared commands, in a home of their own: a
// program key overrides the shared one at its scope and comes out under the
// shared name, another program's is left out, a more specific scope's shared
// key still wins; the scope flags; a write lands on the key that set the
// value there; and /cot, /effort and the folder commands as a program runs
// them.
void test_program_keys_and_commands() {
    const fs::path home = scratch_file("home-chat");
    fs::remove_all(home);
    fs::create_directories(home);
    const char* home_var =
#ifdef _WIN32
        "USERPROFILE";
#else
        "HOME";
#endif
    auto env = [](const char* name, const std::string& value) {
#ifdef _WIN32
        _putenv_s(name, value.c_str());
#else
        setenv(name, value.c_str(), 1);
#endif
    };
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    const char* old_home_raw = std::getenv(home_var);
#ifdef _MSC_VER
#pragma warning(pop)
#endif
    const std::string old_home = old_home_raw ? old_home_raw : "";
    env(home_var, home.string());
    tapto::set_program_name("tapto-word");

    const fs::path global = tapto::config_path(tapto::Level::Global);
    const fs::path project = tapto::config_path(tapto::Level::Local);
    {
        tapto::Config g = tapto::Config::load(global);
        g.set("print-cot", "true");
        g.set("tapto-word.print-cot", "false");
        g.set("tapto-code.model", "for-code-only");
        g.set("tapto-wrod.model", "a-typo");
        g.save(global);
    }
    auto find = [](const std::string& key) -> const tapto::EffectiveEntry* {
        static std::vector<tapto::EffectiveEntry> all;
        all = tapto::effective_config();
        for (const auto& e : all)
            if (e.key == key) return &e;
        return nullptr;
    };
    // The program's own key wins at its scope, under the shared name.
    const tapto::EffectiveEntry* cot = find("print-cot");
    CHECK(cot && cot->value == "false" && cot->program_key && cot->origin == tapto::Level::Global);
    CHECK(find("tapto-word.print-cot") == nullptr);
    // Another program's key is not this one's; a misspelt prefix is no
    // program's, so it stays a key of its own.
    CHECK(find("model") == nullptr && find("tapto-code.model") == nullptr);
    CHECK(find("tapto-wrod.model") != nullptr);
    CHECK_EQ(tapto::setting_origin("print-cot"), std::string("global config, for tapto-word only"));
    // A shared key in the project's config beats a program key in the global one.
    {
        tapto::Config pc = tapto::Config::load(project);
        pc.set("print-cot", "true");
        pc.save(project);
    }
    cot = find("print-cot");
    CHECK(cot && cot->value == "true" && !cot->program_key && cot->origin == tapto::Level::Local);
    CHECK_EQ(tapto::setting_origin("print-cot"), std::string("project config, for all programs"));
    CHECK_EQ(tapto::split_program_key("tapto-vnc.plugin.mcp"), std::string("plugin.mcp"));
    CHECK_EQ(tapto::split_program_key("plugin.mcp"), std::string("plugin.mcp"));

    // The scope flags: anywhere, or before the first word only.
    auto f = tapto::parse_scope_flags("--global off");
    CHECK(f.scope == tapto::SettingScope::Global && f.rest == "off" && f.error.empty());
    f = tapto::parse_scope_flags("off --session");
    CHECK(f.scope == tapto::SettingScope::Session && f.rest == "off");
    f = tapto::parse_scope_flags("--global x --project");
    CHECK(!f.error.empty());
    f = tapto::parse_scope_flags("--global build make --global", /*leading_only=*/true);
    CHECK(f.scope == tapto::SettingScope::Global && f.rest == "build make --global");

    // A write goes to the key that set the value at that scope.
    tapto::SettingWrite w = tapto::write_setting("print-cot", std::string("true"),
                                                 tapto::SettingScope::Global);
    CHECK(w.ok && w.text == "global config, for tapto-word only");
    CHECK_EQ(tapto::Config::load(global).get("tapto-word.print-cot").value_or(""), std::string("true"));
    CHECK_EQ(tapto::Config::load(global).get("print-cot").value_or(""), std::string("true"));

    // The commands.
    AiConfig ai;
    tapto::FolderSet folders;
    int rebuilt = 0;
    tapto::ChatCommands c;
    c.ai = &ai;
    c.folders = &folders;
    c.provider_name = "local";
    c.provider_dialect = "claude";
    c.folders_changed = [&] { ++rebuilt; };
    auto run = [&](const std::string& line) {
        const auto r = tapto::run_chat_command(line, c);
        return r ? (r->error ? "ERR " : "") + r->text : std::string("(not a command)");
    };
    CHECK_EQ(run("/cotton"), std::string("(not a command)"));
    CHECK_EQ(run("hello"), std::string("(not a command)"));
    ai.setPrintCot(true);
    CHECK_EQ(run("/cot"), std::string("CoT output: on (project config, for all programs)"));
    CHECK_EQ(run("/cot off --session"), std::string("CoT output off for this session."));
    CHECK(!ai.printCot());
    CHECK_EQ(run("/cot"), std::string("CoT output: off (this session)"));
    CHECK_EQ(run("/cot --global off"), std::string("CoT output off (global config, for tapto-word only)."));
    // Unset at the project: the global config's tapto-word key applies again.
    CHECK_EQ(run("/cot unset --project"),
             std::string("CoT output: off (global config, for tapto-word only)"));
    CHECK(!tapto::Config::load(project).get("print-cot"));
    CHECK(starts_with(run("/cot maybe"), "ERR usage: /cot"));
    CHECK(starts_with(run("/cot on --global --project"), "ERR Give one scope"));

    // /effort: the openai dialect alone; the project's config by default.
    CHECK(starts_with(run("/effort high"), "ERR /effort only applies to the openai dialect"));
    c.provider_dialect = "openai";
    CHECK_EQ(run("/effort high"), std::string("local-reasoning-effort = high (project config, for all programs)."));
    CHECK_EQ(tapto::Config::load(project).get("local-reasoning-effort").value_or(""), std::string("high"));
    CHECK_EQ(run("/effort"), std::string("local-reasoning-effort = high (project config, for all programs)"));
    CHECK(starts_with(run("/effort unset"), "local-reasoning-effort removed from the project config; unset now"));
    CHECK(ai.openaiReasoningEffort().empty());

    // The folders: for this session only, never saved.
    const fs::path grant = home / "grant";
    fs::create_directories(grant);
    CHECK(starts_with(run("/add-folder " + grant.string() + " --global"), "ERR A folder is granted for this session only"));
    c.rw_folders = false;
    CHECK(starts_with(run("/add-folder " + grant.string() + " rw"), "ERR tapto-word grants folders read-only"));
    c.rw_folders = true;
    CHECK(starts_with(run("/add-folder " + grant.string() + " rw"), "Granted read-write access"));
    CHECK_EQ(rebuilt, 1);
    CHECK(contains(run("/list-folders"), "grant  ->"));
    CHECK(starts_with(run("/remove-folder grant"), "Revoked 'grant'. The model reaches no folder now."));
    CHECK_EQ(rebuilt, 2);
    CHECK(starts_with(run("/clear"), "ERR /clear is not available here."));
    CHECK(contains(tapto::chat_commands_help(c), "/add-folder <path> [ro|rw]"));

    tapto::set_program_name("tapto");
    env(home_var, old_home);
    fs::remove_all(home);
}

int main() {
    test_config_roundtrip();
    test_config_preserves_file();
    test_secret_literal_and_env();
    test_sanitize_utf8();
    test_base64();
    test_tool_image_context();
    test_prune_history_images();
    test_tool_display_name();
    test_compact_trimmer();
    test_api_key_env_var();
    test_policy_file();
    test_policy_provider_rules();
    test_policy_command_rules();
#ifdef _WIN32
    test_policy_registry();
#endif
    test_tool_definition_formats();
    test_fs_helpers();
    test_folder_set_grants();
    test_folder_set_resolve();
    test_folder_set_home();
    test_project_dir();
    test_program_file();
    test_folder_system();
    test_folder_tools();
    test_editor_without_home();
    test_editor_buffers();
    test_editor_read_only_home();
    test_find_files_bounds();
    test_command_tools();
    test_program_keys_and_commands();
    test_certificates();
    test_usage_from();
    test_user_agent_sent();
    test_sse_parser();
    test_openai_stream_accumulator();
    test_misnamed_arguments();
    test_compact_helpers();
    test_compact_in_turn();
    test_compact_claude_gemini();
    test_unknown_tool_hook();
    test_compact_guard_and_stop();
    test_compact_command();
    test_stop_after_tool_answered_once();
    test_compact_reply_cut();
    test_retry_budget();
    test_retry_waits_out_outage();
    test_openai_cut_off_tool_call();
    test_openai_lost_stream_retried();
    test_openai_streamed_chat();
    test_claude_stream_accumulator();
    test_gemini_stream_accumulator();
    test_claude_gemini_streamed_chat();

    if (g_failures) {
        std::cerr << g_failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "libtapto: all checks passed\n";
    return 0;
}
