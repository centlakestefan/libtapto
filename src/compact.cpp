// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Centlake Software AB

#include "tapto/compact.h"

#include <algorithm>
#include <cctype>
#include <exception>
#include <stdexcept>

#include "tapto/aibackend.h"
#include "tapto/aiconfig.h"
#include "tapto/cancel.h"
#include "tapto/log.h"

using json = nlohmann::json;

namespace tapto {

// The smallest reply limit a request is cut to; below it, it is sent as
// configured and the provider says whether it fits.
constexpr int kMinReplyTokens = 1024;

const char* const kCompactPrompt =
    "The conversation above is being compacted: it will go on from the user's requests, kept word for "
    "word, and a summary of the rest. Summarize it as a compact, structured note for carrying on with the "
    "work: what the user asked for and how later requests changed, narrowed or unblocked earlier ones (say "
    "which request the work is on now and what it asks for), the decisions made and why, the files read or "
    "changed and what changed in them, what is done, what remains and what to do next, and what was learned "
    "that the rest of the work needs (commands, errors and how they were solved, findings). Tool outputs "
    "shown as omitted were long; say what they were for. Reply with the summary only.";

namespace {

// A compaction's message: the requests, kNextMark between two, then kSeedMark
// and the rest. kOldSeedMark: the shape before, the task before it and the
// turn's request in a section after it.
const char* const kSeedMark = "\n\n---\n(This conversation was compacted";
const char* const kOldSeedMark = "\n\n---\n(This conversation outgrew the model's context window";
const char* const kNextMark = "\n\n---\n(The user's next request:)\n\n";
const char* const kOldTurnHead = "\n\n## The request being worked on now\n\n";
const char* const kSummaryHead = "\n\n## Summary of the work so far\n\n";
// what the clients' beginWithSummary (the /compact before) seeded with
const char* const kOldSummaryPrefix = "(The conversation prior to this point has been summarized for context):";

// One request in a compaction's message at most this long, and all of them
// together at most this: a pasted log is cut, and the oldest after the first
// left out. A cut one may run past the limit by its note and is not cut again.
constexpr std::size_t kSeedPromptChars = 6000;
constexpr std::size_t kSeedPromptsChars = 24000;

// An image counts as this many characters (about 1600 tokens), not its
// base64 payload's hundreds of kilobytes.
constexpr std::size_t kImageChars = 6400;

// A tool call's arguments in a transcript: the start of them.
constexpr std::size_t kTranscriptArgs = 2000;

std::size_t chars_of(const json& j) {
    if (j.is_string()) {
        const std::string& s = j.get_ref<const std::string&>();
        return s.rfind("data:image/", 0) == 0 ? kImageChars : s.size();
    }
    std::size_t n = 0;
    if (j.is_object()) {
        // Claude's {"type":"base64","data":...}, Gemini's inlineData
        if (j.contains("data") && (j.value("type", std::string()) == "base64" || j.contains("mimeType")))
            return kImageChars;
        for (const auto& [k, v] : j.items()) {
            // an openai message's chain of thought: kept in the history, never
            // sent (OpenAIClient's forRequest)
            if (k == "reasoning_content" || k == "reasoning") continue;
            n += k.size() + chars_of(v);
        }
    } else if (j.is_array()) {
        for (const auto& v : j) n += chars_of(v);
    } else {
        n += 4;
    }
    return n;
}

std::string clip(const std::string& s, std::size_t n) {
    if (s.size() <= n) return s;
    std::size_t at = n;
    while (at > 0 && (static_cast<unsigned char>(s[at]) & 0xC0) == 0x80) --at;
    return s.substr(0, at) + "... (" + std::to_string(s.size()) + " characters in all)";
}

std::string text_of(const json& content) {
    if (content.is_string()) return content.get<std::string>();
    if (!content.is_array()) return content.is_null() ? std::string() : content.dump();
    std::string out;
    for (const json& b : content) {
        if (b.is_string()) out += b.get<std::string>();
        else if (b.is_object() && b.contains("text") && b["text"].is_string()) out += b["text"].get<std::string>();
        else if (b.is_object() && (b.contains("image_url") || b.value("type", std::string()) == "image"))
            out += "[an image]";
        if (!out.empty() && out.back() != '\n') out += "\n";
    }
    return out;
}

std::string args_text(const json& a) {
    return clip(a.is_string() ? a.get<std::string>() : a.dump(), kTranscriptArgs);
}

// A user message's text, or nullopt when it is not a request: not a user's,
// or tool results (with whatever text rides along), or no text at all.
std::optional<std::string> prompt_text(const json& m) {
    if (!m.is_object() || m.value("role", std::string()) != "user") return std::nullopt;
    if (m.contains("content") && m["content"].is_string()) return m["content"].get<std::string>();
    const json* blocks = m.contains("content") && m["content"].is_array() ? &m["content"]
                         : m.contains("parts") && m["parts"].is_array()   ? &m["parts"]
                                                                          : nullptr;
    if (!blocks) return std::nullopt;
    std::string text;
    for (const json& b : *blocks) {
        if (!b.is_object()) continue;
        if (b.value("type", std::string()) == "tool_result" || b.contains("functionResponse")) return std::nullopt;
        if (b.contains("text") && b["text"].is_string() && b.value("type", std::string("text")) == "text" &&
            !b.value("thought", false))
            text += (text.empty() ? "" : "\n") + b["text"].get<std::string>();
    }
    if (text.empty()) return std::nullopt;
    return text;
}

void split_into(const std::string& s, std::vector<std::string>& out) {
    const std::string next = kNextMark;
    std::size_t from = 0;
    for (;;) {
        const std::size_t at = s.find(next, from);
        std::string one = s.substr(from, at == std::string::npos ? std::string::npos : at - from);
        if (one.find_first_not_of(" \t\r\n") != std::string::npos) out.push_back(std::move(one));
        if (at == std::string::npos) return;
        from = at + next.size();
    }
}

} // namespace

bool is_context_overflow(const std::string& error) {
    std::string e = error;
    std::transform(e.begin(), e.end(), e.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    // a refusal of the request: Bad Request (400), Client error (413),
    // Unexpected HTTP status 400 (gemini)
    bool refused = false;
    for (const char* s : {"(400)", "(413)", "status 400", "status 413"})
        refused = refused || e.find(s) != std::string::npos;
    if (!refused) return false;
    for (const char* m : {"maximum context length", "context_length_exceeded", "context length", "context window",
                          "prompt is too long", "input token count", "too many input tokens",
                          "maximum number of tokens", "exceeds the context", "context size",
                          "exceed_context_size"})
        if (e.find(m) != std::string::npos) return true;
    return false;
}

std::string first_user_text(const json& history) {
    if (!history.is_array()) return {};
    for (const json& m : history) {
        if (!m.is_object() || m.value("role", std::string()) != "user") continue;
        if (m.contains("content") && m["content"].is_string()) return m["content"].get<std::string>();
        std::string text;
        const json* blocks = m.contains("content") && m["content"].is_array() ? &m["content"]
                             : m.contains("parts") && m["parts"].is_array()   ? &m["parts"]
                                                                              : nullptr;
        if (!blocks) continue;
        for (const json& b : *blocks)
            if (b.is_object() && b.contains("text") && b["text"].is_string() &&
                b.value("type", std::string("text")) == "text")
                text += (text.empty() ? "" : "\n") + b["text"].get<std::string>();
        if (!text.empty()) return text;
    }
    return {};
}

std::string compact_transcript(const json& history) {
    std::string out;
    if (!history.is_array()) return out;
    auto said = [&](const std::string& who, const std::string& what) {
        if (what.find_first_not_of(" \t\r\n") == std::string::npos) return;
        out += "### " + who + "\n" + what + (what.back() == '\n' ? "" : "\n") + "\n";
    };
    for (const json& m : history) {
        if (!m.is_object()) continue;
        const std::string role = m.value("role", std::string());
        // OpenAI: a tool's result is a message of its own
        if (role == "tool") {
            said("tool result", text_of(m.value("content", json())));
            continue;
        }
        const std::string who = role == "model" ? "assistant" : role;
        if (m.contains("tool_calls") && m["tool_calls"].is_array()) { // OpenAI's calls
            std::string calls = text_of(m.value("content", json()));
            for (const json& c : m["tool_calls"])
                if (c.contains("function"))
                    calls += "[calls " + c["function"].value("name", std::string()) + " with " +
                             args_text(c["function"].value("arguments", json::object())) + "]\n";
            said(who, calls);
            continue;
        }
        const json* blocks = m.contains("content") && m["content"].is_array() ? &m["content"]
                             : m.contains("parts") && m["parts"].is_array()   ? &m["parts"]
                                                                              : nullptr;
        if (!blocks) {
            said(who, text_of(m.value("content", json())));
            continue;
        }
        std::string text, results;
        for (const json& b : *blocks) {
            if (!b.is_object()) continue;
            const std::string type = b.value("type", std::string());
            if (type == "thinking" || b.value("thought", false)) continue; // its reasoning: not the work
            if (type == "tool_use")
                text += "[calls " + b.value("name", std::string()) + " with " + args_text(b.value("input", json())) +
                        "]\n";
            else if (type == "tool_result")
                results += text_of(b.value("content", json())) + "\n";
            else if (b.contains("functionCall"))
                text += "[calls " + b["functionCall"].value("name", std::string()) + " with " +
                        args_text(b["functionCall"].value("args", json::object())) + "]\n";
            else if (b.contains("functionResponse")) {
                const json r = b["functionResponse"].value("response", json::object());
                results += text_of(r.contains("content") ? r["content"] : r) + "\n";
            } else if (b.contains("text") && b["text"].is_string())
                text += b["text"].get<std::string>() + "\n";
            else if (b.contains("inlineData") || type == "image")
                text += "[an image]\n";
        }
        said(who, text);
        said("tool result", results);
    }
    return out;
}

std::optional<std::vector<std::string>> prompts_of_seed(const std::string& message) {
    std::size_t at = message.find(kSeedMark);
    const bool old = at == std::string::npos;
    if (old) at = message.find(kOldSeedMark);
    if (at == std::string::npos) return std::nullopt;
    std::vector<std::string> out;
    split_into(message.substr(0, at), out);
    if (old) {
        // the turn's request, when it was another than the task
        const std::size_t turn = message.find(kOldTurnHead, at);
        if (turn != std::string::npos) {
            const std::size_t from = turn + std::string(kOldTurnHead).size();
            const std::size_t end = message.find(kSummaryHead, from);
            if (end != std::string::npos) out.push_back(message.substr(from, end - from));
        }
    }
    return out;
}

std::vector<std::string> user_prompts(const json& history) {
    std::vector<std::string> out;
    if (!history.is_array()) return out;
    for (const json& m : history) {
        std::optional<std::string> text = prompt_text(m);
        if (!text) continue;
        if (auto seeded = prompts_of_seed(*text)) {
            for (auto& p : *seeded) out.push_back(std::move(p));
            continue;
        }
        if (text->rfind(kOldSummaryPrefix, 0) == 0) continue;
        if (text->find_first_not_of(" \t\r\n") != std::string::npos) out.push_back(std::move(*text));
    }
    return out;
}

std::string compact_seed(const std::vector<std::string>& prompts, const std::string& summary,
                         const std::string& state, bool command) {
    // each cut to its limit, then the first and as many of the latest as fit
    std::vector<std::string> cut;
    for (const std::string& p : prompts)
        cut.push_back(p.size() <= kSeedPromptChars + 64 ? p : clip(p, kSeedPromptChars));
    std::size_t keep_from = cut.size(); // the latest kept from here on
    std::size_t total = cut.empty() ? 0 : cut.front().size();
    while (keep_from > 1 && total + cut[keep_from - 1].size() <= kSeedPromptsChars) {
        --keep_from;
        total += cut[keep_from].size();
    }
    if (keep_from == cut.size() && cut.size() > 1) keep_from = cut.size() - 1; // the latest, whatever its size
    std::string s;
    for (std::size_t i = 0; i < cut.size(); ++i) {
        if (i != 0 && i < keep_from) continue;
        if (!s.empty()) s += kNextMark;
        s += cut[i];
    }
    const std::size_t left_out = cut.size() > 1 ? keep_from - 1 : 0;
    s += kSeedMark;
    s += command ? "." : " when it outgrew the model's context window.";
    if (cut.size() > 1)
        s += " Above are the user's requests, word for word and in the order given: the last is the most "
             "recent, and the earlier ones say what it refers to.";
    else if (cut.size() == 1)
        s += " Above is the user's request, word for word.";
    if (left_out)
        s += " " + std::to_string(left_out) + (left_out == 1 ? " request" : " requests") +
             " between the first and the ones after it were left out for room; the summary covers them.";
    s += " What was done so far is summarized below: go on from where the work stands. What tools showed "
         "before is not in this conversation any more; read again what you need.)";
    s += kSummaryHead + summary;
    if (!state.empty()) s += "\n\n## The state of the work now\n\n" + state;
    return s;
}

std::size_t history_chars(const json& history) { return chars_of(history); }

} // namespace tapto

int AiBackend::outputLimit(const AiConfig& cfg) const {
    return m_requestOutputLimit > 0 ? m_requestOutputLimit : cfg.maxOutputTokens();
}

const AiConfig& AiBackend::streamConfig(const AiConfig& cfg) const { return m_quiet ? *m_quiet : cfg; }

void AiBackend::fitWindow(const AiConfig& cfg, std::size_t tools_chars, const CancellationToken* cancel,
                          bool again) {
    m_requestOutputLimit = 0;
    m_compactStopped = false;
    if (!again) {
        // a new request: whether the one before it was compacted
        m_compactedPrev = m_compactedThis;
        m_compactedThis = false;
    }
    if (!cfg.compactInTurn() || m_compacting) return;
    const std::size_t window = cfg.contextWindow() > 0 ? static_cast<std::size_t>(cfg.contextWindow()) : 0;
    // what the next request holds: the last one's input as the provider
    // counted it and, at about four characters a token, what came since; with
    // no count, the whole of it so, its tools' definitions too
    auto estimate = [&](std::size_t chars) {
        if (m_lastInputTokens > 0 && m_sentChars > 0 && chars >= m_sentChars)
            return m_lastInputTokens + (chars - m_sentChars) / 4;
        return (chars + getSystemPrompt().size() + tools_chars) / 4;
    };
    std::size_t chars = tapto::history_chars(getHistory());
    if (window) {
        const std::size_t reply = static_cast<std::size_t>(std::max(cfg.maxOutputTokens(), 0));
        std::size_t input = estimate(chars);
        if (input + reply > window &&
            compactTurn(cfg,
                        "the next request (about " + std::to_string(input) + " tokens and a reply of " +
                            std::to_string(reply) + ") would not fit the context window of " + std::to_string(window),
                        cancel)) {
            chars = tapto::history_chars(getHistory());
            input = estimate(chars);
        }
        if (input + reply > window && input + tapto::kMinReplyTokens <= window) {
            m_requestOutputLimit = static_cast<int>(window - input);
            mclog("[compact] reply limit cut to " + std::to_string(m_requestOutputLimit) +
                  " tokens to fit the context window\n");
        }
    }
    m_sentChars = chars;
}

bool AiBackend::compactTurn(const AiConfig& cfg, const std::string& why, const CancellationToken* cancel) {
    m_compactStopped = false;
    if (!cfg.compactInTurn() || m_compacting) return false;
    if (cancel && cancel->check()) {
        m_compactStopped = true;
        return false;
    }
    // once for a request, and not for two in a row: it would only go round
    if (m_compactedThis || m_compactedPrev)
        throw std::runtime_error("The conversation outgrew the model's context window again right after it was "
                                 "compacted (" + why + "); the turn stops here instead of compacting it again.");
    std::string error;
    if (!summarizeAndBegin(cfg, why, std::string(), false, cancel, error)) return false;
    m_compactedThis = true;
    return true;
}

std::string AiBackend::compactNow(const AiConfig& cfg, const std::string& focus, const CancellationToken* cancel) {
    if (m_compacting) return "a compaction is already under way";
    std::string error;
    summarizeAndBegin(cfg, "/compact", focus, true, cancel, error);
    return error;
}

bool AiBackend::summarizeAndBegin(const AiConfig& cfg, const std::string& why, const std::string& focus,
                                  bool command, const CancellationToken* cancel, std::string& error) {
    const json before = getHistory();
    if (!before.is_array() || before.empty()) {
        error = "the conversation is empty";
        return false;
    }
    const std::size_t tokens_before = m_lastInputTokens;
    const std::size_t sent_before = m_sentChars;

    // the summary, quietly: a program showing replies as they stream does
    // not show this one (CompactCallback tells it a compaction happened)
    AiConfig quiet = cfg;
    quiet.setStreamCallback({});
    m_quiet = &quiet;
    m_compacting = true;
    std::string summary;
    try {
        std::string prompt = "The conversation so far:\n\n" +
                             tapto::compact_transcript(buildTrimmedHistoryForSummary()) + "\n---\n\n" +
                             tapto::kCompactPrompt;
        if (focus.find_first_not_of(" \t\r\n") != std::string::npos)
            prompt += " The user asked for this compaction and wants the summary to keep in mind: " + focus;
        // its reply within what the window leaves, when it is known
        int reply = tapto::kCompactReplyTokens;
        if (cfg.contextWindow() > 0) {
            const long long left = static_cast<long long>(cfg.contextWindow()) -
                                   static_cast<long long>((prompt.size() + getSystemPrompt().size()) / 4);
            reply = static_cast<int>(std::max<long long>(tapto::kMinReplyTokens, std::min<long long>(reply, left)));
        }
        summary = requestOnce(prompt, reply, cancel);
    } catch (const std::exception& e) {
        mclog(std::string("[compact] the summary failed: ") + e.what() + "\n");
        error = e.what();
        summary.clear();
    }
    m_compacting = false;
    m_quiet = nullptr;
    const bool stopped = cancel && cancel->check();
    m_compactStopped = stopped;
    if (stopped || summary.find_first_not_of(" \t\r\n") == std::string::npos) {
        // the conversation as it was, its accounting too (the summary's
        // request had its own)
        m_lastInputTokens = tokens_before;
        m_sentChars = sent_before;
        if (stopped) error = "stopped";
        else if (error.empty()) error = "no summary came back";
        mclog(std::string("[compact] ") + error + "; the conversation is kept as it was (" + why + ")\n");
        return false;
    }
    mclog("[compact] summary (" + std::to_string(summary.size()) + " characters):\n" + summary +
          "\n[compact] --- end of summary ---\n");
    tapto::CompactInfo info;
    info.why = why;
    info.tokens_before = tokens_before ? tokens_before : tapto::history_chars(before) / 4;
    info.summary_chars = summary.size();
    info.command = command;
    std::string state;
    if (cfg.compactCallback()) {
        try {
            state = cfg.compactCallback()(info);
        } catch (const std::exception& e) {
            mclog(std::string("[compact] the program's state of the work failed: ") + e.what() + "\n");
        }
    }
    beginWith(tapto::compact_seed(tapto::user_prompts(before), summary, state, command));
    mclog("[compact] " + why + ": the conversation (about " + std::to_string(info.tokens_before) +
          " tokens) starts again from a " + std::to_string(summary.size()) + "-character summary\n");
    return true;
}
