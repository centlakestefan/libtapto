// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Centlake Software AB

#pragma once

// Compaction inside a turn (AiConfig::setCompactInTurn). A program whose
// agents run long tool loops on their own (a server's) cannot type /compact
// between two requests: the loop is inside chat(). With it on, chat()
// compacts the conversation itself, as /compact does, when the next request
// would not fit the model's context window (AiConfig::contextWindow), or when
// the provider refused one as too long. The conversation then starts again
// from the user's requests, every one word for word and in the order given
// (a later one often only makes sense beside an earlier one: "do this
// change", then "you have the access you need"), a summary of the work so far
// and the state of the work now (the program's, from AiConfig::compactCallback:
// a working tree's changed files and diff), and the turn goes on.
//
// At most once for a request, and not for two requests in a row: a
// conversation that outgrows the window again straight after a compaction
// would only compact again and again, so the turn fails instead.
//
// /compact (AiBackend::compactNow) compacts the same way, between turns.

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace tapto {

struct CompactInfo {
    std::string why;               // what made it compact
    std::size_t tokens_before = 0; // the conversation's estimated size then
    std::size_t summary_chars = 0;
    bool command = false;          // /compact, between turns: no turn goes on
};

// Told after a turn's conversation was summarized, before it starts again.
// Returns what the new conversation is told of the work's state now (e.g. a
// working tree's changed files and its diff), or "" for nothing.
using CompactCallback = std::function<std::string(const CompactInfo&)>;

// The reply limit of the summarizing request, whatever the configured one.
constexpr int kCompactReplyTokens = 8000;

// The request that asks for the summary, after the conversation's transcript.
extern const char* const kCompactPrompt;

// Whether a provider's error says the request was over the model's context
// length: a 400 or 413 whose text says so (vLLM's "maximum context length",
// OpenAI's context_length_exceeded, Anthropic's "prompt is too long",
// Gemini's input token count, ...).
bool is_context_overflow(const std::string& error);

// The first user message's text in a history of any dialect (a string
// content, Claude's text blocks, Gemini's text parts); a turn of tool results
// only is skipped. "" when there is none.
std::string first_user_text(const nlohmann::json& history);

// A history of any dialect as plain text, for the summarizer to read: who
// said what, the tools called with their arguments, and their results. A
// summary asked for this way is one user message, whatever the dialect: no
// tool blocks without tools, no two user turns in a row.
std::string compact_transcript(const nlohmann::json& history);

// The user's requests in a history of any dialect, in order: each user
// message's text. A turn of tool results is not one; a compaction's message
// gives the requests it was started from (prompts_of_seed); an older
// /compact's summary gives none.
std::vector<std::string> user_prompts(const nlohmann::json& history);

// The conversation a compaction starts again from, as one user message:
// `prompts` word for word (one too long cut, and the ones after the first
// left out from the oldest when they are too many together), then `summary`
// and `state`. `command`: /compact's, not a window's.
std::string compact_seed(const std::vector<std::string>& prompts, const std::string& summary,
                         const std::string& state, bool command = false);

// The requests a compaction's message was started from, in order (also one
// in the shape before them: the task, then the turn's request); nullopt for
// a message that is not one.
std::optional<std::vector<std::string>> prompts_of_seed(const std::string& message);

// A history's size in characters as a model would read it: its text, with
// each image (a base64 payload) counted as a fixed size, not its bytes.
std::size_t history_chars(const nlohmann::json& history);

} // namespace tapto
