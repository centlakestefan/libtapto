// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Centlake Software AB

#pragma once

#include <any>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "cancel.h"
#include "tool_registry.h"

// Minimal run context handed to an AI backend during a chat: the tools the
// model may call, plus a small typed key/value bag shared with the tools so a
// tool can stash state for later turns.
//
class Context {
public:
    std::vector<ToolSpec> tools;

    // Optional cancellation token: when the user presses ESC the watcher thread
    // sets this flag, and the model's tool loop checks it to stop early.
    const CancellationToken* cancel = nullptr;

    // Optional answer to a call of a tool that is not in `tools`. A model
    // trained in other harnesses calls their tools' names -- OpenHands'
    // editor commands view, create and str_replace as tools of their own,
    // Qwen Code's read_file, pi's read -- and the program knows its own tools
    // well enough to run such a call as one of them. Returns the tool result,
    // or nullopt for the usual "Unknown tool" error listing the tools. An
    // exception is answered as a failing tool's would be.
    std::function<std::optional<std::string>(Context&, const std::string& name, const nlohmann::json& input)>
        unknown_tool;

    bool has(const std::string& key) const { return m_store.count(key) > 0; }
    void remove(const std::string& key) { m_store.erase(key); }

    template <class T>
    void set(const std::string& key, T value) {
        m_store[key] = std::any(std::move(value));
    }

    template <class T>
    T get(const std::string& key) const {
        auto it = m_store.find(key);
        if (it == m_store.end()) {
            throw std::runtime_error("Context: missing key '" + key + "'");
        }
        return std::any_cast<T>(it->second);
    }

private:
    std::map<std::string, std::any> m_store;
};

namespace tapto {

// What a provider's loop answers a call of a tool not in its registry: the
// context's unknown_tool if it takes the call, else formatUnknownToolError.
template <class Registry>
std::string answerUnknownTool(Context& context, const std::string& tool_name, const nlohmann::json& input,
                              const Registry& registry) {
    if (context.unknown_tool) {
        std::optional<std::string> answer;
        try {
            answer = context.unknown_tool(context, tool_name, input);
        }
        catch (const ConnectionLost&) {
            throw;
        }
        catch (const std::exception& e) {
            return "ERROR: Tool execution failed: " + std::string(e.what());
        }
        if (answer) return *answer;
    }
    return formatUnknownToolError(tool_name, registry);
}

} // namespace tapto
