// Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
// SPDX-License-Identifier: MIT

// Minimal C interface to llama.cpp's server_context chat engine with no open network socket.

#include "arg.h"
#include "common.h"
#include "ggml-backend.h"
#include "llama.h"
#include "server-context.h"

#include <atomic>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

#if defined(_WIN32)
#define TARCAC_API extern "C" __declspec(dllexport)
#else
#define TARCAC_API extern "C" __attribute__((visibility("default")))
#endif

namespace {

struct engine {
    common_params params;
    server_context context;
    server_routes routes{params, context};
    std::jthread loop;

    ~engine() {
        context.terminate();
    }
};

class error_buffer {
  public:
    void append(const char * text) {
        if (text == nullptr) {
            return;
        }
        std::scoped_lock lock(guard);
        if (lines.size() < 4000) {
            lines += text;
        }
    }

    std::string take() {
        std::scoped_lock lock(guard);
        return std::exchange(lines, {});
    }

  private:
    std::mutex guard;
    std::string lines;
};

struct runner_state {
    std::unique_ptr<engine> current;
    std::string reply;
    error_buffer errors;
    std::atomic<bool> stopping{false};
    std::mutex guard;
};

runner_state & state() {
    static runner_state instance;
    return instance;
}

void capture_log(ggml_log_level level, const char * text, void * /*unused*/) { // NOSONAR: C callback ABI requires void*
    static ggml_log_level last = GGML_LOG_LEVEL_NONE;
    if (level != GGML_LOG_LEVEL_CONT) {
        last = level;
    }
    if (last == GGML_LOG_LEVEL_ERROR) {
        state().errors.append(text);
    }
    if (last >= GGML_LOG_LEVEL_WARN && text != nullptr) {
        std::cerr << text;
    }
}

const char * store_reply(std::string text) {
    state().reply = std::move(text);
    return state().reply.c_str();
}

const char * json_error(const std::string & message) {
    const auto detail = state().errors.take();
    std::string full = detail.empty() ? message : (message + ": " + detail);
    json payload = {{"error", full}};
    return store_reply(payload.dump());
}

} // namespace

TARCAC_API int tarcac_llm_init(const char * backend_dir, int /*use_gpu*/) {
    std::scoped_lock lock(state().guard);
    common_init();
    llama_log_set(capture_log, nullptr);
    if (backend_dir != nullptr && backend_dir[0] != '\0') {
        ggml_backend_load_all_from_path(backend_dir);
    } else {
        ggml_backend_load_all();
    }
    llama_backend_init();
    return 0;
}

TARCAC_API const char * tarcac_llm_load(int argc, char ** argv) {
    std::scoped_lock lock(state().guard);
    state().errors.take();
    try {
        state().current.reset();
        auto next = std::make_unique<engine>();
        if (!common_params_parse(argc, argv, next->params, LLAMA_EXAMPLE_SERVER)) {
            return json_error("Invalid llama.cpp options");
        }
        if (!next->context.load_model(next->params)) {
            return json_error("Could not load GGUF model file");
        }
        next->routes.update_meta(next->context);
        next->loop = std::jthread([ptr = next.get()]() { ptr->context.start_loop(); });
        state().current = std::move(next);
        return store_reply(R"({"status":"loaded"})");
    } catch (const std::exception & err) {
        return json_error(err.what());
    }
}

TARCAC_API const char * tarcac_llm_complete(const char * request_json) {
    std::scoped_lock lock(state().guard);
    if (!state().current || request_json == nullptr) {
        return json_error("No model is currently loaded");
    }
    state().errors.take();
    state().stopping = false;
    try {
        const std::function<bool()> should_stop = []() { return state().stopping.load(); };
        const server_http_req req{{}, {}, "/v1/chat/completions", "", request_json, {}, should_stop};
        auto res = state().current->routes.post_chat_completions(req);
        if (!res) {
            return json_error("Model returned an empty response");
        }
        std::string out;
        if (!res->is_stream()) {
            out = res->data;
        } else {
            std::string chunk;
            while (res->next(chunk) && !state().stopping.load()) {
                out += chunk;
                chunk.clear();
            }
        }
        res->on_complete();
        return store_reply(std::move(out));
    } catch (const std::exception & err) {
        return json_error(err.what());
    }
}
