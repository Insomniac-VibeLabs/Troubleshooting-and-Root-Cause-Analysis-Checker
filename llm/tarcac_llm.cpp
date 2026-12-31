// Copyright (c) 2026 Stephan Busch and Insomniac-VibeLabs
// SPDX-License-Identifier: MIT

// Minimal C interface to llama.cpp's server_context chat engine with no open network socket.

#include "arg.h"
#include "common.h"
#include "ggml-backend.h"
#include "llama.h"
#include "server-context.h"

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
    std::thread loop;
};

struct runner_state {
    std::unique_ptr<engine> current;
    std::string reply;
    std::mutex guard;
};

runner_state & state() {
    static runner_state instance;
    return instance;
}

const char * store_reply(std::string text) {
    state().reply = std::move(text);
    return state().reply.c_str();
}

} // namespace

TARCAC_API int tarcac_llm_init(const char * backend_dir, int /*use_gpu*/) {
    std::lock_guard<std::mutex> lock(state().guard);
    if (backend_dir != nullptr && backend_dir[0] != '\0') {
        ggml_backend_load_all_from_path(backend_dir);
    } else {
        ggml_backend_load_all();
    }
    llama_backend_init();
    return 0;
}

TARCAC_API const char * tarcac_llm_load(int argc, char ** argv) {
    std::lock_guard<std::mutex> lock(state().guard);
    auto next = std::make_unique<engine>();
    if (!common_params_parse(argc, argv, next->params, LLAMA_EXAMPLE_SERVER)) {
        return store_reply(R"({"error":"Invalid llama.cpp options."})");
    }
    if (!next->context.load_model(next->params)) {
        return store_reply(R"({"error":"Could not load GGUF model file."})");
    }
    next->loop = std::thread([ptr = next.get()]() { ptr->context.start_loop(); });
    state().current = std::move(next);
    return store_reply(R"({"status":"loaded"})");
}

TARCAC_API const char * tarcac_llm_complete(const char * request_json) {
    std::lock_guard<std::mutex> lock(state().guard);
    if (!state().current || request_json == nullptr) {
        return store_reply(R"({"error":"No model is currently loaded."})");
    }
    server_http_req req;
    req.body = request_json;
    req.path = "/v1/chat/completions";
    auto res = state().current->routes.post_chat_completions(req);
    if (!res) {
        return store_reply(R"({"error":"Model returned an empty response."})");
    }
    return store_reply(res->data);
}
