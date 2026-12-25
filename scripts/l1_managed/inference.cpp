// Local, disposable inference process. Receives only a bounded prompt on stdin.
// No file tools, model credentials, network client or operator capabilities.
#include "llama.h"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

static const char grammar[] = R"GBNF(root ::= "{" "\"op\":" (read | edit | "\"test\"" | "\"stop\"" | finish) "}"
read ::= "\"read\",\"key\":" string
edit ::= "\"edit\",\"key\":" string ",\"version\":" number ",\"text\":" string
files ::= "{" "\"op\":" (read | edit | create | delete | rename | batch | "\"test\"" | "\"stop\"" | finish) "}"
create ::= "\"create\",\"key\":" string ",\"version\":" number ",\"text\":" string
delete ::= "\"delete\",\"key\":" string ",\"version\":" number
rename ::= "\"rename\",\"key\":" string ",\"version\":" number ",\"to\":" string ",\"targetVersion\":" number
batch ::= "\"batch\",\"changes\":[" change ("," change)* "]"
change ::= "{" "\"op\":" (edit | create | delete | rename) "}"
finish ::= "\"finish\",\"text\":" string
number ::= "0" | [1-9] [0-9]*
string ::= "\"" ([^"\\\x00-\x1f] | "\\" (["\\/bfnrt] | "u" [0-9a-fA-F]{4}))* "\""
)GBNF";

static void log_message(ggml_log_level level, const char *text, void *) {
    if (level == GGML_LOG_LEVEL_ERROR) std::fputs(text, stderr);
}

int main(int argc, char **argv) {
    bool files = argc == 3 && std::string(argv[2]) == "--file-operations";
    if (argc != 2 && !files) return 2;
    llama_log_set(log_message, nullptr);
    llama_backend_init();
    llama_model_params model_params = llama_model_default_params();
    ggml_backend_dev_t cpu_only[] = {nullptr};
    model_params.devices = cpu_only;
    model_params.n_gpu_layers = 0;
    llama_model *model = llama_model_load_from_file(argv[1], model_params);
    if (!model) return 3;
    const auto *vocab = llama_model_get_vocab(model);
    auto params = llama_context_default_params();
    params.n_ctx = 4096;
    params.n_batch = 512;
    params.n_ubatch = 512;
    params.n_threads = 4;
    params.n_threads_batch = 4;
    params.offload_kqv = false;
    params.op_offload = false;
    llama_context *ctx = llama_init_from_model(model, params);
    if (!ctx || !vocab) return 4;
    std::puts("ready");
    std::fflush(stdout);
    // Length-prefixed text avoids treating user content as a control line.
    for (unsigned round = 0; round < 64; ++round) {
        uint8_t bytes[4];
        size_t n = std::fread(bytes, 1, 4, stdin);
        if (!n && std::feof(stdin)) break;
        if (n != 4) return 5;
        uint32_t length = 0;
        for (auto c : bytes) length = (length << 8) | c;
        if (length == 0 || length > 65536) return 6;
        std::string prompt(length, '\0');
        if (std::fread(prompt.data(), 1, length, stdin) != length) return 7;
        std::vector<llama_token> ids(params.n_ctx);
        int count = llama_tokenize(vocab, prompt.data(), int(length), ids.data(),
                                   int(ids.size()), true, true);
        if (count < 1 || count > 3584) return 8;
        llama_memory_clear(llama_get_memory(ctx), true);
        for (int i = 0; i < count; i += 512) {
            auto batch = llama_batch_get_one(ids.data() + i, std::min(count - i, 512));
            if (llama_decode(ctx, batch) != 0) return 9;
        }
        auto *rule = llama_sampler_init_grammar(vocab, grammar, files ? "files" : "root");
        if (!rule) return 10;
        auto *sampler = llama_sampler_chain_init(llama_sampler_chain_default_params());
        llama_sampler_chain_add(sampler, rule);
        llama_sampler_chain_add(sampler, llama_sampler_init_greedy());
        std::string answer;
        bool complete = false;
        for (int i = 0; i < 512; ++i) {
            auto token = llama_sampler_sample(sampler, ctx, -1);
            if (llama_vocab_is_eog(vocab, token)) {
                complete = true;
                break;
            }
            char buf[4096];
            int len = llama_token_to_piece(vocab, token, buf, sizeof(buf), 0, false);
            if (len <= 0 || answer.size() + size_t(len) > 32768) return 11;
            answer.append(buf, size_t(len));
            if (llama_decode(ctx, llama_batch_get_one(&token, 1)) != 0) return 12;
        }
        llama_sampler_free(sampler);
        if (!complete || answer.empty() || answer.find_first_of("\r\n") != std::string::npos) return 13;
        if (std::fwrite(answer.data(), 1, answer.size(), stdout) != answer.size() ||
            std::putchar('\n') == EOF || std::fflush(stdout) != 0) return 14;
    }
    llama_free(ctx);
    llama_model_free(model);
    llama_backend_free();
    return 0;
}
