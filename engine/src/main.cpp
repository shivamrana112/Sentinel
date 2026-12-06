// main.cpp — line-oriented JSON protocol over stdin/stdout.
//
//   request : {"id": 7, "cmd": "investigate", "args": {"source": "WS-FIN-01"}}
//   response: {"id": 7, "ok": true, "result": {...}, "micros": 812}
//   error   : {"id": 7, "ok": false, "error": "no device matches 'X'"}
//
// The Node bridge (server/) keeps one engine process alive and forwards HTTP
// requests to it, so all state lives here in C++.
//
//   sentinel_engine            protocol mode
//   sentinel_engine --demo     print a short Scenario A walkthrough and exit
#include "sentinel/engine.hpp"

#include <chrono>
#include <cstdio>
#include <iostream>
#include <string>

using namespace sentinel;

static int demo() {
    Engine e;
    Json inv = e.investigate(Json::object());
    std::printf("SENTINEL demo - scenario A (simulated compromise of WS-FIN-01)\n\n");
    for (const auto& line : inv.get("narrative").items()) std::printf("  - %s\n", line.asString().c_str());
    std::printf("\nInvestigation queue (min-heap extract order):\n");
    for (const auto& q : inv.get("queue").items())
        std::printf("  %2d. %-16s risk %5.1f  %s\n", q.integer("rank"), q.str("id").c_str(), q.get("risk").num("score"),
                    q.get("risk").str("action").c_str());
    return 0;
}

int main(int argc, char** argv) {
    if (argc > 1 && std::string(argv[1]) == "--demo") return demo();

    std::ios::sync_with_stdio(false);
    Engine engine;
    std::string line;
    std::cout << "{\"ready\":true,\"engine\":\"sentinel\",\"version\":\"1.0.0\"}\n" << std::flush;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        Json reply = Json::object();
        auto t0 = std::chrono::steady_clock::now();
        try {
            Json req = Json::parse(line);
            reply["id"] = req.get("id");
            std::string cmd = req.str("cmd");
            if (cmd == "quit") break;
            reply["result"] = engine.handle(cmd, req.get("args"));
            reply["ok"] = true;
        } catch (const std::exception& ex) {
            reply["ok"] = false;
            reply["error"] = ex.what();
        }
        reply["micros"] = static_cast<long long>(
            std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count());
        std::cout << reply.dump() << '\n' << std::flush;
    }
    return 0;
}
