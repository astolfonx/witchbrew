#include "console.hpp"
#include "nro.hpp"
#include "runtime.hpp"
#include "window.hpp"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

int main(int argc, char** argv) {
    cauldron::Console console;
    std::string nro_path;
    bool headless = false;
    bool run_guest = false;
    bool trace_svc = false;
    uint64_t max_steps = 100000;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--headless") {
            headless = true;
        } else if (arg == "--run") {
            run_guest = true;
        } else if (arg == "--trace-svc") {
            trace_svc = true;
        } else if (arg == "--steps" && i + 1 < argc) {
            max_steps = std::stoull(argv[++i]);
        } else if (nro_path.empty()) {
            nro_path = arg;
        } else {
            console.error("unexpected argument: " + arg);
            return 2;
        }
    }

    if (nro_path.empty()) {
        std::cout << "cauldron 0.6.10\n";
        std::cout << "usage: cauldron <witchbrew.nro> [--headless] [--run] [--trace-svc] [--steps N]\n";
        return 2;
    }

    console.info("starting Witchbrew-only Switch runtime (cauldron v0.6.10: MRS fix + NEON/FP + HIPC sm:/NVDRV)");

    cauldron::NroImage nro;
    std::string err;
    if (!cauldron::load_nro(nro_path, nro, err)) {
        console.error(err);
        return 1;
    }
    cauldron::print_nro_info(nro);

    if (run_guest) {
        cauldron::Runtime runtime(console);
        runtime.set_trace_svc(trace_svc);
        if (!runtime.load(nro, err)) {
            console.error(err);
            return 1;
        }
        const cauldron::CpuRunResult res = runtime.run(max_steps);
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "execution stopped: steps=%llu pc=0x%llx fault=0x%llx opcode=0x%08x (%s)",
                      static_cast<unsigned long long>(res.steps),
                      static_cast<unsigned long long>(runtime.cpu().state().pc),
                      static_cast<unsigned long long>(res.fault_addr),
                      res.opcode,
                      res.message.c_str());
        if (res.reason == cauldron::CpuStopReason::Exited) {
            console.info(buf);
        } else {
            console.warn(buf);
        }
    }

    if (headless) {
        console.info("headless mode: graphics window disabled");
        return 0;
    }

    cauldron::Window win(1280, 720);
    if (!win.open("Cauldron — Witchbrew", err)) {
        console.warn(err);
        console.info("continuing in terminal-only mode");
        return 0;
    }

    console.info("graphics window opened (1280x720); press Esc or close window to exit");
    std::vector<uint32_t> frame(1280 * 720, 0xFF1E1428u);
    while (!win.poll_quit()) {
        win.present(frame.data(), 1280);
        std::this_thread::sleep_for(std::chrono::milliseconds(16));
    }
    return 0;
}
