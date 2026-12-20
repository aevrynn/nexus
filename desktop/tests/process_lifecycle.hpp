#pragma once

auto test_process_lifecycle(std::filesystem::path const& executable) -> void {
    using namespace std::chrono_literals;
    auto truncated = desktop::os::run_capture_stdout_bounded(
        {"/bin/sh", "-c", "printf 12345678; printf hidden >&2; exit 7"}, 4, 2s, "timeout");
    expect(truncated.launched && truncated.output == "1234" && truncated.exit_code == 7,
           "capture must preserve exit status and enforce the stdout cap");

    auto combined = desktop::os::run_execv_capture_combined(
        {"/bin/sh", "-c", "printf stdout; printf stderr >&2; exit 11"});
    expect(combined.launched && combined.exit_code == 11 && combined.output == "stdoutstderr",
           "interactive commands must retain combined output and exit code");

    auto const before = std::chrono::steady_clock::now();
    auto early_eof = desktop::os::run_capture_stdout_bounded(
        {executable.string(), "--close-stdout"}, 16, 100ms, "early EOF timeout");
    auto const elapsed = std::chrono::steady_clock::now() - before;
    expect(!early_eof.launched && early_eof.output == "early EOF timeout" &&
           elapsed >= 100ms && elapsed < 3s, "EOF must not disable the exit deadline");

    auto dir = make_temp_dir(std::format("lifecycle-{}", ::getpid()));
    auto config = dir / "config.kdl";
    std::ofstream(config) << "fail";
    desktop::CoreSupervisor supervisor(executable);
    expect(!supervisor.start(config) && supervisor.last_error().contains("startup-error"),
           "early exit must be reaped and reported");
    std::ofstream(config) << "run";
    expect(supervisor.start(config) && supervisor.running(), "core survives startup check");
    supervisor.stop();
    expect(!supervisor.running(), "core stopped");
    int status = 0;
    expect(::waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD, "no live or zombie child remains");
    std::filesystem::remove_all(dir);
}
