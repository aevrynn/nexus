module desktop.core_supervisor;

import std;
import platform.core_shutdown;
import desktop.os;
import desktop.tun_helper_protocol;

namespace desktop {
    namespace {
        auto run_core_capture(
            std::vector<std::string> const& args,
            std::string_view ok_fallback,
            std::string_view fail_fallback) -> ValidationResult {
            if (args.empty()) return {false, std::string(fail_fallback)};
            auto result = os::run_capture_bounded(args, 4096, std::chrono::seconds(5),
                "core check timed out", os::CaptureOutput::combined);
            if (!result.launched) return {false, std::move(result.output)};
            auto& output = result.output;
            while (!output.empty() && (output.back() == '\n' || output.back() == '\r')) output.pop_back();
            bool ok = result.exit_code == 0;
            return {ok, output.empty() ? std::string(ok ? ok_fallback : fail_fallback) : std::move(output)};
        }
    }

    CoreSupervisor::CoreSupervisor(std::filesystem::path binary)
        : binary_(std::move(binary)) {}

    CoreSupervisor::~CoreSupervisor() { stop(); }

    auto CoreSupervisor::last_error(this CoreSupervisor const& self) -> std::string {
        std::scoped_lock lk(self.state_mu_);
        return self.last_error_;
    }

    auto CoreSupervisor::elevated_session(this CoreSupervisor const& self) noexcept -> bool {
        std::scoped_lock lk(self.state_mu_);
        return self.child_.elevated_session;
    }

    auto CoreSupervisor::using_persistent_helper(this CoreSupervisor const& self) noexcept -> bool {
        std::scoped_lock lk(self.state_mu_);
        return self.persistent_helper_active_;
    }

    auto CoreSupervisor::last_start_cancelled(this CoreSupervisor const& self) noexcept -> bool {
        std::scoped_lock lk(self.state_mu_);
        return self.last_start_cancelled_;
    }

    auto CoreSupervisor::binary_path(this CoreSupervisor const& self) noexcept -> std::filesystem::path const& {
        return self.binary_;
    }

    auto CoreSupervisor::set_binary_path(this CoreSupervisor& self, std::filesystem::path binary) -> void {
        std::unique_lock lifecycle_lock(self.lifecycle_mu_);
        self.binary_ = std::move(binary);
    }

    auto CoreSupervisor::set_runtime_dirs(
        this CoreSupervisor& self, std::filesystem::path data_dir, std::filesystem::path log_dir) -> void {
        std::scoped_lock lk(self.state_mu_);
        self.data_dir_ = std::move(data_dir);
        self.log_dir_ = std::move(log_dir);
    }

    auto CoreSupervisor::running(this CoreSupervisor const& self) noexcept -> bool {
        bool check_helper = false;
        auto const now = std::chrono::steady_clock::now();
        {
            std::scoped_lock lk(self.state_mu_);
            if (self.stopping_) return false;
            if (self.persistent_helper_active_) {
                if ((now - self.helper_last_checked_) < std::chrono::milliseconds(750)) {
                    return self.helper_cached_running_;
                }
                check_helper = true;
            }
        }
        if (check_helper) {
            auto r = tun_helper_rpc(TunHelperCommand::status, 1500);
            std::scoped_lock lk(self.state_mu_);
            if (!self.persistent_helper_active_) return false;
            self.helper_last_checked_ = std::chrono::steady_clock::now();
            if (r.ok && r.running) {
                self.helper_cached_running_ = true;
                return true;
            }
            self.helper_cached_running_ = false;
            self.persistent_helper_active_ = false;
            if (!r.ok && !r.detail.empty()) self.last_error_ = r.detail;
            return false;
        }
        std::scoped_lock lk(self.state_mu_);
        if (self.stopping_) return false;
        return sup_os::poll_child_running(self.child_, self.startup_log_, self.last_error_);
    }

    auto current_process_id() noexcept -> std::uint64_t { return sup_os::query_self_pid(); }
    auto current_process_memory_bytes() noexcept -> std::uint64_t { return sup_os::query_self_memory_bytes(); }

    auto CoreSupervisor::memory_bytes(this CoreSupervisor const& self) noexcept -> std::uint64_t {
        try {
            std::scoped_lock lk(self.state_mu_);
            if (self.stopping_) return 0;
            return sup_os::child_memory_bytes(self.child_);
        } catch (...) {
            return 0;
        }
    }

    auto CoreSupervisor::start(this CoreSupervisor& self, std::filesystem::path const& config_path, CoreStartOptions opts) -> bool {
        std::unique_lock lifecycle_lock(self.lifecycle_mu_);
        if (self.running()) return true;

        auto set_error = [&](std::string msg, bool cancelled = false) {
            std::scoped_lock lk(self.state_mu_);
            self.last_error_ = std::move(msg);
            self.last_start_cancelled_ = cancelled;
        };
        {
            std::scoped_lock lk(self.state_mu_);
            self.last_start_cancelled_ = false;
        }
        if (opts.use_persistent_helper) {
            auto r = tun_helper_rpc(TunHelperCommand::start, 8000);
            if (!r.ok) {
                set_error(r.detail.empty() ? "TUN service start failed" : r.detail);
                return false;
            }
            std::scoped_lock lk(self.state_mu_);
            self.persistent_helper_active_ = true;
            self.helper_cached_running_ = true;
            self.helper_last_checked_ = std::chrono::steady_clock::now();
            self.child_.elevated_session = false;
            self.stopping_ = false;
            self.last_error_.clear();
            return true;
        }

        std::error_code file_ec;
        if (!std::filesystem::is_regular_file(self.binary_, file_ec)) {
            set_error("未找到服务组件");
            return false;
        }
        if (!std::filesystem::is_regular_file(config_path, file_ec)) {
            set_error("运行配置尚未就绪");
            return false;
        }

        std::filesystem::path workdir = !opts.data_dir.empty() ? opts.data_dir : [&] {
            std::scoped_lock lk(self.state_mu_);
            return !self.data_dir_.empty() ? self.data_dir_ : config_path.parent_path();
        }();
        std::filesystem::path log_dir = !opts.log_dir.empty() ? opts.log_dir : [&] {
            std::scoped_lock lk(self.state_mu_);
            return self.log_dir_;
        }();
        std::error_code dir_ec;
        bool has_dir = !workdir.empty() && std::filesystem::is_directory(workdir, dir_ec);
        std::filesystem::path log_path;
        if (!log_dir.empty()) {
            std::filesystem::create_directories(log_dir, dir_ec);
            log_path = log_dir / "core-run.log";
        } else if (has_dir) {
            log_path = workdir / ".core-run.log";
        } else {
            std::error_code tmp_ec;
            auto tmp = std::filesystem::temp_directory_path(tmp_ec);
            if (tmp_ec || tmp.empty()) tmp = os::default_temp_fallback_dir();
            log_path = tmp / "nexus-core-run.log";
        }

        auto res = sup_os::launch_child(self.binary_, config_path, workdir, has_dir, log_path, opts.elevate_session);
        if (!res.ok) {
            set_error(std::move(res.error), res.cancelled);
            return false;
        }
        {
            std::scoped_lock lk(self.state_mu_);
            self.child_ = std::move(res.handle);
            self.stopping_ = false;
            self.startup_log_ = std::move(log_path);
            self.last_error_.clear();
        }
        return true;
    }

    auto CoreSupervisor::stop(this CoreSupervisor& self) -> void {
        std::unique_lock lifecycle_lock(self.lifecycle_mu_);
        bool stop_helper = false;
        {
            std::scoped_lock lk(self.state_mu_);
            if (self.persistent_helper_active_) {
                stop_helper = true;
                self.stopping_ = true;
            }
        }
        if (stop_helper) {
            auto r = tun_helper_rpc(TunHelperCommand::stop, platform::core_shutdown::helper_timeout_ms);
            std::scoped_lock lk(self.state_mu_);
            self.persistent_helper_active_ = false;
            self.helper_cached_running_ = false;
            self.stopping_ = false;
            if (!r.ok && !r.detail.empty()) self.last_error_ = std::move(r.detail);
            return;
        }

        sup_os::ChildHandle snapshot{};
        {
            std::scoped_lock lk(self.state_mu_);
            if (!sup_os::has_live_child(self.child_)) return;
            snapshot = self.child_;
            self.stopping_ = true;
        }
        auto stop_err = sup_os::stop_child(snapshot);
        {
            std::scoped_lock lk(self.state_mu_);
            self.child_ = {};
            self.stopping_ = false;
            if (!stop_err.empty()) self.last_error_ = std::move(stop_err);
        }
    }

    auto CoreSupervisor::validate_config(
        this CoreSupervisor const& self,
        std::filesystem::path const& config_path) -> ValidationResult {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(self.binary_, ec)) {
            return {false, "未找到服务组件"};
        }
        auto workdir = config_path.parent_path();
        bool has_dir = !workdir.empty() && std::filesystem::is_directory(workdir, ec);
        std::vector<std::string> args{os::path_to_utf8(self.binary_)};
        if (has_dir) {
            args.push_back("-D");
            args.push_back(os::path_to_utf8(workdir));
        }
        args.push_back("check");
        args.push_back("--config");
        args.push_back(os::path_to_utf8(config_path));
        return run_core_capture(args, "配置校验通过", "配置校验失败");
    }

    auto CoreSupervisor::explain_rule(
        this CoreSupervisor const& self,
        std::filesystem::path const& config_path,
        std::string_view inbound,
        std::string_view network,
        std::string_view target,
        std::string_view extra_options) -> ValidationResult {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(self.binary_, ec)) {
            return {false, "未找到服务组件"};
        }
        if (inbound.empty() || network.empty() || target.empty()) {
            return {false, "入站名称、协议 (tcp/udp) 与目标 host:port 不能为空"};
        }
        std::vector<std::string> args{
            os::path_to_utf8(self.binary_), "rule", "explain",
            os::path_to_utf8(config_path), std::string(inbound), std::string(network), std::string(target), "--oneline",
        };
        std::string cur;
        for (char ch : extra_options) {
            if (std::isspace(static_cast<unsigned char>(ch))) {
                if (!cur.empty()) { args.push_back(std::move(cur)); cur.clear(); }
            } else {
                cur.push_back(ch);
            }
        }
        if (!cur.empty()) args.push_back(std::move(cur));
        return run_core_capture(args, "ok", "rule explain failed");
    }
}
