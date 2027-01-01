module;
#include "../../../../include/nexus/protocol_mesh.h"
export module cli.mesh_state;

import std;
import crypto;
import platform.os_fs;
import rulefile;

export namespace cli::mesh_state {
    class Record {
        std::filesystem::path path_;
        std::mutex lock_;
        std::condition_variable_any work_;
        std::vector<std::uint8_t> bytes_;
        std::uint64_t ticket_ = 0;
        int result_ = -1;
        bool queued_ = false;
        void (*notify_)(void*) noexcept = nullptr;
        void* context_ = nullptr;
        // Join before releasing the record storage or the owner identity.
        std::jthread writer_;

        auto write(std::stop_token stop) noexcept -> void {
            std::unique_lock lock(lock_);
            while (work_.wait(lock, stop, [&] { return queued_; })) {
                queued_ = false;
                lock.unlock();
                int status = -1;
                try {
                    if (platform::write_private_file_atomic(path_,
                            {reinterpret_cast<char const*>(bytes_.data()), bytes_.size()}))
                        status = 1;
                } catch (...) {}
                crypto::cleanse(bytes_);
                bytes_.clear();
                lock.lock();
                result_ = status;
                if (notify_) notify_(context_);
            }
        }

    public:
        Record(std::string const& dir, std::string_view module)
            : path_(std::filesystem::path(dir) / ("registration-" + std::string(module))) {}

        auto restore(nx_mesh_state_v1 const& api, void* configuration) const -> bool {
            std::error_code error;
            auto status = std::filesystem::symlink_status(path_, error);
            if (status.type() == std::filesystem::file_type::not_found &&
                (!error || error == std::errc::no_such_file_or_directory))
                return api.restore(configuration, {}) == 0;
            if (error || !std::filesystem::is_regular_file(status)) return false;
            if (std::filesystem::file_size(path_, error) > NX_MESH_STATE_MAX_BYTES || error) return false;
            auto record = rulefile::read_private_file(path_.string());
            if (!record) return false;
            auto bytes = record->bytes();
            return bytes.size() <= NX_MESH_STATE_MAX_BYTES &&
                api.restore(configuration, {reinterpret_cast<std::uint8_t const*>(bytes.data()), bytes.size()}) == 0;
        }

        auto submit(nx_key_view record) noexcept -> std::uint64_t {
            if (!record.data || !record.size || record.size > NX_MESH_STATE_MAX_BYTES) return 0;
            std::lock_guard lock(lock_);
            if (!result_ || ticket_ == UINT64_MAX) return 0;
            try {
                if (!writer_.joinable()) writer_ = std::jthread([this](std::stop_token stop) { write(stop); });
                bytes_.assign(record.data, record.data + record.size);
            } catch (...) { return 0; }
            result_ = 0;
            queued_ = true;
            work_.notify_one();
            return ++ticket_;
        }

        auto result(std::uint64_t ticket) noexcept -> int {
            std::lock_guard lock(lock_);
            return ticket && ticket == ticket_ ? result_ : -1;
        }
        auto set_wake(void (*notify)(void*) noexcept, void* context) noexcept -> void {
            std::lock_guard lock(lock_);
            notify_ = notify;
            context_ = context;
        }
    };
}
