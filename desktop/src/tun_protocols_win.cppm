module;
#include <windows.h>

export module desktop.tun_protocols_win;
import std;
import desktop.workspace_hash;

export namespace desktop::win_runtime {
    struct Inventory {
        // Canonical ASCII basenames only. No path supplied by the registry,
        // configuration or current directory can select a protocol DLL.
        std::map<std::string,std::string> files;
        std::string digest;
    };
    [[nodiscard]] auto dll_names() -> std::span<std::string const>;
    [[nodiscard]] auto inspect(std::filesystem::path const& directory) -> std::optional<Inventory>;
    [[nodiscard]] auto bundled_core(std::filesystem::path const& helper, std::filesystem::path const& core) -> bool;
}

module :private;

namespace desktop::win_runtime {
    namespace {
        constexpr char manifest[] = {
#embed "../../packaging/protocol-modules.list"
        };

        // Parse the trusted build input once. Preserve the same platform
        // selection as the Windows packager, including CRLF checkouts.
        auto windows_dlls() -> std::vector<std::string> {
            std::vector<std::string> names;
            std::string_view lines(manifest,sizeof manifest);
            while (!lines.empty()) {
                auto end=lines.find('\n');
                auto line=lines.substr(0,end);
                lines.remove_prefix(end==lines.npos ? lines.size() : end+1);
                if (line.ends_with('\r')) line.remove_suffix(1);
                auto sep=line.find(' ');
                if (!sep || sep==line.npos) return {};
                auto name=line.substr(0,sep);
                if (name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789")!=name.npos) return {};
                while (sep!=line.npos) {
                    line.remove_prefix(sep+1);
                    sep=line.find(' ');
                    if (line.substr(0,sep)=="windows") names.emplace_back("nxd-"+std::string(name)+".dll");
                }
            }
            std::ranges::sort(names);
            if (std::ranges::adjacent_find(names)!=names.end()) return {};
            return names;
        }

        auto append_file(Inventory& inventory,std::filesystem::path const& dir,std::string const& name,bool optional) -> bool {
            auto path=dir/name;
            DWORD attr=::GetFileAttributesW(path.c_str());
            if (attr==INVALID_FILE_ATTRIBUTES) return optional && ::GetLastError()==ERROR_FILE_NOT_FOUND;
            if (attr&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_DEVICE)) return false;
            std::error_code ec;
            if (!std::filesystem::file_size(path,ec) || ec) return false;
            auto hash=ws_hash::file_sha256_hex(path);
            return hash && inventory.files.emplace(name,std::move(*hash)).second;
        }

        auto no_extra_modules(std::filesystem::path const& dir,Inventory const& inventory) -> bool {
            std::error_code ec;
            std::filesystem::directory_iterator it(dir,ec),end;
            for (;!ec && it!=end;it.increment(ec)) {
                auto name=it->path().filename().wstring();
                for (auto& ch:name) if (ch>=L'A' && ch<=L'Z') ch=static_cast<wchar_t>(ch-L'A'+L'a');
                if (!name.starts_with(L"nxd-") || !name.ends_with(L".dll")) continue;
                if (std::ranges::any_of(name,[](wchar_t ch){return ch>127;})) return false;
                std::string ascii;
                for (auto ch:name) ascii.push_back(static_cast<char>(ch));
                if (!inventory.files.contains(ascii)) return false;
            }
            return !ec;
        }
    }

    auto dll_names() -> std::span<std::string const> {
        static auto const names=windows_dlls();
        return names;
    }

    auto inspect(std::filesystem::path const& directory) -> std::optional<Inventory> {
        if (!directory.is_absolute() || dll_names().empty()) return {};
        auto attr=::GetFileAttributesW(directory.c_str());
        if (attr==INVALID_FILE_ATTRIBUTES || !(attr&FILE_ATTRIBUTE_DIRECTORY) || (attr&FILE_ATTRIBUTE_REPARSE_POINT))
            return {};
        Inventory result;
        if (!append_file(result,directory,"nxd.exe",false) ||
            !append_file(result,directory,"nexus-tun-helper.exe",false) ||
            !append_file(result,directory,"wintun.dll",true)) return {};
        for (auto const& name:dll_names()) if (!append_file(result,directory,name,true)) return {};
        if (!no_extra_modules(directory,result)) return {};
        // Bind names as well as contents. Addition, removal, substitution and
        // renaming all invalidate the same HKLM pin, including a DLL-only update.
        std::string record;
        for (auto const& [name,sha]:result.files) record+=name+" "+sha+"\n";
        result.digest=ws_hash::sha256_hex(record);
        return result;
    }

    auto bundled_core(std::filesystem::path const& helper,std::filesystem::path const& core) -> bool {
        std::error_code ec;
        return helper.is_absolute() && core.is_absolute() &&
            std::filesystem::equivalent(helper.parent_path()/"nxd.exe",core,ec) && !ec;
    }
}
