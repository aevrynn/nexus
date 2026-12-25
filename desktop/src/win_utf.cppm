module;
#include <windows.h>

export module desktop.win_utf;

import std;

export namespace desktop::win_detail {
    [[nodiscard]] auto utf8_to_wide(std::string_view s) -> std::wstring;
    [[nodiscard]] auto wide_to_utf8(std::wstring_view ws) -> std::string;
    [[nodiscard]] auto quote_win_arg(std::wstring_view arg) -> std::wstring;
}

module :private;

namespace desktop::win_detail {
    auto utf8_to_wide(std::string_view s) -> std::wstring {
        if (s.empty()) return {};
        int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (n <= 0) return {};
        std::wstring out(static_cast<std::size_t>(n), L'\0');
        ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
        return out;
    }

    auto wide_to_utf8(std::wstring_view ws) -> std::string {
        if (ws.empty()) return {};
        int n = ::WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
        if (n <= 0) return {};
        std::string out(static_cast<std::size_t>(n), '\0');
        ::WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), n, nullptr, nullptr);
        return out;
    }

    auto quote_win_arg(std::wstring_view arg) -> std::wstring {
        std::wstring out;
        out.reserve(arg.size() + 4);
        out.push_back(L'"');
        std::size_t bs = 0;
        for (wchar_t ch : arg) {
            if (ch == L'\\') {
                ++bs;
            } else if (ch == L'"') {
                out.append(bs * 2 + 1, L'\\');
                out.push_back(L'"');
                bs = 0;
            } else {
                if (bs > 0) {
                    out.append(bs, L'\\');
                    bs = 0;
                }
                out.push_back(ch);
            }
        }
        if (bs > 0) out.append(bs * 2, L'\\');
        out.push_back(L'"');
        return out;
    }
}
