#pragma once

#include <windows.h>
#include <climits>
#include <string_view>

namespace NfcAuth
{
    // The tile's qualified name comes from the same Windows user object as its
    // SID. Neither a card nor a stored credential may select another principal.
    class AccountBinding final
    {
    public:
        AccountBinding(std::wstring_view tile, std::wstring_view machine) noexcept
            : tile_(tile), machine_(machine) {}

        bool Matches(std::wstring_view name) const noexcept
        {
            if (!Valid(name) || !Valid(tile_)) return false;

            const size_t slash = tile_.find(L'\\');
            if (slash == std::wstring_view::npos)
            {
                // A bare tile is ambiguous. Keep a UPN intact, including its
                // suffix; it is not a MicrosoftAccount or local SAM alias.
                const size_t at = tile_.find(L'@');
                return at != std::wstring_view::npos && at != 0 &&
                    at + 1 < tile_.size() && tile_.find(L'@', at + 1) == std::wstring_view::npos &&
                    Equal(name, tile_);
            }
            if (!slash || slash + 1 == tile_.size() ||
                tile_.find(L'\\', slash + 1) != std::wstring_view::npos) return false;
            if (Equal(name, tile_)) return true;

            // The only interchangeable qualifiers are "." and THIS computer.
            // Preserve the legacy bare registration only for a known local tile.
            if (!Local(tile_.substr(0, slash))) return false;
            const auto account = tile_.substr(slash + 1);
            const size_t separator = name.find(L'\\');
            if (separator == std::wstring_view::npos)
                return name.find(L'@') == std::wstring_view::npos && Equal(name, account);
            return Local(name.substr(0, separator)) && Equal(name.substr(separator + 1), account);
        }

        bool CanUseStored(std::wstring_view tap, std::wstring_view stored) const noexcept
        {
            return Matches(tap) && Matches(stored);
        }

    private:
        static bool Valid(std::wstring_view s) noexcept
        {
            return !s.empty() && s.size() <= INT_MAX &&
                s.find_first_of(L"\0\r\n", 0, 3) == std::wstring_view::npos;
        }

        static bool Equal(std::wstring_view a, std::wstring_view b) noexcept
        {
            return !a.empty() && a.size() == b.size() &&
                CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(),
                                     static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
        }

        bool Local(std::wstring_view qualifier) const noexcept
        {
            if (qualifier == L".") return true;
            // Reserved identity providers are never a shorthand for a local SAM.
            return !Equal(qualifier, L"MicrosoftAccount") && !Equal(qualifier, L"AzureAD") &&
                Equal(qualifier, machine_);
        }

        std::wstring_view tile_;
        std::wstring_view machine_;
    };
}
