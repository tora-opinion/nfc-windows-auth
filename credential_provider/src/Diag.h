#pragma once

#include <windows.h>

#include <cstdarg>
#include <cwchar>

namespace NfcAuth
{
    inline bool DiagDisabled() noexcept
    {
        static const bool disabled = []() noexcept
        {
            wchar_t value[8] = {};
            const DWORD chars = GetEnvironmentVariableW(
                L"NFCAUTH_DIAG_OFF", value, ARRAYSIZE(value));
            return chars == 1 && value[0] == L'1';
        }();
        return disabled;
    }

    // Best-effort diagnostic output for the credential provider. Keep this
    // header-only so the native build and the standalone C++ tests share it.
    inline void DiagLog(const wchar_t* format, ...) noexcept
    {
        if (!format || DiagDisabled()) return;

        wchar_t message[4096] = {};
        va_list args;
        va_start(args, format);
        _vsnwprintf_s(message, ARRAYSIZE(message), _TRUNCATE, format, args);
        va_end(args);

        for (wchar_t* ch = message; *ch; ++ch)
        {
            if (*ch == L'\r' || *ch == L'\n' || *ch == L'\t') *ch = L' ';
        }

        SYSTEMTIME now{};
        GetLocalTime(&now);
        wchar_t line[4160] = {};
        const int lineChars = swprintf_s(
            line, ARRAYSIZE(line), L"%04u-%02u-%02u %02u:%02u:%02u.%03u %s\r\n",
            static_cast<unsigned int>(now.wYear),
            static_cast<unsigned int>(now.wMonth),
            static_cast<unsigned int>(now.wDay),
            static_cast<unsigned int>(now.wHour),
            static_cast<unsigned int>(now.wMinute),
            static_cast<unsigned int>(now.wSecond),
            static_cast<unsigned int>(now.wMilliseconds), message);
        if (lineChars <= 0) return;

        char utf8[20 * 1024] = {};
        const int byteCount = WideCharToMultiByte(
            CP_UTF8, 0, line, lineChars, utf8, static_cast<int>(sizeof(utf8)),
            nullptr, nullptr);
        if (byteCount <= 0) return;

        static SRWLOCK logLock = SRWLOCK_INIT;
        AcquireSRWLockExclusive(&logLock);

        HANDLE file = CreateFileW(L"C:\\ProgramData\\NfcAuth\\cp-debug.log",
                                  GENERIC_READ | GENERIC_WRITE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                  OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file != INVALID_HANDLE_VALUE)
        {
            LARGE_INTEGER size{};
            constexpr LONGLONG kMaxLogBytes = 256 * 1024;
            if (!GetFileSizeEx(file, &size))
            {
                CloseHandle(file);
                ReleaseSRWLockExclusive(&logLock);
                return;
            }
            if (size.QuadPart > kMaxLogBytes ||
                size.QuadPart + byteCount > kMaxLogBytes)
            {
                LARGE_INTEGER start{};
                if (!SetFilePointerEx(file, start, nullptr, FILE_BEGIN) ||
                    !SetEndOfFile(file))
                {
                    CloseHandle(file);
                    ReleaseSRWLockExclusive(&logLock);
                    return;
                }
            }

            LARGE_INTEGER end{};
            DWORD written = 0;
            if (SetFilePointerEx(file, end, nullptr, FILE_END))
                WriteFile(file, utf8, static_cast<DWORD>(byteCount), &written, nullptr);
            CloseHandle(file);
        }

        ReleaseSRWLockExclusive(&logLock);
    }
}
