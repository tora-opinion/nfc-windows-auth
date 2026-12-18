#include "StoredCredential.h"

#include "Diag.h"
#include "KerbPack.h"

#include <windows.h>
#include <shlobj.h>
#include <wincrypt.h>

#include <vector>

namespace NfcAuth
{
    namespace
    {
        // Not a secret. The entropy only scopes the blob to this feature so an
        // unrelated machine-scope DPAPI blob cannot be dropped in its place.
        const char kEntropy[] = "NfcAuth.Credential.v1";

        // The plaintext is a short UTF-8 record, so anything larger is corrupt.
        constexpr LONGLONG kMaxBlobBytes = 64 * 1024;

        bool CredentialPath(std::wstring* path) noexcept
        {
            PWSTR programData = nullptr;
            const HRESULT folderResult = SHGetKnownFolderPath(
                FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &programData);
            if (FAILED(folderResult) || !programData)
            {
                DWORD error = GetLastError();
                if (HRESULT_FACILITY(folderResult) == FACILITY_WIN32)
                    error = HRESULT_CODE(folderResult);
                DiagLog(L"StoredCredential failure_point=CredentialPath hresult=0x%08X last_error=%lu",
                        static_cast<unsigned int>(folderResult), error);
                SetLastError(error);
                return false;
            }
            bool ok = true;
            DWORD error = ERROR_SUCCESS;
            try
            {
                path->assign(programData);
                path->append(L"\\NfcAuth\\credential.dpapi");
            }
            catch (...)
            {
                ok = false;
                error = ERROR_NOT_ENOUGH_MEMORY;
            }
            CoTaskMemFree(programData);
            if (!ok)
            {
                DiagLog(L"StoredCredential failure_point=CredentialPath last_error=%lu",
                        error);
                SetLastError(error);
            }
            return ok;
        }

        bool ReadBlob(const wchar_t* path, std::vector<BYTE>* blob) noexcept
        {
            HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (file == INVALID_HANDLE_VALUE)
            {
                const DWORD error = GetLastError();
                DiagLog(L"StoredCredential failure_point=ReadBlob file_open=failed last_error=%lu",
                        error);
                SetLastError(error);
                return false;
            }

            LARGE_INTEGER size{};
            if (!GetFileSizeEx(file, &size))
            {
                const DWORD error = GetLastError();
                CloseHandle(file);
                DiagLog(L"StoredCredential failure_point=ReadBlob file_size=failed last_error=%lu",
                        error);
                SetLastError(error);
                return false;
            }
            if (size.QuadPart <= 0 || size.QuadPart > kMaxBlobBytes)
            {
                CloseHandle(file);
                DiagLog(L"StoredCredential failure_point=ReadBlob invalid_size=%lld last_error=%lu",
                        size.QuadPart, static_cast<unsigned long>(ERROR_INVALID_DATA));
                SetLastError(ERROR_INVALID_DATA);
                return false;
            }

            bool ok = false;
            DWORD error = ERROR_SUCCESS;
            try
            {
                blob->resize(static_cast<size_t>(size.QuadPart));
                DWORD read = 0;
                const BOOL readResult = ReadFile(
                    file, blob->data(), static_cast<DWORD>(blob->size()), &read, nullptr);
                if (!readResult)
                    error = GetLastError();
                else if (read != static_cast<DWORD>(blob->size()))
                    error = ERROR_HANDLE_EOF;
                ok = readResult != FALSE && read == static_cast<DWORD>(blob->size());
            }
            catch (...)
            {
                error = ERROR_NOT_ENOUGH_MEMORY;
            }
            CloseHandle(file);
            if (!ok)
            {
                if (error == ERROR_SUCCESS) error = ERROR_READ_FAULT;
                DiagLog(L"StoredCredential failure_point=ReadBlob read=failed last_error=%lu",
                        error);
                SetLastError(error);
            }
            else
            {
                SetLastError(ERROR_SUCCESS);
            }
            return ok;
        }

        bool Utf8ToWide(const char* data, int bytes, std::wstring* text) noexcept
        {
            if (bytes <= 0)
            {
                text->clear();
                return true;
            }
            const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                                   data, bytes, nullptr, 0);
            if (needed <= 0) return false;
            try
            {
                text->resize(static_cast<size_t>(needed));
            }
            catch (...)
            {
                return false;
            }
            return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data, bytes,
                                       &(*text)[0], needed) == needed;
        }

        // The record is "<qualified user>\n<password>". A newline cannot appear
        // in a Windows account name, so one split is unambiguous and no parser
        // has to run over attacker-reachable text.
        bool ParseRecord(const BYTE* plaintext, DWORD bytes,
                         std::wstring* user, std::wstring* password) noexcept
        {
            if (!plaintext || bytes == 0 || bytes > static_cast<DWORD>(kMaxBlobBytes))
                return false;
            const char* text = reinterpret_cast<const char*>(plaintext);
            DWORD split = 0;
            while (split < bytes && text[split] != '\n') ++split;
            if (split == 0 || split == bytes) return false;

            if (!Utf8ToWide(text, static_cast<int>(split), user)) return false;
            if (!Utf8ToWide(text + split + 1, static_cast<int>(bytes - split - 1), password))
                return false;
            return !user->empty() && !password->empty();
        }
    }

    bool LoadStoredCredential(std::wstring* user, std::wstring* password) noexcept
    {
        std::wstring path;
        if (!CredentialPath(&path))
        {
            if (user) user->clear();
            if (password) password->clear();
            const DWORD error = GetLastError();
            DiagLog(L"LoadStoredCredential succeeded=0 failure_point=CredentialPath get_last_error=%lu",
                    error);
            SetLastError(error);
            return false;
        }
        const bool loaded = LoadStoredCredentialFromPath(path.c_str(), user, password);
        const DWORD error = GetLastError();
        DiagLog(L"LoadStoredCredential succeeded=%u get_last_error=%lu",
                loaded ? 1u : 0u, error);
        SetLastError(error);
        return loaded;
    }

    bool LoadStoredCredentialFromPath(const wchar_t* path, std::wstring* user,
                                      std::wstring* password) noexcept
    {
        if (!path || !user || !password)
        {
            DiagLog(L"StoredCredential load_succeeded=0 failure_point=Arguments last_error=%lu",
                    static_cast<unsigned long>(ERROR_INVALID_PARAMETER));
            SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        user->clear();
        password->clear();

        std::vector<BYTE> blob;
        if (!ReadBlob(path, &blob))
        {
            const DWORD error = GetLastError();
            DiagLog(L"StoredCredential load_succeeded=0 failure_point=ReadBlob get_last_error=%lu",
                    error);
            SetLastError(error);
            return false;
        }

        DATA_BLOB input{ static_cast<DWORD>(blob.size()), blob.data() };
        DATA_BLOB entropy{ static_cast<DWORD>(sizeof(kEntropy) - 1),
                           reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy)) };
        DATA_BLOB output{};
        if (!CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr, 0, &output))
        {
            const DWORD error = GetLastError();
            SecureZeroMemory(blob.data(), blob.size());
            DiagLog(L"StoredCredential load_succeeded=0 failure_point=CryptUnprotectData dpapi_error_code=%lu get_last_error=%lu",
                    error, error);
            SetLastError(error);
            return false;
        }

        const bool parsed = ParseRecord(output.pbData, output.cbData, user, password);

        SecureZeroMemory(output.pbData, output.cbData);
        LocalFree(output.pbData);
        SecureZeroMemory(blob.data(), blob.size());

        if (!parsed)
        {
            user->clear();
            SecureZeroPassword(*password);
            password->clear();
            DiagLog(L"StoredCredential load_succeeded=0 failure_point=ParseRecord last_error=%lu",
                    static_cast<unsigned long>(ERROR_INVALID_DATA));
            SetLastError(ERROR_INVALID_DATA);
            return false;
        }
        DiagLog(L"StoredCredential load_succeeded=1 get_last_error=%lu",
                static_cast<unsigned long>(ERROR_SUCCESS));
        SetLastError(ERROR_SUCCESS);
        return true;
    }
}
