#include "../src/AccountBinding.h"

#include <credentialprovider.h>
#include <propkey.h>
#include <shlwapi.h>
#include <wrl.h>

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <cstring>

using namespace Microsoft::WRL;
using NfcAuth::AccountBinding;

namespace
{
    void TestAccountBinding()
    {
        constexpr auto host = L"STUDIO";
        constexpr auto local = L"STUDIO\\alex";
        constexpr auto cloud = L"MicrosoftAccount\\alex.smith@example.test";
        const AccountBinding tile(local, host);
        for (const auto* tap : { local, L".\\Alex", L"alex" })
        {
            assert(tile.Matches(tap));
            assert(tile.CanUseStored(tap, L".\\ALEX"));
            assert(AccountBinding(L".\\Alex", host).CanUseStored(tap, local));
        }
        for (const auto* unrelated : { L"", L"STUDIO\\other", L"DOMAIN\\alex",
                                       L"alex@example.test", cloud, L"\\alex", L".\\\\alex" })
        {
            assert(!tile.Matches(unrelated));
            assert(!tile.CanUseStored(local, unrelated));
            assert(!tile.CanUseStored(unrelated, local));
        }
        constexpr wchar_t malformed[] = L"STUDIO\\alex\0extra";
        assert(!tile.Matches(std::wstring_view(malformed, ARRAYSIZE(malformed) - 1)));
        assert(!AccountBinding(local, L"").Matches(L".\\alex"));
        assert(!AccountBinding(L"alex", host).Matches(L"alex"));
        assert(!AccountBinding(L"DOMAIN\\alex", host).Matches(L"alex"));
        assert(AccountBinding(L"DOMAIN\\alex", host).Matches(L"domain\\Alex"));

        const AccountBinding msa(cloud, host);
        assert(msa.CanUseStored(cloud, L"MicrosoftAccount\\ALEX.SMITH@example.test"));
        assert(!msa.Matches(L"alex"));
        assert(!msa.Matches(local));
        assert(!msa.Matches(L"MicrosoftAccount\\alex.smith@other.test"));
        const AccountBinding upn(L"alex@corp.test", host);
        assert(upn.Matches(L"ALEX@corp.test"));
        assert(!upn.Matches(L"alex@other.test"));
        assert(!upn.Matches(L"alex"));
    }

    constexpr LPCWSTR kSids[] = { L"S-1-5-21-111-222-333-1001", L"S-1-5-21-111-222-333-1002" };

    class FakeUser final : public RuntimeClass<RuntimeClassFlags<ClassicCom>, ICredentialProviderUser>
    {
    public:
        explicit FakeUser(DWORD i) : index(i) {}
        IFACEMETHODIMP GetSid(LPWSTR* sid) override { return SHStrDupW(kSids[index], sid); }
        IFACEMETHODIMP GetProviderID(GUID*) override { return E_NOTIMPL; }
        IFACEMETHODIMP GetValue(REFPROPERTYKEY, PROPVARIANT*) override { return E_NOTIMPL; }
        IFACEMETHODIMP GetStringValue(REFPROPERTYKEY key, LPWSTR* out) override
        {
            if (!IsEqualPropertyKey(key, PKEY_Identity_QualifiedUserName)) return E_INVALIDARG;
            return SHStrDupW(index ? L"STUDIO\\blair" : L"STUDIO\\alex", out);
        }
    private:
        DWORD index;
    };

    class FakeUsers final : public RuntimeClass<RuntimeClassFlags<ClassicCom>, ICredentialProviderUserArray>
    {
    public:
        IFACEMETHODIMP SetProviderFilter(REFGUID) override { return E_NOTIMPL; }
        IFACEMETHODIMP GetAccountOptions(CREDENTIAL_PROVIDER_ACCOUNT_OPTIONS*) override
        {
            return E_NOTIMPL;
        }
        IFACEMETHODIMP GetCount(DWORD* count) override { *count = 3; return S_OK; }
        IFACEMETHODIMP GetAt(DWORD index, ICredentialProviderUser** user) override
        {
            *user = nullptr;
            // An unavailable middle entry must not hide either valid user.
            if (index == 1 || index > 2) return E_FAIL;
            *user = Make<FakeUser>(index / 2).Detach();
            return *user ? S_OK : E_OUTOFMEMORY;
        }
    };

    void CheckTiles(IClassFactory* factory, CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario)
    {
        ComPtr<ICredentialProvider> provider;
        assert(SUCCEEDED(factory->CreateInstance(nullptr, IID_PPV_ARGS(&provider))));
        assert(SUCCEEDED(provider->SetUsageScenario(scenario, 0)));
        ComPtr<ICredentialProviderSetUserArray> sink;
        assert(SUCCEEDED(provider.As(&sink)));
        auto users = Make<FakeUsers>();
        assert(SUCCEEDED(sink->SetUserArray(users.Get())));
        DWORD count = 0, selected = 0;
        BOOL automatic = TRUE;
        assert(SUCCEEDED(provider->GetCredentialCount(&count, &selected, &automatic)));
        assert(count == ARRAYSIZE(kSids) && selected == CREDENTIAL_PROVIDER_NO_DEFAULT && !automatic);
        for (DWORD index = 0; index < count; ++index)
        {
            ComPtr<ICredentialProviderCredential> tile;
            assert(SUCCEEDED(provider->GetCredentialAt(index, &tile)));
            ComPtr<ICredentialProviderCredential2> identity;
            assert(SUCCEEDED(tile.As(&identity)));
            LPWSTR sid = nullptr;
            assert(identity->GetUserSid(&sid) == S_OK && sid);
            assert(wcscmp(sid, kSids[index]) == 0);
            CoTaskMemFree(sid);
        }
    }
}

int main()
{
    TestAccountBinding();
    // Load the sibling build artifact only. No registration, Advise, worker,
    // service query, stored credential, password submission or Windows logon.
    assert(SetEnvironmentVariableW(L"NFCAUTH_DIAG_OFF", L"1"));
    wchar_t path[MAX_PATH] = {};
    const DWORD length = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
    assert(length && length < ARRAYSIZE(path));
    assert(PathRemoveFileSpecW(path) && PathAppendW(path, L"NfcCredentialProvider.dll"));
    HMODULE dll = LoadLibraryExW(path, nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    assert(dll);
    const auto proc = GetProcAddress(dll, "DllGetClassObject");
    assert(proc);
    decltype(&DllGetClassObject) getFactory = nullptr;
    static_assert(sizeof(proc) == sizeof(getFactory));
    std::memcpy(&getFactory, &proc, sizeof(proc));
    constexpr CLSID id = { 0x1bdc8b64, 0x62be, 0x46ad, { 0xa1, 0x9b, 0xb6, 0xd0, 0x6f, 0xd2, 0x0a, 0xa7 } };
    ComPtr<IClassFactory> factory;
    assert(SUCCEEDED(getFactory(id, IID_PPV_ARGS(&factory))));
    CheckTiles(factory.Get(), CPUS_LOGON);
    CheckTiles(factory.Get(), CPUS_UNLOCK_WORKSTATION);
    factory.Reset();
    assert(FreeLibrary(dll));
    return 0;
}
