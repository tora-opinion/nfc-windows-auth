#pragma once

#include <windows.h>
#include <objidl.h>
#include <credentialprovider.h>
#include <string>
#include <vector>

namespace NfcAuth
{
    extern const CLSID CLSID_NfcCredentialProvider;

    class Credential;

    class Provider final : public ICredentialProvider,
                           public ICredentialProviderSetUserArray
    {
    public:
        Provider() noexcept;

        IFACEMETHODIMP QueryInterface(REFIID riid, void** object) override;
        IFACEMETHODIMP_(ULONG) AddRef() override;
        IFACEMETHODIMP_(ULONG) Release() override;

        IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario,
                                        DWORD flags) override;
        IFACEMETHODIMP SetSerialization(
            const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* serialization) override;
        IFACEMETHODIMP Advise(ICredentialProviderEvents* events, UINT_PTR adviseContext) override;
        IFACEMETHODIMP UnAdvise() override;
        IFACEMETHODIMP GetFieldDescriptorCount(DWORD* count) override;
        IFACEMETHODIMP GetFieldDescriptorAt(
            DWORD index, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** descriptor) override;
        IFACEMETHODIMP GetCredentialCount(DWORD* count, DWORD* defaultIndex,
                                          BOOL* autoLogon) override;
        IFACEMETHODIMP GetCredentialAt(
            DWORD index, ICredentialProviderCredential** credential) override;
        IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override;

        // Marshals the LogonUI event sink so the credential's worker thread can
        // ask for a re-enumeration from its own apartment. Called on the UI
        // thread from Credential::Advise, which owns the sink's apartment.
        HRESULT MarshalEventsForWorker(IStream** stream, UINT_PTR* context) noexcept;

    private:
        ~Provider() noexcept;
        void ClearCredentials() noexcept;
        HRESULT EnsureCredentials() noexcept;
        HRESULT StartRegisteredUserLookup() noexcept;
        static DWORD WINAPI RegisteredUserLookupEntry(void* context) noexcept;

        LONG refCount_;
        CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario_;
        ICredentialProviderEvents* events_;
        UINT_PTR adviseContext_;
        ICredentialProviderUserArray* users_;
        std::vector<Credential*> credentials_;
        SRWLOCK registrationLock_ = SRWLOCK_INIT;
        IStream* registrationEventsStream_;
        UINT_PTR registrationContext_;
        ULONG_PTR registrationGeneration_;
        ULONG_PTR adviseGeneration_;
        bool credentialsReady_;
        bool registrationLookupStarted_;
        bool registrationLookupReady_;
        bool hasRegisteredUser_;
        std::wstring registeredUser_;
    };
}
