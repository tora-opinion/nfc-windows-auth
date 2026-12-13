#include "Provider.h"

#include "Credential.h"
#include "Diag.h"
#include "KerbPack.h"
#include "Module.h"
#include "PipeClient.h"
#include "StoredCredential.h"
#include "Strings.h"

#include <propkey.h>
#include <shlwapi.h>
#include <new>
#include <utility>

namespace NfcAuth
{
    namespace
    {
        class SecurePassword final
        {
        public:
            std::wstring value;
            ~SecurePassword() { SecureZeroPassword(value); }
        };

        void LogEnumeratedUser(DWORD index, PWSTR sid, HRESULT sidResult,
                               PWSTR name, HRESULT nameResult,
                               bool credentialCreated) noexcept
        {
            DiagLog(L"Provider user_index=%lu sid=%s sid_result=0x%08X name=%s name_result=0x%08X credential_created=%u",
                    index, sid ? sid : L"<unavailable>",
                    static_cast<unsigned int>(sidResult),
                    name ? name : L"<unavailable>",
                    static_cast<unsigned int>(nameResult),
                    credentialCreated ? 1u : 0u);
        }

        bool GetRegisteredUser(std::wstring* identity) noexcept
        {
            if (!identity) return false;
            identity->clear();
            try
            {
                const PipeResult status = DefaultAuthService().QueryStatus();
                if (status.kind == PipeResultKind::Tap && !status.user.empty())
                {
                    *identity = status.user;
                    return true;
                }

                std::wstring storedUser;
                SecurePassword storedPassword;
                if (LoadStoredCredential(&storedUser, &storedPassword.value) &&
                    !storedUser.empty())
                {
                    *identity = std::move(storedUser);
                    return true;
                }
            }
            catch (...)
            {
                identity->clear();
            }
            return false;
        }

        // credentialprovider.h only declares these EXTERN_C, so define them here.
        // A tile image tagged with the logo GUID and a large text tagged with the
        // label GUID are what LogonUI shows in the "sign-in options" row.
        // {2D837775-F6CD-464E-A745-482FD0B47493}
        const GUID kFieldLogo =
            { 0x2d837775, 0xf6cd, 0x464e, { 0xa7, 0x45, 0x48, 0x2f, 0xd0, 0xb4, 0x74, 0x93 } };
        // {286BBFF3-BAD4-438F-B007-79B7267C3D48}
        const GUID kFieldLabel =
            { 0x286bbff3, 0xbad4, 0x438f, { 0xb0, 0x07, 0x79, 0xb7, 0x26, 0x7c, 0x3d, 0x48 } };

        const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR kFieldDescriptors[FieldCount] =
        {
            { FieldTileImage, CPFT_TILE_IMAGE, const_cast<PWSTR>(L""), kFieldLogo },
            { FieldLabel, CPFT_LARGE_TEXT, const_cast<PWSTR>(kTileLabel), kFieldLabel },
            { FieldStatus, CPFT_SMALL_TEXT, const_cast<PWSTR>(L""), GUID_NULL },
            { FieldPassword, CPFT_PASSWORD_TEXT, const_cast<PWSTR>(kPasswordFieldLabel), GUID_NULL },
            { FieldSubmit, CPFT_SUBMIT_BUTTON, const_cast<PWSTR>(kSubmitFieldLabel), GUID_NULL }
        };
    }

    Provider::Provider() noexcept
        : refCount_(1), scenario_(CPUS_INVALID), events_(nullptr), adviseContext_(0),
          users_(nullptr), registrationEventsStream_(nullptr), registrationContext_(0),
          registrationGeneration_(0), adviseGeneration_(0),
          credentialsReady_(false), registrationLookupStarted_(false),
          registrationLookupReady_(false),
          hasRegisteredUser_(false)
    {
        ModuleObjectCreated();
    }

    Provider::~Provider() noexcept
    {
        ClearCredentials();
        if (users_) users_->Release();
        if (events_) events_->Release();
        ModuleObjectDestroyed();
    }

    void Provider::ClearCredentials() noexcept
    {
        for (Credential* credential : credentials_)
        {
            // A worker may still be winding down after LogonUI releases the
            // credential, so detach it before dropping the provider's reference.
            credential->SetOwner(nullptr);
            credential->Release();
        }
        credentials_.clear();
    }

    HRESULT Provider::QueryInterface(REFIID riid, void** object)
    {
        if (!object) return E_POINTER;
        *object = nullptr;
        if (riid == IID_IUnknown || riid == IID_ICredentialProvider)
            *object = static_cast<ICredentialProvider*>(this);
        else if (riid == IID_ICredentialProviderSetUserArray)
            *object = static_cast<ICredentialProviderSetUserArray*>(this);
        else
            return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }

    ULONG Provider::AddRef()
    {
        return static_cast<ULONG>(InterlockedIncrement(&refCount_));
    }

    ULONG Provider::Release()
    {
        const LONG refs = InterlockedDecrement(&refCount_);
        if (refs == 0) delete this;
        return static_cast<ULONG>(refs);
    }

    HRESULT Provider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD)
    {
        if (scenario != CPUS_LOGON && scenario != CPUS_UNLOCK_WORKSTATION) return E_NOTIMPL;
        scenario_ = scenario;
        for (Credential* credential : credentials_) credential->SetUsageScenario(scenario);
        return S_OK;
    }

    HRESULT Provider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*)
    {
        return E_NOTIMPL;
    }

    HRESULT Provider::Advise(ICredentialProviderEvents* events, UINT_PTR adviseContext)
    {
        if (!events) return E_INVALIDARG;
        events->AddRef();
        if (events_) events_->Release();
        events_ = events;
        adviseContext_ = adviseContext;
        AcquireSRWLockExclusive(&registrationLock_);
        ++adviseGeneration_;
        ReleaseSRWLockExclusive(&registrationLock_);
        StartRegisteredUserLookup();
        return S_OK;
    }

    HRESULT Provider::UnAdvise()
    {
        if (events_)
        {
            events_->Release();
            events_ = nullptr;
        }
        adviseContext_ = 0;
        AcquireSRWLockExclusive(&registrationLock_);
        ++adviseGeneration_;
        ReleaseSRWLockExclusive(&registrationLock_);
        return S_OK;
    }

    HRESULT Provider::GetFieldDescriptorCount(DWORD* count)
    {
        if (!count) return E_POINTER;
        *count = FieldCount;
        return S_OK;
    }

    HRESULT Provider::GetFieldDescriptorAt(DWORD index,
                                           CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** descriptor)
    {
        if (!descriptor) return E_POINTER;
        *descriptor = nullptr;
        if (index >= FieldCount) return E_INVALIDARG;

        auto* copy = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
            CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
        if (!copy) return E_OUTOFMEMORY;
        *copy = kFieldDescriptors[index];
        const HRESULT hr = SHStrDupW(kFieldDescriptors[index].pszLabel, &copy->pszLabel);
        if (FAILED(hr))
        {
            CoTaskMemFree(copy);
            return hr;
        }
        *descriptor = copy;
        return S_OK;
    }

    HRESULT Provider::MarshalEventsForWorker(IStream** stream, UINT_PTR* context) noexcept
    {
        if (!stream || !context) return E_POINTER;
        *stream = nullptr;
        *context = 0;
        if (!events_) return E_NOT_VALID_STATE;

        IStream* marshaled = nullptr;
        const HRESULT hr = CoMarshalInterThreadInterfaceInStream(
            IID_ICredentialProviderEvents, events_, &marshaled);
        if (FAILED(hr))
        {
            if (marshaled) marshaled->Release();
            return hr;
        }
        *stream = marshaled;
        *context = adviseContext_;
        return S_OK;
    }

    HRESULT Provider::StartRegisteredUserLookup() noexcept
    {
        if (!users_ || !events_) return S_OK;

        ICredentialProviderEvents* events = nullptr;
        ULONG_PTR generation = 0;
        AcquireSRWLockExclusive(&registrationLock_);
        if (registrationLookupReady_ || registrationLookupStarted_)
        {
            ReleaseSRWLockExclusive(&registrationLock_);
            return S_OK;
        }
        registrationLookupStarted_ = true;
        generation = adviseGeneration_;
        events = events_;
        events->AddRef();
        ReleaseSRWLockExclusive(&registrationLock_);

        IStream* marshaledEvents = nullptr;
        const HRESULT marshalResult = CoMarshalInterThreadInterfaceInStream(
            IID_ICredentialProviderEvents, events, &marshaledEvents);
        events->Release();
        if (FAILED(marshalResult))
        {
            AcquireSRWLockExclusive(&registrationLock_);
            registrationLookupStarted_ = false;
            ReleaseSRWLockExclusive(&registrationLock_);
            return marshalResult;
        }

        AcquireSRWLockExclusive(&registrationLock_);
        registrationEventsStream_ = marshaledEvents;
        registrationContext_ = adviseContext_;
        registrationGeneration_ = generation;
        AddRef();
        ModuleWorkerStarted();
        ReleaseSRWLockExclusive(&registrationLock_);

        HANDLE worker = CreateThread(nullptr, 0, RegisteredUserLookupEntry, this, 0, nullptr);
        if (!worker)
        {
            const DWORD error = GetLastError();
            AcquireSRWLockExclusive(&registrationLock_);
            IStream* unusedStream = registrationEventsStream_;
            registrationEventsStream_ = nullptr;
            registrationLookupStarted_ = false;
            ReleaseSRWLockExclusive(&registrationLock_);
            if (unusedStream) unusedStream->Release();
            ModuleWorkerStopped();
            Release();
            return HRESULT_FROM_WIN32(error);
        }
        CloseHandle(worker);
        return S_OK;
    }

    DWORD WINAPI Provider::RegisteredUserLookupEntry(void* context) noexcept
    {
        auto* self = static_cast<Provider*>(context);
        if (!self) return 0;

        const HRESULT comResult = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        IStream* marshaledEvents = nullptr;
        UINT_PTR adviseContext = 0;
        ULONG_PTR generation = 0;
        AcquireSRWLockExclusive(&self->registrationLock_);
        marshaledEvents = self->registrationEventsStream_;
        self->registrationEventsStream_ = nullptr;
        adviseContext = self->registrationContext_;
        generation = self->registrationGeneration_;
        ReleaseSRWLockExclusive(&self->registrationLock_);

        ICredentialProviderEvents* workerEvents = nullptr;
        if (marshaledEvents)
        {
            if (SUCCEEDED(comResult))
            {
                const HRESULT unmarshalResult = CoGetInterfaceAndReleaseStream(
                    marshaledEvents, IID_ICredentialProviderEvents,
                    reinterpret_cast<void**>(&workerEvents));
                if (FAILED(unmarshalResult) && workerEvents)
                {
                    workerEvents->Release();
                    workerEvents = nullptr;
                }
            }
            else
            {
                marshaledEvents->Release();
            }
        }

        std::wstring registeredUser;
        const bool hasRegisteredUser = GetRegisteredUser(&registeredUser);
        AcquireSRWLockExclusive(&self->registrationLock_);
        self->registeredUser_.swap(registeredUser);
        self->hasRegisteredUser_ = hasRegisteredUser;
        self->registrationLookupReady_ = true;
        self->registrationLookupStarted_ = false;
        const bool shouldNotify = generation == self->adviseGeneration_;
        ReleaseSRWLockExclusive(&self->registrationLock_);

        if (workerEvents && shouldNotify)
        {
            DiagLog(L"Provider CredentialsChanged invoking=1 source=RegisteredUserLookup");
            workerEvents->CredentialsChanged(adviseContext);
        }
        if (workerEvents) workerEvents->Release();
        if (SUCCEEDED(comResult)) CoUninitialize();

        self->Release();
        ModuleWorkerStopped();
        return 0;
    }

    HRESULT Provider::GetCredentialCount(DWORD* count, DWORD* defaultIndex, BOOL* autoLogon)
    {
        DiagLog(L"Provider GetCredentialCount entry count_ptr=%u defaultIndex_ptr=%u autoLogon_ptr=%u",
                count ? 1u : 0u, defaultIndex ? 1u : 0u, autoLogon ? 1u : 0u);
        if (count) *count = 0;
        if (defaultIndex) *defaultIndex = CREDENTIAL_PROVIDER_NO_DEFAULT;
        if (autoLogon) *autoLogon = FALSE;
        const auto finish = [&](HRESULT result) noexcept
        {
            DiagLog(L"Provider GetCredentialCount result=0x%08X count=%lu defaultIndex=%lu autoLogon=%u",
                    static_cast<unsigned int>(result), count ? *count : 0,
                    defaultIndex ? *defaultIndex : CREDENTIAL_PROVIDER_NO_DEFAULT,
                    autoLogon && *autoLogon ? 1u : 0u);
            return result;
        };
        if (!count || !defaultIndex || !autoLogon) return finish(E_POINTER);

        const HRESULT hr = EnsureCredentials();
        if (FAILED(hr)) return finish(hr);
        if (credentials_.size() > MAXDWORD)
            return finish(HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW));
        *count = static_cast<DWORD>(credentials_.size());

        // A tap only submits by itself once a stored credential has been matched
        // to it. Without one the tile stays interactive and asks for a password.
        for (size_t index = 0; index < credentials_.size(); ++index)
        {
            const bool wantsAutoLogon = credentials_[index]->WantsAutoLogon();
            DiagLog(L"Provider GetCredentialCount credential_index=%zu wantsAutoLogon=%u",
                    static_cast<size_t>(index), wantsAutoLogon ? 1u : 0u);
            if (wantsAutoLogon)
            {
                if (!*autoLogon)
                {
                    *defaultIndex = static_cast<DWORD>(index);
                    *autoLogon = TRUE;
                }
            }
        }
        return finish(S_OK);
    }

    HRESULT Provider::EnsureCredentials() noexcept
    {
        if (credentialsReady_ || !users_) return S_OK;

        bool registrationReady = false;
        bool hasRegisteredUser = false;
        std::wstring registeredUser;
        AcquireSRWLockShared(&registrationLock_);
        registrationReady = registrationLookupReady_;
        hasRegisteredUser = hasRegisteredUser_;
        try
        {
            if (hasRegisteredUser) registeredUser = registeredUser_;
        }
        catch (...)
        {
            ReleaseSRWLockShared(&registrationLock_);
            return E_OUTOFMEMORY;
        }
        ReleaseSRWLockShared(&registrationLock_);
        if (!registrationReady)
        {
            const HRESULT lookupResult = StartRegisteredUserLookup();
            return FAILED(lookupResult) ? lookupResult : S_OK;
        }

        DWORD userCount = 0;
        HRESULT hr = users_->GetCount(&userCount);
        if (FAILED(hr))
        {
            DiagLog(L"Provider enumerated_users_count=unavailable get_count_result=0x%08X",
                    static_cast<unsigned int>(hr));
            return hr;
        }
        DiagLog(L"Provider enumerated_users_count=%lu", userCount);

        std::vector<Credential*> created;
        try
        {
            created.reserve(userCount);
        }
        catch (...)
        {
            return E_OUTOFMEMORY;
        }

        for (DWORD index = 0; index < userCount; ++index)
        {
            ICredentialProviderUser* user = nullptr;
            hr = users_->GetAt(index, &user);
            if (FAILED(hr) || !user)
            {
                DiagLog(L"Provider user_index=%lu sid=<unavailable> name=<unavailable> credential_created=0 get_at_result=0x%08X",
                        index, static_cast<unsigned int>(FAILED(hr) ? hr : E_FAIL));
                for (Credential* credential : created)
                {
                    credential->SetOwner(nullptr);
                    credential->Release();
                }
                return FAILED(hr) ? hr : E_FAIL;
            }

            PWSTR sid = nullptr;
            PWSTR name = nullptr;
            const HRESULT sidResult = user->GetSid(&sid);
            const HRESULT nameResult = user->GetStringValue(
                PKEY_Identity_QualifiedUserName, &name);
            const auto logAndFreeUser = [&](bool credentialCreated) noexcept
            {
                LogEnumeratedUser(index, sid, sidResult, name, nameResult,
                                  credentialCreated);
                if (sid) CoTaskMemFree(sid);
                if (name) CoTaskMemFree(name);
                sid = nullptr;
                name = nullptr;
            };

            Credential* credential = new (std::nothrow) Credential();
            if (!credential)
            {
                logAndFreeUser(false);
                user->Release();
                for (Credential* previous : created)
                {
                    previous->SetOwner(nullptr);
                    previous->Release();
                }
                return E_OUTOFMEMORY;
            }

            credential->SetOwner(this);
            credential->SetUsageScenario(scenario_);
            credential->SetUserArray(users_);
            const HRESULT userResult = credential->SetCredentialUser(user);
            if (FAILED(userResult))
            {
                logAndFreeUser(false);
                user->Release();
                credential->SetOwner(nullptr);
                credential->Release();
                continue;
            }
            if (hasRegisteredUser && !credential->MatchesUser(registeredUser))
            {
                logAndFreeUser(false);
                user->Release();
                credential->SetOwner(nullptr);
                credential->Release();
                continue;
            }

            try
            {
                created.push_back(credential);
                logAndFreeUser(true);
            }
            catch (...)
            {
                logAndFreeUser(false);
                user->Release();
                credential->SetOwner(nullptr);
                credential->Release();
                for (Credential* previous : created)
                {
                    previous->SetOwner(nullptr);
                    previous->Release();
                }
                return E_OUTOFMEMORY;
            }
            user->Release();
        }

        credentials_.swap(created);
        credentialsReady_ = true;
        return S_OK;
    }

    HRESULT Provider::GetCredentialAt(DWORD index, ICredentialProviderCredential** credential)
    {
        if (!credential) return E_POINTER;
        *credential = nullptr;
        HRESULT hr = EnsureCredentials();
        if (FAILED(hr)) return hr;
        if (index >= credentials_.size()) return E_INVALIDARG;
        return credentials_[index]->QueryInterface(
            IID_ICredentialProviderCredential, reinterpret_cast<void**>(credential));
    }

    HRESULT Provider::SetUserArray(ICredentialProviderUserArray* users)
    {
        if (!users) return E_INVALIDARG;
        users->AddRef();
        ClearCredentials();
        credentialsReady_ = false;
        ICredentialProviderUserArray* previous = users_;
        users_ = users;
        if (previous) previous->Release();
        StartRegisteredUserLookup();
        return S_OK;
    }
}
