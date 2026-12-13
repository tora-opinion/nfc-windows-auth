#include "Credential.h"

#include "Diag.h"
#include "KerbPack.h"
#include "Module.h"
#include "PipeClient.h"
#include "Provider.h"
#include "Resource.h"
#include "StoredCredential.h"
#include "Strings.h"
#include "SubmitFlow.h"

#include <ntsecapi.h>
#include <propkey.h>
#include <sddl.h>
#include <shlwapi.h>
#include <algorithm>
#include <new>
#include <utility>

namespace NfcAuth
{
    namespace
    {
        // How long a spent tap keeps authorising this tile: long enough to
        // finish typing a password, short enough that walking away ends it.
        constexpr ULONGLONG kConsumedGraceMs = 60000;

        class SecureWString final
        {
        public:
            std::wstring value;
            ~SecureWString() { SecureZeroPassword(value); }
        };

        bool SplitIdentity(const std::wstring& identity, std::wstring* domain,
                           std::wstring* user)
        {
            if (!domain || !user || identity.empty() || identity.find(L'\0') != std::wstring::npos)
                return false;

            const size_t slash = identity.find(L'\\');
            if (slash != std::wstring::npos)
            {
                if (slash == 0 || slash + 1 == identity.size() ||
                    identity.find(L'\\', slash + 1) != std::wstring::npos) return false;
                *domain = identity.substr(0, slash);
                *user = identity.substr(slash + 1);
                return true;
            }

            // A UPN is passed through whole, with no domain. Its prefix need
            // not match the account's sAMAccountName and its suffix need not
            // name the account's domain, so splitting it here would hand LSA a
            // different account and reject a correct password.
            const size_t at = identity.find(L'@');
            if (at != std::wstring::npos &&
                (at == 0 || at + 1 == identity.size() ||
                 identity.find(L'@', at + 1) != std::wstring::npos))
                return false;

            domain->clear();
            *user = identity;
            return true;
        }

        std::wstring AccountLeaf(const std::wstring& accountName)
        {
            const size_t slash = accountName.find_last_of(L'\\');
            return slash == std::wstring::npos ? accountName : accountName.substr(slash + 1);
        }

        bool IsLocalAccountDomain(const std::wstring& domain) noexcept
        {
            if (domain.empty()) return false;
            if (CompareStringOrdinal(domain.c_str(), -1, L".", -1, TRUE) == CSTR_EQUAL ||
                CompareStringOrdinal(domain.c_str(), -1, L"MicrosoftAccount", -1, TRUE) == CSTR_EQUAL)
                return true;

            wchar_t machineName[MAX_COMPUTERNAME_LENGTH + 1] = {};
            DWORD machineNameChars = ARRAYSIZE(machineName);
            return GetComputerNameW(machineName, &machineNameChars) &&
                CompareStringOrdinal(domain.c_str(), -1, machineName, -1, TRUE) == CSTR_EQUAL;
        }

        bool MicrosoftAccountAliasMatches(const std::wstring& email,
                                          const std::wstring& account)
        {
            const size_t at = email.find(L'@');
            if (at == std::wstring::npos || at == 0) return false;
            const size_t dot = email.find(L'.');
            const size_t aliasLength = (dot != std::wstring::npos && dot < at) ? dot : at;
            return aliasLength != 0 && aliasLength < email.size() &&
                CompareStringOrdinal(email.data(), static_cast<int>(aliasLength),
                                     account.c_str(), -1, TRUE) == CSTR_EQUAL;
        }

        bool IdentityNamesAccount(const std::wstring& identity,
                                  const std::wstring& accountName)
        {
            if (identity.empty() || accountName.empty()) return false;
            std::wstring domain;
            std::wstring user;
            if (!SplitIdentity(identity, &domain, &user)) return false;
            std::wstring accountDomain;
            std::wstring account;
            if (!SplitIdentity(accountName, &accountDomain, &account))
                account = AccountLeaf(accountName);
            const bool sameAccountName =
                CompareStringOrdinal(user.c_str(), -1, account.c_str(), -1, TRUE) == CSTR_EQUAL;
            if (sameAccountName)
            {
                if (!domain.empty() && !accountDomain.empty() &&
                    CompareStringOrdinal(domain.c_str(), -1,
                                         accountDomain.c_str(), -1, TRUE) == CSTR_EQUAL)
                    return true;
                // A name without a domain is safe only when it names an
                // account owned by this machine, never a same-named domain user.
                if (domain.empty() && IsLocalAccountDomain(accountDomain)) return true;
            }

            // Windows exposes a Microsoft account as its email address while
            // the local SAM name can be shorter (for example, suger for
            // suger.sabu@outlook.jp). Accept that alias only for the already
            // SID-bound local account represented by this credential.
            const bool identityIsMicrosoftAccount =
                CompareStringOrdinal(domain.c_str(), -1, L"MicrosoftAccount", -1, TRUE) == CSTR_EQUAL;
            const bool accountIsMicrosoftAccount =
                CompareStringOrdinal(accountDomain.c_str(), -1, L"MicrosoftAccount", -1, TRUE) == CSTR_EQUAL;
            if (identityIsMicrosoftAccount && IsLocalAccountDomain(accountDomain))
                return MicrosoftAccountAliasMatches(user, account);
            if (accountIsMicrosoftAccount && domain.empty())
                return MicrosoftAccountAliasMatches(account, user);
            return false;
        }

        bool IdentityMatchesUser(const std::wstring& identity,
                                 const std::wstring& userIdentity,
                                 const std::wstring& userAccountName) noexcept
        {
            try
            {
                if (identity.empty()) return false;
                const bool sameIdentity =
                    CompareStringOrdinal(identity.c_str(), -1,
                                         userIdentity.c_str(), -1, TRUE) == CSTR_EQUAL;
                // Fully qualified names and UPNs are specific identities.
                // A matching bare name still needs a local-account check.
                if (sameIdentity &&
                    (identity.find(L'\\') != std::wstring::npos ||
                     identity.find(L'@') != std::wstring::npos))
                    return true;
                return IdentityNamesAccount(identity, userAccountName);
            }
            catch (...)
            {
                // Identity matching is security-sensitive. On allocation
                // failure, treat the identity as unrelated and reject it.
                return false;
            }
        }

        HRESULT LookupNegotiatePackage(ULONG* packageId) noexcept
        {
            if (!packageId) return E_POINTER;
            *packageId = 0;

            HANDLE lsa = nullptr;
            NTSTATUS status = LsaConnectUntrusted(&lsa);
            if (status != 0) return HRESULT_FROM_NT(status);
            if (!lsa) return E_FAIL;

            CHAR packageName[] = "Negotiate";
            LSA_STRING package{};
            package.Buffer = packageName;
            package.Length = static_cast<USHORT>(sizeof(packageName) - 1);
            package.MaximumLength = static_cast<USHORT>(sizeof(packageName));

            ULONG foundPackage = 0;
            status = LsaLookupAuthenticationPackage(lsa, &package, &foundPackage);
            const NTSTATUS deregisterStatus = LsaDeregisterLogonProcess(lsa);
            if (status != 0) return HRESULT_FROM_NT(status);
            if (deregisterStatus != 0) return HRESULT_FROM_NT(deregisterStatus);

            *packageId = foundPackage;
            return S_OK;
        }
    }

    Credential::Credential(std::shared_ptr<IAuthService> authService) noexcept
        : refCount_(1), authService_(std::move(authService)),
          lockInitialized_(FALSE), scenario_(CPUS_INVALID), users_(nullptr),
          events_(nullptr), eventsStream_(nullptr), workerEvents_(nullptr),
          pendingEvents_(nullptr), pendingEventsStream_(nullptr), owner_(nullptr),
          providerEventsStream_(nullptr), pendingProviderStream_(nullptr),
          workerProviderEvents_(nullptr), providerAdviseContext_(0),
          pendingProviderContext_(0), autoLogonArmed_(false),
          storedCredentialRejected_(false), consumedAt_(0), workerThreadId_(0),
          stopEvent_(nullptr), wakeEvent_(nullptr), pendingStopEvent_(nullptr),
          pendingWakeEvent_(nullptr), stopping_(true), workerRunning_(false),
          tapKnown_(false), tapTtlMs_(0), tapObservedAt_(0),
          consumeRequested_(false), consumeInFlight_(false), consumeDone_(false), consumeSucceeded_(false),
          consumed_(false), failureStatus_(false), passwordVisible_(false)
    {
        // The default service has module lifetime. Injected services are shared
        // with any helper that outlives GetSerialization.
        if (!authService_)
            authService_ = std::shared_ptr<IAuthService>(std::shared_ptr<IAuthService>{},
                                                         &DefaultAuthService());
        lockInitialized_ = InitializeCriticalSectionEx(&lock_, 0, 0) != FALSE;
        ModuleObjectCreated();
    }

    Credential::~Credential() noexcept
    {
        if (lockInitialized_)
        {
            EnterCriticalSection(&lock_);
            ClearPasswordLocked();
            ClearTapLocked();
            ICredentialProviderUserArray* users = users_;
            ICredentialProviderCredentialEvents* events = events_;
            ICredentialProviderCredentialEvents* workerEvents = workerEvents_;
            IStream* eventsStream = eventsStream_;
            ICredentialProviderCredentialEvents* pendingEvents = pendingEvents_;
            IStream* pendingEventsStream = pendingEventsStream_;
            IStream* providerStream = providerEventsStream_;
            IStream* pendingProviderStream = pendingProviderStream_;
            ICredentialProviderEvents* workerProviderEvents = workerProviderEvents_;
            providerEventsStream_ = nullptr;
            pendingProviderStream_ = nullptr;
            workerProviderEvents_ = nullptr;
            owner_ = nullptr;
            HANDLE pendingStopEvent = pendingStopEvent_;
            HANDLE pendingWakeEvent = pendingWakeEvent_;
            users_ = nullptr;
            events_ = nullptr;
            workerEvents_ = nullptr;
            eventsStream_ = nullptr;
            pendingEvents_ = nullptr;
            pendingEventsStream_ = nullptr;
            pendingStopEvent_ = nullptr;
            pendingWakeEvent_ = nullptr;
            LeaveCriticalSection(&lock_);
            if (users) users->Release();
            if (events) events->Release();
            if (workerEvents) workerEvents->Release();
            if (eventsStream) eventsStream->Release();
            if (pendingEvents) pendingEvents->Release();
            if (pendingEventsStream) pendingEventsStream->Release();
            if (providerStream) providerStream->Release();
            if (pendingProviderStream) pendingProviderStream->Release();
            if (workerProviderEvents) workerProviderEvents->Release();
            if (pendingStopEvent) CloseHandle(pendingStopEvent);
            if (pendingWakeEvent) CloseHandle(pendingWakeEvent);
            DeleteCriticalSection(&lock_);
        }
        ModuleObjectDestroyed();
    }

    HRESULT Credential::QueryInterface(REFIID riid, void** object)
    {
        if (!object) return E_POINTER;
        *object = nullptr;
        if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential)
            *object = static_cast<ICredentialProviderCredential*>(
                static_cast<ICredentialProviderCredential2*>(this));
        else if (riid == IID_IConnectableCredentialProviderCredential)
            *object = static_cast<IConnectableCredentialProviderCredential*>(this);
        else if (riid == IID_ICredentialProviderCredential2)
            *object = static_cast<ICredentialProviderCredential2*>(this);
        else
            return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }

    ULONG Credential::AddRef()
    {
        return static_cast<ULONG>(InterlockedIncrement(&refCount_));
    }

    ULONG Credential::Release()
    {
        const LONG refs = InterlockedDecrement(&refCount_);
        if (refs == 0) delete this;
        return static_cast<ULONG>(refs);
    }

    HRESULT Credential::GetUserSid(LPWSTR* sid)
    {
        if (!sid) return E_POINTER;
        *sid = nullptr;
        if (userSid_.empty()) return S_FALSE;
        return SHStrDupW(userSid_.c_str(), sid);
    }

    HRESULT Credential::Advise(ICredentialProviderCredentialEvents* events)
    {
        if (!events) return E_INVALIDARG;
        if (!lockInitialized_) return S_OK;

        EnterCriticalSection(&lock_);
        const bool workerAlreadyRunning = workerRunning_ && !stopping_;
        LeaveCriticalSection(&lock_);
        if (workerAlreadyRunning) UnAdvise();

        IStream* marshaledEvents = nullptr;
        const HRESULT marshalResult = CoMarshalInterThreadInterfaceInStream(
            IID_ICredentialProviderCredentialEvents, events, &marshaledEvents);
        if (FAILED(marshalResult))
        {
            if (marshaledEvents) marshaledEvents->Release();
            SetDisplayStatus(kStatusUnavailable, false);
            return S_OK;
        }

        // Optional: without it the tile still works, it just never submits by itself.
        IStream* marshaledProvider = nullptr;
        UINT_PTR providerContext = 0;
        Provider* owner = nullptr;
        EnterCriticalSection(&lock_);
        owner = owner_;
        if (owner) owner->AddRef();
        LeaveCriticalSection(&lock_);
        const HRESULT providerMarshalResult = owner
            ? owner->MarshalEventsForWorker(&marshaledProvider, &providerContext) : S_OK;
        if (owner) owner->Release();
        if (FAILED(providerMarshalResult))
        {
            if (marshaledProvider) marshaledProvider->Release();
            marshaledProvider = nullptr;
            providerContext = 0;
        }

        HANDLE stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE wakeEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (!stopEvent || !wakeEvent)
        {
            if (stopEvent) CloseHandle(stopEvent);
            if (wakeEvent) CloseHandle(wakeEvent);
            if (marshaledProvider) marshaledProvider->Release();
            if (marshaledEvents) marshaledEvents->Release();
            SetDisplayStatus(kStatusUnavailable, false);
            return S_OK;
        }

        events->AddRef();
        ICredentialProviderCredentialEvents* oldEvents = nullptr;
        IStream* oldStream = nullptr;
        ICredentialProviderCredentialEvents* stalePendingEvents = nullptr;
        IStream* stalePendingStream = nullptr;
        HANDLE stalePendingStopEvent = nullptr;
        HANDLE stalePendingWakeEvent = nullptr;
        EnterCriticalSection(&lock_);
        if (workerRunning_)
        {
            if (!stopping_ || pendingEvents_)
            {
                LeaveCriticalSection(&lock_);
                events->Release();
                marshaledEvents->Release();
                if (marshaledProvider) marshaledProvider->Release();
                CloseHandle(stopEvent);
                CloseHandle(wakeEvent);
                return E_PENDING;
            }
            pendingEvents_ = events;
            pendingEventsStream_ = marshaledEvents;
            pendingProviderStream_ = marshaledProvider;
            pendingProviderContext_ = providerContext;
            pendingStopEvent_ = stopEvent;
            pendingWakeEvent_ = wakeEvent;
            LeaveCriticalSection(&lock_);
            return S_OK;
        }
        oldEvents = events_;
        oldStream = eventsStream_;
        stalePendingEvents = pendingEvents_;
        stalePendingStream = pendingEventsStream_;
        stalePendingStopEvent = pendingStopEvent_;
        stalePendingWakeEvent = pendingWakeEvent_;
        pendingEvents_ = nullptr;
        pendingEventsStream_ = nullptr;
        pendingStopEvent_ = nullptr;
        pendingWakeEvent_ = nullptr;
        IStream* staleProviderStream = providerEventsStream_;
        IStream* stalePendingProviderStream = pendingProviderStream_;
        pendingProviderStream_ = nullptr;
        pendingProviderContext_ = 0;
        events_ = events;
        eventsStream_ = marshaledEvents;
        providerEventsStream_ = marshaledProvider;
        providerAdviseContext_ = providerContext;
        stopEvent_ = stopEvent;
        wakeEvent_ = wakeEvent;
        stopping_ = false;
        workerRunning_ = true;
        AddRef();
        ModuleWorkerStarted();
        LeaveCriticalSection(&lock_);
        if (oldEvents) oldEvents->Release();
        if (oldStream) oldStream->Release();
        if (stalePendingEvents) stalePendingEvents->Release();
        if (stalePendingStream) stalePendingStream->Release();
        if (staleProviderStream) staleProviderStream->Release();
        if (stalePendingProviderStream) stalePendingProviderStream->Release();
        if (stalePendingStopEvent) CloseHandle(stalePendingStopEvent);
        if (stalePendingWakeEvent) CloseHandle(stalePendingWakeEvent);

        HANDLE worker = CreateThread(nullptr, 0, WorkerEntry, this, 0, nullptr);
        if (!worker)
        {
            ModuleWorkerStopped();
            Release();
            EnterCriticalSection(&lock_);
            workerRunning_ = false;
            stopping_ = true;
            stopEvent_ = nullptr;
            wakeEvent_ = nullptr;
            IStream* unusedStream = eventsStream_;
            eventsStream_ = nullptr;
            IStream* unusedProviderStream = providerEventsStream_;
            providerEventsStream_ = nullptr;
            providerAdviseContext_ = 0;
            ICredentialProviderCredentialEvents* unusedEvents = events_;
            events_ = nullptr;
            LeaveCriticalSection(&lock_);
            CloseHandle(stopEvent);
            CloseHandle(wakeEvent);
            if (unusedProviderStream) unusedProviderStream->Release();
            if (unusedStream) unusedStream->Release();
            if (unusedEvents) unusedEvents->Release();
            SetDisplayStatus(kStatusUnavailable, false);
            return S_OK;
        }
        // The thread is detached here; its own COM reference keeps this object alive.
        CloseHandle(worker);
        return S_OK;
    }

    HRESULT Credential::UnAdvise()
    {
        if (!lockInitialized_) return S_OK;

        EnterCriticalSection(&lock_);
        stopping_ = true;
        HANDLE stopEvent = stopEvent_;
        if (stopEvent) SetEvent(stopEvent);
        ICredentialProviderCredentialEvents* events = events_;
        events_ = nullptr;
        IStream* eventsStream = eventsStream_;
        eventsStream_ = nullptr;
        ICredentialProviderCredentialEvents* pendingEvents = pendingEvents_;
        pendingEvents_ = nullptr;
        IStream* pendingEventsStream = pendingEventsStream_;
        pendingEventsStream_ = nullptr;
        IStream* pendingProviderStream = pendingProviderStream_;
        pendingProviderStream_ = nullptr;
        pendingProviderContext_ = 0;
        HANDLE pendingStopEvent = pendingStopEvent_;
        pendingStopEvent_ = nullptr;
        HANDLE pendingWakeEvent = pendingWakeEvent_;
        pendingWakeEvent_ = nullptr;
        // LogonUI un-advises and re-advises every tile after CredentialsChanged. An armed,
        // still-valid tap must survive that, otherwise auto sign-in is cancelled the moment
        // it is requested. It lapses on its own when the tap expires.
        if (!(autoLogonArmed_ && IsTapCurrentLocked(GetTickCount64())))
        {
            ClearPasswordLocked();
            ClearTapLocked();
        }
        failureStatus_ = false;
        LeaveCriticalSection(&lock_);
        if (events) events->Release();
        if (eventsStream) eventsStream->Release();
        if (pendingEvents) pendingEvents->Release();
        if (pendingEventsStream) pendingEventsStream->Release();
        if (pendingProviderStream) pendingProviderStream->Release();
        if (pendingStopEvent) CloseHandle(pendingStopEvent);
        if (pendingWakeEvent) CloseHandle(pendingWakeEvent);
        return S_OK;
    }

    void Credential::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario) noexcept
    {
        if (!lockInitialized_) return;
        EnterCriticalSection(&lock_);
        scenario_ = scenario;
        LeaveCriticalSection(&lock_);
    }

    void Credential::SetUserArray(ICredentialProviderUserArray* users) noexcept
    {
        if (users) users->AddRef();
        ICredentialProviderUserArray* previous = nullptr;
        if (lockInitialized_)
        {
            EnterCriticalSection(&lock_);
            previous = users_;
            users_ = users;
            LeaveCriticalSection(&lock_);
        }
        if (previous) previous->Release();
        if (!lockInitialized_ && users) users->Release();
    }

    HRESULT Credential::SetCredentialUser(ICredentialProviderUser* user) noexcept
    {
        if (!user) return E_INVALIDARG;

        PWSTR providedSid = nullptr;
        PWSTR qualifiedName = nullptr;
        HRESULT sidResult = user->GetSid(&providedSid);
        const HRESULT nameResult = user->GetStringValue(
            PKEY_Identity_QualifiedUserName, &qualifiedName);
        if (FAILED(sidResult) || !providedSid || FAILED(nameResult) || !qualifiedName)
        {
            if (providedSid) CoTaskMemFree(providedSid);
            if (qualifiedName) CoTaskMemFree(qualifiedName);
            return E_FAIL;
        }

        std::wstring identity;
        std::wstring accountName;
        std::wstring resolvedSid;
        PSID binarySid = nullptr;
        try
        {
            if (!ConvertStringSidToSidW(providedSid, &binarySid) ||
                !IsValidSid(binarySid))
            {
                LocalFree(binarySid);
                CoTaskMemFree(providedSid);
                CoTaskMemFree(qualifiedName);
                return E_INVALIDARG;
            }

            identity.assign(qualifiedName);
            if (identity.empty())
            {
                LocalFree(binarySid);
                CoTaskMemFree(providedSid);
                CoTaskMemFree(qualifiedName);
                return E_FAIL;
            }
            accountName = identity;
            resolvedSid = providedSid;

            LocalFree(binarySid);
            binarySid = nullptr;
            CoTaskMemFree(providedSid);
            providedSid = nullptr;
            CoTaskMemFree(qualifiedName);
            qualifiedName = nullptr;
            userIdentity_ = std::move(identity);
            userAccountName_ = std::move(accountName);
            userSid_ = std::move(resolvedSid);
            return S_OK;
        }
        catch (...)
        {
            if (binarySid) LocalFree(binarySid);
            if (providedSid) CoTaskMemFree(providedSid);
            if (qualifiedName) CoTaskMemFree(qualifiedName);
            return E_OUTOFMEMORY;
        }
    }

    bool Credential::MatchesUser(const std::wstring& identity) const noexcept
    {
        try
        {
            return IdentityMatchesUser(identity, userIdentity_, userAccountName_);
        }
        catch (...)
        {
            return false;
        }
    }

    HRESULT Credential::SetSelected(BOOL* autoLogon)
    {
        if (!autoLogon) return E_POINTER;
        *autoLogon = FALSE;
        return S_OK;
    }

    HRESULT Credential::SetDeselected()
    {
        if (lockInitialized_)
        {
            EnterCriticalSection(&lock_);
            ClearPasswordLocked();
            // Leaving the tile ends the attempt a spent tap authorised, so it
            // cannot be picked up again later from another sign-in option. An
            // armed auto sign-in is left alone: it is mid-flight and lapses on
            // its own.
            if (!autoLogonArmed_ && consumed_) ClearTapLocked();
            LeaveCriticalSection(&lock_);
        }
        return S_OK;
    }

    HRESULT Credential::GetFieldState(
        DWORD fieldId, CREDENTIAL_PROVIDER_FIELD_STATE* state,
        CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* interactiveState)
    {
        if (!state || !interactiveState) return E_POINTER;
        if (fieldId >= FieldCount) return E_INVALIDARG;

        *state = CPFS_DISPLAY_IN_SELECTED_TILE;
        *interactiveState = CPFIS_NONE;
        if (fieldId == FieldTileImage || fieldId == FieldLabel || fieldId == FieldStatus)
        {
            *state = CPFS_DISPLAY_IN_BOTH;
            return S_OK;
        }
        if (fieldId == FieldPassword)
        {
            bool visible = false;
            if (lockInitialized_)
            {
                EnterCriticalSection(&lock_);
                visible = passwordVisible_;
                LeaveCriticalSection(&lock_);
            }
            if (!visible)
            {
                *state = CPFS_HIDDEN;
                *interactiveState = CPFIS_DISABLED;
            }
            return S_OK;
        }
        return S_OK;
    }

    HRESULT Credential::GetStringValue(DWORD fieldId, LPWSTR* value)
    {
        if (!value) return E_POINTER;
        *value = nullptr;
        if (fieldId == FieldLabel) return SHStrDupW(kTileLabel, value);
        if (fieldId != FieldStatus && fieldId != FieldPassword) return E_INVALIDARG;
        if (!lockInitialized_)
            return SHStrDupW(fieldId == FieldStatus ? kStatusUnavailable : L"", value);

        EnterCriticalSection(&lock_);
        const wchar_t* source = nullptr;
        if (fieldId == FieldStatus)
            source = statusText_.empty() ? kStatusPrompt : statusText_.c_str();
        else
            source = password_.c_str();
        const HRESULT hr = SHStrDupW(source, value);
        LeaveCriticalSection(&lock_);
        return hr;
    }

    HRESULT Credential::GetBitmapValue(DWORD fieldId, HBITMAP* bitmap)
    {
        if (!bitmap) return E_POINTER;
        *bitmap = nullptr;
        if (fieldId != FieldTileImage) return E_INVALIDARG;

        int dpi = USER_DEFAULT_SCREEN_DPI;
        if (HDC screen = GetDC(nullptr))
        {
            const int reported = GetDeviceCaps(screen, LOGPIXELSX);
            if (reported > 0) dpi = reported;
            ReleaseDC(nullptr, screen);
        }

        const int resource = dpi >= USER_DEFAULT_SCREEN_DPI * 3 / 2
            ? IDB_NFC_TILE_192
            : IDB_NFC_TILE_128;

        // No LR_SHARED: the caller takes ownership of the handle and deletes it.
        auto* loaded = static_cast<HBITMAP>(LoadImageW(
            ModuleInstance(), MAKEINTRESOURCEW(resource), IMAGE_BITMAP, 0, 0,
            LR_CREATEDIBSECTION));
        if (!loaded)
        {
            const DWORD error = GetLastError();
            return HRESULT_FROM_WIN32(error ? error : ERROR_NOT_FOUND);
        }
        *bitmap = loaded;
        return S_OK;
    }

    HRESULT Credential::GetCheckboxValue(DWORD, BOOL*, LPWSTR*) { return E_NOTIMPL; }

    HRESULT Credential::GetSubmitButtonValue(DWORD fieldId, DWORD* adjacentTo)
    {
        if (!adjacentTo) return E_POINTER;
        if (fieldId != FieldSubmit) return E_INVALIDARG;
        *adjacentTo = FieldPassword;
        return S_OK;
    }

    HRESULT Credential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*) { return E_NOTIMPL; }
    HRESULT Credential::GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) { return E_NOTIMPL; }

    HRESULT Credential::SetStringValue(DWORD fieldId, LPCWSTR value)
    {
        if (fieldId != FieldPassword) return E_INVALIDARG;
        if (!value) return E_INVALIDARG;
        if (!lockInitialized_) return S_OK;
        try
        {
            EnterCriticalSection(&lock_);
            if (passwordVisible_)
            {
                ClearPasswordLocked();
                password_.assign(value);
            }
            else
            {
                ClearPasswordLocked();
            }
            LeaveCriticalSection(&lock_);
            return S_OK;
        }
        catch (...)
        {
            LeaveCriticalSection(&lock_);
            return E_OUTOFMEMORY;
        }
    }

    HRESULT Credential::SetCheckboxValue(DWORD, BOOL) { return E_NOTIMPL; }
    HRESULT Credential::SetComboBoxSelectedValue(DWORD, DWORD) { return E_NOTIMPL; }
    HRESULT Credential::CommandLinkClicked(DWORD) { return E_NOTIMPL; }

    void Credential::SetOwner(Provider* owner) noexcept
    {
        if (!lockInitialized_)
        {
            owner_ = owner;
            return;
        }
        EnterCriticalSection(&lock_);
        owner_ = owner;
        LeaveCriticalSection(&lock_);
    }

    bool Credential::WantsAutoLogon() noexcept
    {
        if (!lockInitialized_)
        {
            DiagLog(L"Credential WantsAutoLogon wants=0 autoLogonArmed=0 tapCurrent=0 passwordEmpty=1 lockInitialized=0");
            return false;
        }
        const ULONGLONG now = GetTickCount64();
        EnterCriticalSection(&lock_);
        const bool autoLogonArmed = autoLogonArmed_;
        const bool tapCurrent = IsTapCurrentLocked(now);
        const bool passwordEmpty = password_.empty();
        const bool wants = autoLogonArmed && tapCurrent && !passwordEmpty;
        LeaveCriticalSection(&lock_);
        DiagLog(L"Credential WantsAutoLogon wants=%u autoLogonArmed=%u tapCurrent=%u passwordEmpty=%u",
                wants ? 1u : 0u, autoLogonArmed ? 1u : 0u,
                tapCurrent ? 1u : 0u, passwordEmpty ? 1u : 0u);
        return wants;
    }

    // Worker-thread only: the sink is a proxy marshaled for this apartment.
    void Credential::RequestAutoLogon() noexcept
    {
        if (!lockInitialized_)
        {
            DiagLog(L"Credential RequestAutoLogon eventsSinkExisted=0 invoked=0 reason=lock_uninitialized");
            return;
        }
        ICredentialProviderEvents* events = nullptr;
        UINT_PTR context = 0;
        EnterCriticalSection(&lock_);
        if (!stopping_ && GetCurrentThreadId() == workerThreadId_)
        {
            events = workerProviderEvents_;
            context = providerAdviseContext_;
            if (events) events->AddRef();
        }
        LeaveCriticalSection(&lock_);
        DiagLog(L"Credential RequestAutoLogon eventsSinkExisted=%u invoked=%u",
                events ? 1u : 0u, events ? 1u : 0u);
        if (!events) return;
        DiagLog(L"Credential CredentialsChanged invoking=1 source=RequestAutoLogon");
        events->CredentialsChanged(context);
        events->Release();
    }

    // Caller holds lock_. Arms only when the stored credential belongs to the
    // very account the tapped card is registered against.
    bool Credential::ArmAutoLogonLocked(const std::wstring& tapUser,
                                        const std::wstring& storedUser,
                                        const std::wstring& storedPassword) noexcept
    {
        const bool tapMatchesTile = IdentityMatchesUser(
            tapUser, userIdentity_, userAccountName_);
        const bool storedMatchesTile = IdentityMatchesUser(
            storedUser, userIdentity_, userAccountName_);
        const bool tapMatchesStored = IdentityMatchesUser(
            tapUser, storedUser, userAccountName_);
        DiagLog(L"ArmAutoLogon storedCredentialRejected=%u tapUser_=%s storedUser=%s userIdentity_=%s userAccountName_=%s IdentityMatchesUser_tapUser_userIdentity=%u IdentityMatchesUser_storedUser_userIdentity=%u IdentityMatchesUser_tapUser_storedUser=%u",
                storedCredentialRejected_ ? 1u : 0u,
                tapUser_.c_str(), storedUser.c_str(), userIdentity_.c_str(),
                userAccountName_.c_str(), tapMatchesTile ? 1u : 0u,
                storedMatchesTile ? 1u : 0u, tapMatchesStored ? 1u : 0u);

        if (storedCredentialRejected_) return false;
        if (tapUser.empty() || storedUser.empty() || storedPassword.empty()) return false;
        if (!tapMatchesTile || !storedMatchesTile || !tapMatchesStored)
            return false;
        try
        {
            password_ = storedPassword;
        }
        catch (...)
        {
            ClearPasswordLocked();
            return false;
        }
        autoLogonArmed_ = true;
        return true;
    }

    bool Credential::IsTapCurrentLocked(ULONGLONG now) const noexcept
    {
        if (!tapKnown_) return false;
        if (consumed_)
        {
            // The token is spent, so its TTL no longer applies, but the
            // authorisation it granted still has to lapse. Without this, a tap
            // consumed by one submit would keep authorising this tile for as
            // long as the lock screen stayed up.
            return now >= consumedAt_ && now - consumedAt_ < kConsumedGraceMs;
        }
        return now >= tapObservedAt_ && now - tapObservedAt_ < tapTtlMs_;
    }

    void Credential::ClearTapLocked() noexcept
    {
        autoLogonArmed_ = false;
        consumedAt_ = 0;
        tapKnown_ = false;
        tapUser_.clear();
        tapNonce_.clear();
        tapTtlMs_ = 0;
        tapObservedAt_ = 0;
        consumeRequested_ = false;
        consumeInFlight_ = false;
        requestedNonce_.clear();
        timedOutConsume_.reset();
        consumeDone_ = false;
        consumeSucceeded_ = false;
        consumed_ = false;
        passwordVisible_ = false;
    }

    void Credential::ClearPasswordLocked() noexcept
    {
        SecureZeroPassword(password_);
        password_.clear();
    }

    void Credential::NotifyFields(const std::wstring& status, bool passwordVisible, bool) noexcept
    {
        ICredentialProviderCredentialEvents* events = nullptr;
        if (!lockInitialized_) return;
        EnterCriticalSection(&lock_);
        if (!stopping_)
            events = GetCurrentThreadId() == workerThreadId_ ? workerEvents_ : events_;
        if (events) events->AddRef();
        LeaveCriticalSection(&lock_);
        if (!events) return;

        auto* credential = static_cast<ICredentialProviderCredential*>(
            static_cast<ICredentialProviderCredential2*>(this));
        events->SetFieldString(credential, FieldStatus, status.c_str());
        events->SetFieldState(credential, FieldPassword,
            passwordVisible ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN);
        events->SetFieldInteractiveState(credential, FieldPassword,
            passwordVisible ? CPFIS_NONE : CPFIS_DISABLED);
        events->Release();
    }

    void Credential::SetDisplayStatus(const wchar_t* text, bool passwordVisible) noexcept
    {
        if (!lockInitialized_ || !text) return;
        std::wstring status;
        bool changed = false;
        try
        {
            EnterCriticalSection(&lock_);
            changed = statusText_ != text || passwordVisible_ != passwordVisible;
            statusText_ = text;
            passwordVisible_ = passwordVisible;
            status = statusText_;
            LeaveCriticalSection(&lock_);
        }
        catch (...)
        {
            LeaveCriticalSection(&lock_);
            return;
        }
        if (changed) NotifyFields(status, passwordVisible, true);
    }

    void Credential::ApplyStatusResult(PipeResult result) noexcept
    {
        if (result.kind == PipeResultKind::Tap && !result.user.empty() &&
            !IdentityMatchesUser(result.user, userIdentity_, userAccountName_))
        {
            bool changed = false;
            std::wstring status;
            try
            {
                EnterCriticalSection(&lock_);
                changed = statusText_ != kStatusPasswordRequired || tapKnown_ ||
                    autoLogonArmed_ || !passwordVisible_ || !password_.empty();
                ClearTapLocked();
                ClearPasswordLocked();
                failureStatus_ = false;
                statusText_ = kStatusPasswordRequired;
                passwordVisible_ = true;
                status = statusText_;
                LeaveCriticalSection(&lock_);
            }
            catch (...)
            {
                LeaveCriticalSection(&lock_);
                return;
            }
            if (changed) NotifyFields(status, true, true);
            return;
        }

        bool changed = false;
        bool visible = false;
        bool armed = false;
        bool preserveArmedTap = false;
        std::wstring status;

        // Arm each tap at most once. A status poll keeps reporting the same live
        // tap every cycle, so re-arming here would both re-read the credential
        // needlessly and resurrect an arm that ReportResult had just disarmed
        // after LSA rejected it, retrying a bad password until the tap expired.
        bool armAttempt = false;
        std::wstring storedUser;
        SecureWString storedPassword;
        bool storedCredentialLoaded = false;
        DWORD storedCredentialError = ERROR_SUCCESS;
        if (result.kind == PipeResultKind::Tap && !result.nonce.empty() &&
            result.nonce != armAttemptedNonce_)
        {
            armAttempt = true;
            try
            {
                armAttemptedNonce_ = result.nonce;
            }
            catch (...)
            {
                armAttemptedNonce_.clear();
                armAttempt = false;
            }
            // Read outside the lock: it touches the disk and DPAPI, and
            // GetSerialization must not block behind that on the UI thread.
            if (armAttempt)
            {
                SetLastError(ERROR_SUCCESS);
                storedCredentialLoaded = LoadStoredCredential(
                    &storedUser, &storedPassword.value);
                storedCredentialError = GetLastError();
                DiagLog(L"Credential stored_credential_loaded=%u get_last_error=%lu storedUser=%s",
                        storedCredentialLoaded ? 1u : 0u, storedCredentialError,
                        storedUser.c_str());
                if (!storedCredentialLoaded)
                {
                    storedUser.clear();
                    storedPassword.value.clear();
                }
            }
        }

        try
        {
            if (!lockInitialized_) return;
            EnterCriticalSection(&lock_);
            const std::wstring oldStatus = statusText_;
            const bool oldVisible = passwordVisible_;
            if (result.kind == PipeResultKind::Tap)
            {
                preserveArmedTap = ShouldPreserveArmedTap(
                    autoLogonArmed_, IsTapCurrentLocked(GetTickCount64()),
                    tapNonce_, std::string_view(result.nonce));
                if (!tapKnown_ || tapNonce_ != result.nonce)
                {
                    ClearPasswordLocked();
                    autoLogonArmed_ = false;
                    consumeRequested_ = false;
                    consumeInFlight_ = false;
                    requestedNonce_.clear();
                    timedOutConsume_.reset();
                    consumeDone_ = false;
                    consumeSucceeded_ = false;
                    consumed_ = false;
                    failureStatus_ = false;
                }
                tapKnown_ = true;
                tapUser_ = std::move(result.user);
                tapNonce_ = std::move(result.nonce);
                tapTtlMs_ = result.ttlMs;
                tapObservedAt_ = GetTickCount64();
                if (armAttempt && tapNonce_ == armAttemptedNonce_ &&
                    ArmAutoLogonLocked(tapUser_, storedUser, storedPassword.value))
                {
                    passwordVisible_ = false;
                    statusText_ = kStatusSigningIn;
                    armed = true;
                }
                else if (preserveArmedTap)
                {
                    // Repeated status polls refresh the live tap but must not
                    // replace the in-flight auto-logon presentation.
                }
                else
                {
                    passwordVisible_ = true;
                    statusText_ = kStatusAuthenticated;
                }
            }
            else if (result.kind == PipeResultKind::NoTap)
            {
                preserveArmedTap = ShouldPreserveArmedTap(
                    autoLogonArmed_, IsTapCurrentLocked(GetTickCount64()),
                    tapNonce_, std::nullopt);
                if (preserveArmedTap)
                {
                    // A transient empty poll cannot revoke a still-live arm.
                }
                else if (consumed_ && tapKnown_)
                {
                    statusText_ = kStatusAuthenticated;
                    passwordVisible_ = true;
                }
                else
                {
                    ClearTapLocked();
                    ClearPasswordLocked();
                    if (!failureStatus_) statusText_ = kStatusPrompt;
                }
            }
            else
            {
                preserveArmedTap = ShouldPreserveArmedTap(
                    autoLogonArmed_, IsTapCurrentLocked(GetTickCount64()),
                    tapNonce_, std::nullopt);
                if (preserveArmedTap)
                {
                    // Service loss cannot revoke a still-live arm.
                }
                else if (consumed_ && tapKnown_)
                {
                    statusText_ = kStatusAuthenticated;
                    passwordVisible_ = true;
                }
                else
                {
                    ClearTapLocked();
                    ClearPasswordLocked();
                    if (!failureStatus_) statusText_ = kStatusUnavailable;
                }
            }
            visible = passwordVisible_;
            status = statusText_;
            changed = oldStatus != statusText_ || oldVisible != passwordVisible_;
            LeaveCriticalSection(&lock_);
        }
        catch (...)
        {
            LeaveCriticalSection(&lock_);
            return;
        }
        if (changed) NotifyFields(status, visible, true);
        if (armed) RequestAutoLogon();
    }

    bool Credential::ApplyConsumeResultLocked(const std::string& nonce, const PipeResult& result)
    {
        // The tap may have been replaced while the pipe call ran without lock_.
        if (!tapKnown_ || tapNonce_ != nonce || !consumeInFlight_ || requestedNonce_ != nonce)
            return false;

        consumeRequested_ = false;
        consumeInFlight_ = false;
        requestedNonce_.clear();
        consumeDone_ = true;
        consumeSucceeded_ = IsConsumeAccepted(result);
        consumed_ = consumeSucceeded_;
        if (consumed_)
        {
            consumedAt_ = GetTickCount64();
            failureStatus_ = false;
            statusText_ = autoLogonArmed_ ? kStatusSigningIn : kStatusAuthenticated;
            passwordVisible_ = !autoLogonArmed_;
        }
        else if (result.kind == PipeResultKind::ServiceUnavailable &&
                 ShouldPreserveArmedTap(autoLogonArmed_, IsTapCurrentLocked(GetTickCount64()),
                                        tapNonce_, std::string_view(nonce)))
        {
            consumeDone_ = false;
            failureStatus_ = false;
            statusText_ = kStatusSigningIn;
            passwordVisible_ = false;
        }
        else
        {
            failureStatus_ = true;
            ClearPasswordLocked();
            ClearTapLocked();
            statusText_ = result.kind == PipeResultKind::ServiceUnavailable
                ? kStatusUnavailable : kStatusAuthenticationFailed;
        }
        return true;
    }

    void Credential::ApplyConsumeResult(const std::string& nonce, PipeResult result) noexcept
    {
        bool changed = false;
        bool visible = false;
        bool resumeAutoLogon = false;
        std::wstring status;
        try
        {
            if (!lockInitialized_) return;
            EnterCriticalSection(&lock_);
            const std::wstring oldStatus = statusText_;
            const bool oldVisible = passwordVisible_;
            if (ApplyConsumeResultLocked(nonce, result))
            {
                resumeAutoLogon = consumed_ && autoLogonArmed_;
                visible = passwordVisible_;
                status = statusText_;
                changed = oldStatus != statusText_ || oldVisible != passwordVisible_;
            }
            LeaveCriticalSection(&lock_);
        }
        catch (...)
        {
            LeaveCriticalSection(&lock_);
            return;
        }
        if (changed) NotifyFields(status, visible, true);
        if (resumeAutoLogon) RequestAutoLogon();
    }

    /*
     * Worker ownership: Advise adds one credential reference before creating the thread and
     * detaches its handle. UnAdvise only marks stopping and drops the UI sink; the worker owns
     * its marshaled sink and wait handles until cleanup. WorkerEntry starts any queued advise
     * only after cleanup, then releases its reference as its final object access.
     */
    DWORD WINAPI Credential::WorkerEntry(void* context) noexcept
    {
        auto* self = static_cast<Credential*>(context);
        if (self)
        {
            self->Worker();
            self->StartPendingWorker();
            // Cleanup and queued-start member access are complete before this release.
            self->Release();
            ModuleWorkerStopped();
        }
        return 0;
    }

    void Credential::Worker() noexcept
    {
        const HRESULT comResult = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        IStream* marshaledEvents = nullptr;
        IStream* marshaledProvider = nullptr;
        EnterCriticalSection(&lock_);
        marshaledEvents = eventsStream_;
        eventsStream_ = nullptr;
        marshaledProvider = providerEventsStream_;
        providerEventsStream_ = nullptr;
        workerThreadId_ = GetCurrentThreadId();
        LeaveCriticalSection(&lock_);

        ICredentialProviderEvents* workerProviderEvents = nullptr;
        if (marshaledProvider)
        {
            if (SUCCEEDED(comResult))
            {
                if (FAILED(CoGetInterfaceAndReleaseStream(marshaledProvider,
                        IID_ICredentialProviderEvents,
                        reinterpret_cast<void**>(&workerProviderEvents))) && workerProviderEvents)
                {
                    workerProviderEvents->Release();
                    workerProviderEvents = nullptr;
                }
            }
            else
            {
                marshaledProvider->Release();
            }
        }
        EnterCriticalSection(&lock_);
        workerProviderEvents_ = workerProviderEvents;
        LeaveCriticalSection(&lock_);

        ICredentialProviderCredentialEvents* workerEvents = nullptr;
        if (marshaledEvents)
        {
            if (SUCCEEDED(comResult))
            {
                const HRESULT unmarshalResult = CoGetInterfaceAndReleaseStream(marshaledEvents,
                    IID_ICredentialProviderCredentialEvents,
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
        EnterCriticalSection(&lock_);
        workerEvents_ = workerEvents;
        LeaveCriticalSection(&lock_);
        if (!workerEvents) SetDisplayStatus(kStatusUnavailable, false);

        for (;;)
        {
            HANDLE stopEvent = nullptr;
            HANDLE wakeEvent = nullptr;
            bool stop = false;
            bool consume = false;
            std::string nonce;
            try
            {
                EnterCriticalSection(&lock_);
                stopEvent = stopEvent_;
                wakeEvent = wakeEvent_;
                stop = stopping_ || !workerRunning_ || !stopEvent;
                if (!stop && consumeRequested_)
                {
                    consume = true;
                    nonce = requestedNonce_;
                    consumeRequested_ = false;
                    consumeInFlight_ = true;
                }
                LeaveCriticalSection(&lock_);
            }
            catch (...)
            {
                LeaveCriticalSection(&lock_);
                stop = true;
            }
            if (stop) break;

            if (consume)
            {
                PipeResult consumed = authService_->Consume(nonce);
                ApplyConsumeResult(nonce, std::move(consumed));

                EnterCriticalSection(&lock_);
                stop = stopping_;
                LeaveCriticalSection(&lock_);
                if (stop) break;
            }

            PipeResult status = authService_->QueryStatus();
            ApplyStatusResult(std::move(status));

            HANDLE handles[2] = { stopEvent, wakeEvent };
            const DWORD count = wakeEvent ? 2 : 1;
            const DWORD wait = WaitForMultipleObjects(count, handles, FALSE, 500);
            if (wait == WAIT_OBJECT_0) break;
        }
        EnterCriticalSection(&lock_);
        workerEvents = workerEvents_;
        workerEvents_ = nullptr;
        ICredentialProviderEvents* providerEvents = workerProviderEvents_;
        workerProviderEvents_ = nullptr;
        IStream* remainingProviderStream = providerEventsStream_;
        providerEventsStream_ = nullptr;
        providerAdviseContext_ = 0;
        workerThreadId_ = 0;
        HANDLE stopEvent = stopEvent_;
        HANDLE wakeEvent = wakeEvent_;
        IStream* remainingStream = eventsStream_;
        stopEvent_ = nullptr;
        wakeEvent_ = nullptr;
        eventsStream_ = nullptr;
        workerRunning_ = false;
        LeaveCriticalSection(&lock_);
        if (workerEvents) workerEvents->Release();
        if (providerEvents) providerEvents->Release();
        if (remainingStream) remainingStream->Release();
        if (remainingProviderStream) remainingProviderStream->Release();
        if (stopEvent) CloseHandle(stopEvent);
        if (wakeEvent) CloseHandle(wakeEvent);
        if (SUCCEEDED(comResult)) CoUninitialize();
    }

    void Credential::StartPendingWorker() noexcept
    {
        HANDLE stopEvent = nullptr;
        HANDLE wakeEvent = nullptr;
        EnterCriticalSection(&lock_);
        if (!workerRunning_ && stopping_ && pendingEvents_)
        {
            events_ = pendingEvents_;
            eventsStream_ = pendingEventsStream_;
            providerEventsStream_ = pendingProviderStream_;
            providerAdviseContext_ = pendingProviderContext_;
            stopEvent_ = pendingStopEvent_;
            wakeEvent_ = pendingWakeEvent_;
            pendingEvents_ = nullptr;
            pendingEventsStream_ = nullptr;
            pendingProviderStream_ = nullptr;
            pendingProviderContext_ = 0;
            pendingStopEvent_ = nullptr;
            pendingWakeEvent_ = nullptr;
            stopEvent = stopEvent_;
            wakeEvent = wakeEvent_;
            stopping_ = false;
            workerRunning_ = true;
            AddRef();
            ModuleWorkerStarted();
        }
        LeaveCriticalSection(&lock_);
        if (!stopEvent) return;

        HANDLE worker = CreateThread(nullptr, 0, WorkerEntry, this, 0, nullptr);
        if (worker)
        {
            CloseHandle(worker);
            return;
        }

        ModuleWorkerStopped();
        Release();
        EnterCriticalSection(&lock_);
        ICredentialProviderCredentialEvents* unusedEvents = events_;
        IStream* unusedStream = eventsStream_;
        IStream* unusedProviderStream = providerEventsStream_;
        const bool ownsEvents = stopEvent_ == stopEvent;
        if (ownsEvents)
        {
            events_ = nullptr;
            eventsStream_ = nullptr;
            providerEventsStream_ = nullptr;
            providerAdviseContext_ = 0;
            stopEvent_ = nullptr;
            wakeEvent_ = nullptr;
            workerRunning_ = false;
            stopping_ = true;
        }
        LeaveCriticalSection(&lock_);
        if (ownsEvents)
        {
            if (unusedEvents) unusedEvents->Release();
            if (unusedStream) unusedStream->Release();
            if (unusedProviderStream) unusedProviderStream->Release();
            if (stopEvent) CloseHandle(stopEvent);
            if (wakeEvent) CloseHandle(wakeEvent);
        }
        SetDisplayStatus(kStatusUnavailable, false);
    }

    HRESULT Credential::SetOptionalStatus(LPWSTR* statusText,
                                           CREDENTIAL_PROVIDER_STATUS_ICON* statusIcon,
                                           const wchar_t* text) noexcept
    {
        if (statusText) *statusText = nullptr;
        if (statusIcon)
        {
            const std::wstring_view value = text ? std::wstring_view(text) : std::wstring_view();
            const bool informational = value == kStatusPrompt || value == kStatusChecking ||
                                       value == kStatusAuthenticated || value == kStatusPasswordRequired ||
                                       value == kStatusSigningIn;
            *statusIcon = informational ? CPSI_NONE : CPSI_ERROR;
        }
        if (statusText && text) SHStrDupW(text, statusText);
        return S_OK;
    }

    HRESULT Credential::GetSerialization(
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* response,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* serialization,
        LPWSTR* statusText, CREDENTIAL_PROVIDER_STATUS_ICON* statusIcon)
    {
        DiagLog(L"Credential GetSerialization entry response_ptr=%u serialization_ptr=%u statusText_ptr=%u statusIcon_ptr=%u",
                response ? 1u : 0u, serialization ? 1u : 0u,
                statusText ? 1u : 0u, statusIcon ? 1u : 0u);
        if (response) *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        if (serialization) ZeroMemory(serialization, sizeof(*serialization));
        if (statusText) *statusText = nullptr;
        if (statusIcon) *statusIcon = CPSI_NONE;
        const auto finish = [&](HRESULT result, const wchar_t* reason) noexcept
        {
            const int responseValue = response ? static_cast<int>(*response) : -1;
            DiagLog(L"Credential GetSerialization exit response=%d hr=0x%08X reason=%s",
                    responseValue, static_cast<unsigned int>(result), reason);
            return result;
        };
        if (!response || !serialization || !statusText || !statusIcon)
            return finish(E_POINTER, L"invalid_arguments");
        if (!lockInitialized_)
            return finish(SetOptionalStatus(statusText, statusIcon, kStatusUnavailable),
                          L"lock_uninitialized");

        SecureWString password;
        std::wstring identity;
        CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario = CPUS_INVALID;
        std::string selectedNonce;
        bool tapExpired = false;
        bool passwordMissing = false;
        std::wstring currentStatus;
        const ULONGLONG now = GetTickCount64();

        try
        {
            EnterCriticalSection(&lock_);
            if (!IsTapCurrentLocked(now))
            {
                ClearTapLocked();
                ClearPasswordLocked();
                if (!failureStatus_) statusText_ = kStatusPrompt;
                currentStatus = statusText_;
                tapExpired = true;
            }
            else if (password_.empty())
            {
                passwordMissing = true;
            }
            else
            {
                identity = userIdentity_.empty() ? userAccountName_ : userIdentity_;
                selectedNonce = tapNonce_;
            }
            LeaveCriticalSection(&lock_);
        }
        catch (...)
        {
            LeaveCriticalSection(&lock_);
            SetDisplayStatus(kStatusSerializationFailed, false);
            return finish(SetOptionalStatus(statusText, statusIcon, kStatusSerializationFailed),
                          L"tap_snapshot_exception");
        }

        if (tapExpired)
        {
            NotifyFields(currentStatus, false, true);
            return finish(SetOptionalStatus(statusText, statusIcon,
                currentStatus.empty() ? kStatusPrompt : currentStatus.c_str()), L"tap_expired");
        }
        if (passwordMissing)
            return finish(SetOptionalStatus(statusText, statusIcon, kStatusPasswordRequired),
                          L"password_missing");

        if (identity.empty())
        {
            SetDisplayStatus(kStatusUserMissing, false);
            return finish(SetOptionalStatus(statusText, statusIcon, kStatusUserMissing),
                          L"user_missing");
        }

        SubmitAction action = SubmitAction::NoTap;
        bool notify = false;
        bool visible = false;
        bool readyToSerialize = false;
        try
        {
            EnterCriticalSection(&lock_);
            if (!IsTapCurrentLocked(GetTickCount64()) || tapNonce_ != selectedNonce)
            {
                currentStatus = failureStatus_ && !statusText_.empty()
                    ? statusText_ : std::wstring(kStatusPrompt);
                action = SubmitAction::NoTap;
            }
            else
            {
                SubmitSnapshot snapshot;
                snapshot.tapCurrent = true;
                snapshot.passwordPresent = !password_.empty();
                snapshot.autoLogonArmed = autoLogonArmed_;
                snapshot.consumed = consumed_;
                snapshot.consumeDone = consumeDone_;
                snapshot.consumeSucceeded = consumeSucceeded_;
                snapshot.consumeRequested = consumeRequested_;
                snapshot.consumeInFlight = consumeInFlight_;
                snapshot.currentNonce = tapNonce_;
                snapshot.pendingNonce = requestedNonce_;
                if (!timedOutConsume_.expired())
                {
                    snapshot.consumeInFlight = true;
                    snapshot.pendingNonce = tapNonce_;
                }
                SubmitDecision decision = DecideSubmission(snapshot);
                action = decision.action;

                switch (action)
                {
                case SubmitAction::NoTap:
                    currentStatus = kStatusPrompt;
                    break;
                case SubmitAction::PasswordRequired:
                    currentStatus = kStatusPasswordRequired;
                    break;
                case SubmitAction::RequestConsume:
                    consumeRequested_ = true;
                    consumeInFlight_ = false;
                    requestedNonce_ = std::move(decision.nonce);
                    statusText_ = kStatusChecking;
                    currentStatus = statusText_;
                    notify = true;
                    if (wakeEvent_) SetEvent(wakeEvent_);
                    break;
                case SubmitAction::WaitForConsume:
                    currentStatus = autoLogonArmed_ ? kStatusSigningIn :
                        (statusText_.empty() ? kStatusChecking : statusText_);
                    break;
                case SubmitAction::ConsumeFailed:
                    currentStatus = statusText_.empty()
                        ? kStatusAuthenticationFailed : statusText_;
                    break;
                case SubmitAction::ConsumeSynchronously:
                {
                    // Claim this nonce before releasing the lock. The worker only
                    // takes queued requests and a concurrent submit sees it in flight.
                    requestedNonce_ = std::move(decision.nonce);
                    consumeRequested_ = false;
                    consumeInFlight_ = true;
                    LeaveCriticalSection(&lock_);
                    const auto attempt = ConsumeOnHelperThread(authService_, selectedNonce);
                    const PipeResult& result = attempt.result;
                    DiagLog(L"Credential GetSerialization sync_consume kind=%d accepted=%u",
                            static_cast<int>(result.kind), IsConsumeAccepted(result) ? 1u : 0u);
                    EnterCriticalSection(&lock_);

                    if (!ApplyConsumeResultLocked(selectedNonce, result))
                    {
                        action = SubmitAction::NoTap;
                        currentStatus = statusText_;
                        break;
                    }
                    if (!consumed_)
                    {
                        if (autoLogonArmed_) timedOutConsume_ = attempt.pending;
                        action = SubmitAction::ConsumeFailed;
                        currentStatus = statusText_;
                        notify = failureStatus_;
                        break;
                    }
                    // A disconnect or deselection may have cleared the password.
                    if (!autoLogonArmed_ || password_.empty())
                    {
                        ClearPasswordLocked();
                        ClearTapLocked();
                        action = SubmitAction::NoTap;
                        statusText_ = failureStatus_ ? kStatusAuthenticationFailed : kStatusPrompt;
                        currentStatus = statusText_;
                        notify = true;
                        break;
                    }
                    decision.action = SubmitAction::Serialize;
                    action = decision.action;
                }
                [[fallthrough]];
                case SubmitAction::Serialize:
                    if (!TakePasswordForSerialization(decision, password_, &password.value))
                    {
                        ClearPasswordLocked();
                        statusText_ = kStatusSerializationFailed;
                        currentStatus = statusText_;
                        action = SubmitAction::ConsumeFailed;
                        notify = true;
                        break;
                    }
                    scenario = scenario_;
                    ClearTapLocked();
                    statusText_ = kStatusPrompt;
                    currentStatus = statusText_;
                    readyToSerialize = true;
                    notify = true;
                    break;
                }
                visible = passwordVisible_;
            }
            LeaveCriticalSection(&lock_);
        }
        catch (...)
        {
            LeaveCriticalSection(&lock_);
            SetDisplayStatus(kStatusSerializationFailed, false);
            return finish(SetOptionalStatus(statusText, statusIcon, kStatusSerializationFailed),
                          L"submit_decision_exception");
        }

        if (!readyToSerialize)
        {
            if (notify) NotifyFields(currentStatus, visible, true);
            switch (action)
            {
            case SubmitAction::PasswordRequired:
                return finish(SetOptionalStatus(statusText, statusIcon, kStatusPasswordRequired),
                              L"submit_password_required");
            case SubmitAction::ConsumeSynchronously:
            case SubmitAction::ConsumeFailed:
                return finish(SetOptionalStatus(statusText, statusIcon,
                    currentStatus.empty() ? kStatusAuthenticationFailed : currentStatus.c_str()),
                    L"submit_consume_failed");
            case SubmitAction::WaitForConsume:
                return finish(SetOptionalStatus(statusText, statusIcon,
                    currentStatus.empty() ? kStatusChecking : currentStatus.c_str()),
                    L"submit_wait_for_consume");
            case SubmitAction::RequestConsume:
                // Manual entry queues consume on the first press and serializes on the next.
                return finish(SetOptionalStatus(statusText, statusIcon, kStatusChecking),
                              L"submit_request_consume");
            case SubmitAction::NoTap:
                return finish(SetOptionalStatus(statusText, statusIcon,
                    currentStatus.empty() ? kStatusPrompt : currentStatus.c_str()),
                    L"submit_no_tap");
            case SubmitAction::Serialize:
                break;
            }
        }

        std::wstring domain;
        std::wstring user;
        bool splitOk = false;
        try { splitOk = SplitIdentity(identity, &domain, &user); }
        catch (...) { splitOk = false; }
        if (!splitOk)
        {
            SetDisplayStatus(kStatusUserMissing, false);
            return finish(SetOptionalStatus(statusText, statusIcon, kStatusUserMissing),
                          L"identity_split_failed");
        }

        BYTE* buffer = nullptr;
        ULONG bufferSize = 0;
        const KerbScenario kerbScenario = scenario == CPUS_UNLOCK_WORKSTATION
            ? KerbScenario::Unlock : KerbScenario::Logon;
        const HRESULT packResult = PackKerbLogon(domain, user, password.value,
                                                   kerbScenario, &buffer, &bufferSize);
        SecureZeroPassword(password.value);
        if (FAILED(packResult))
        {
            SetDisplayStatus(kStatusSerializationFailed, false);
            return finish(SetOptionalStatus(statusText, statusIcon, kStatusSerializationFailed),
                          L"kerberos_pack_failed");
        }

        ULONG packageId = 0;
        const HRESULT packageResult = LookupNegotiatePackage(&packageId);
        if (FAILED(packageResult))
        {
            SecureFreeKerbBuffer(buffer, bufferSize);
            SetDisplayStatus(kStatusSerializationFailed, false);
            return finish(SetOptionalStatus(statusText, statusIcon, kStatusSerializationFailed),
                          L"negotiate_package_failed");
        }

        serialization->ulAuthenticationPackage = packageId;
        serialization->cbSerialization = bufferSize;
        serialization->rgbSerialization = buffer;
        serialization->clsidCredentialProvider = CLSID_NfcCredentialProvider;
        *response = CPGSR_RETURN_CREDENTIAL_FINISHED;
        *statusIcon = CPSI_NONE;
        return finish(S_OK, L"credential_finished");
    }

    HRESULT Credential::ReportResult(NTSTATUS status, NTSTATUS subStatus, LPWSTR* statusText,
                                      CREDENTIAL_PROVIDER_STATUS_ICON* statusIcon)
    {
        DiagLog(L"Credential ReportResult status=0x%08X substatus=0x%08X",
                static_cast<unsigned int>(status), static_cast<unsigned int>(subStatus));
        if (statusText) *statusText = nullptr;
        if (statusIcon) *statusIcon = CPSI_NONE;
        if (lockInitialized_)
        {
            EnterCriticalSection(&lock_);
            ClearPasswordLocked();
            autoLogonArmed_ = false;
            if (status < 0)
            {
                // The stored secret is stale. Remember that for the rest of this
                // LogonUI session: disarming alone would let the next tap, which
                // carries a fresh nonce, submit the same rejected password again
                // and walk the account towards a lockout.
                storedCredentialRejected_ = true;
                statusText_ = kStatusAuthenticationFailed;
                failureStatus_ = true;
            }
            LeaveCriticalSection(&lock_);
        }
        return S_OK;
    }

    HRESULT Credential::Connect(IQueryContinueWithStatus*)
    {
        return S_OK;
    }

    HRESULT Credential::Disconnect()
    {
        if (lockInitialized_)
        {
            EnterCriticalSection(&lock_);
            ClearPasswordLocked();
            LeaveCriticalSection(&lock_);
        }
        return S_OK;
    }
}
