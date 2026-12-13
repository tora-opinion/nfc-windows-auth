#include "../src/KerbPack.h"
#include "../src/SubmitFlow.h"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <string>
#include <vector>

using namespace NfcAuth;

namespace
{
    class FakeAuthService final : public IAuthService
    {
    public:
        PipeResult status;
        PipeResult consumeResult;
        unsigned int statusCalls = 0;
        unsigned int consumeCalls = 0;
        std::vector<std::string> consumedNonces;

        PipeResult QueryStatus() noexcept override
        {
            ++statusCalls;
            return status;
        }

        PipeResult Consume(std::string_view nonce) noexcept override
        {
            ++consumeCalls;
            try { consumedNonces.emplace_back(nonce); }
            catch (...) { }
            return consumeResult;
        }
    };

    SubmitSnapshot CurrentTap(std::string_view nonce)
    {
        SubmitSnapshot snapshot;
        snapshot.tapCurrent = true;
        snapshot.passwordPresent = true;
        snapshot.currentNonce = nonce;
        return snapshot;
    }

    void TestSuccessfulConsumeProducesSerializationAndWipesPassword(bool armed)
    {
        FakeAuthService service;
        service.status.kind = PipeResultKind::Tap;
        service.consumeResult.kind = PipeResultKind::Consumed;
        assert(service.QueryStatus().kind == PipeResultKind::Tap);
        SubmitSnapshot snapshot = CurrentTap("0123456789abcdef0123456789abcdef");
        snapshot.autoLogonArmed = armed;

        SubmitDecision first = DecideSubmission(snapshot);
        assert(first.action == (armed ? SubmitAction::ConsumeSynchronously
                                     : SubmitAction::RequestConsume));
        assert(first.nonce == snapshot.currentNonce);
        snapshot.pendingNonce = first.nonce;
        snapshot.consumeInFlight = true;
        assert(DecideSubmission(snapshot).action == SubmitAction::WaitForConsume);
        const PipeResult consume = service.Consume(first.nonce);
        assert(IsConsumeAccepted(consume));

        snapshot.consumeInFlight = false;
        snapshot.consumeDone = true;
        snapshot.consumeSucceeded = IsConsumeAccepted(consume);
        snapshot.consumed = snapshot.consumeSucceeded;
        SubmitDecision second = DecideSubmission(snapshot);
        assert(second.action == SubmitAction::Serialize);

        std::wstring storedPassword = L"test-password";
        std::wstring serializationPassword;
        assert(TakePasswordForSerialization(second, storedPassword, &serializationPassword));
        assert(storedPassword.empty());
        assert(serializationPassword == L"test-password");

        BYTE* buffer = nullptr;
        ULONG bufferSize = 0;
        assert(SUCCEEDED(PackKerbLogon(L"DOMAIN", L"user", serializationPassword,
                                       KerbScenario::Logon, &buffer, &bufferSize)));
        assert(buffer != nullptr && bufferSize > 0);
        SecureZeroPassword(serializationPassword);
        SecureFreeKerbBuffer(buffer, bufferSize);
        assert(service.statusCalls == 1);
        assert(service.consumeCalls == 1);
    }

    void TestConsumeFailuresNeverSerialize(bool armed)
    {
        const PipeResult failures[] =
        {
            { PipeResultKind::ServiceUnavailable, {}, 0, {}, L"service_down" },
            { PipeResultKind::NoTap, {}, 0, {}, L"expired" },
            { PipeResultKind::Error, {}, 0, {}, L"bad_nonce" }
        };

        for (const PipeResult& failure : failures)
        {
            FakeAuthService service;
            service.consumeResult = failure;
            SubmitSnapshot snapshot = CurrentTap("0123456789abcdef0123456789abcdef");
            snapshot.autoLogonArmed = armed;
            const SubmitDecision initial = DecideSubmission(snapshot);
            assert(initial.action == (armed ? SubmitAction::ConsumeSynchronously
                                           : SubmitAction::RequestConsume));
            const PipeResult consumed = service.Consume(initial.nonce);
            assert(!IsConsumeAccepted(consumed));

            snapshot.consumeDone = true;
            snapshot.consumeSucceeded = IsConsumeAccepted(consumed);
            snapshot.consumed = snapshot.consumeSucceeded;
            const SubmitDecision afterFailure = DecideSubmission(snapshot);
            assert(afterFailure.action == SubmitAction::ConsumeFailed);

            std::wstring storedPassword = L"test-password";
            std::wstring serializationPassword;
            assert(!TakePasswordForSerialization(afterFailure, storedPassword,
                                                 &serializationPassword));
            assert(storedPassword == L"test-password");
            BYTE* buffer = nullptr;
            ULONG bufferSize = 0;
            assert(buffer == nullptr && bufferSize == 0);
            assert(service.consumeCalls == 1);
        }
    }

    void TestConsumeRequiresLiveTapAndPassword(bool armed)
    {
        SubmitSnapshot snapshot = CurrentTap("0123456789abcdef0123456789abcdef");
        snapshot.autoLogonArmed = armed;
        snapshot.passwordPresent = false;
        assert(DecideSubmission(snapshot).action == SubmitAction::PasswordRequired);
        snapshot.passwordPresent = true;
        snapshot.tapCurrent = false;
        assert(DecideSubmission(snapshot).action == SubmitAction::NoTap);
    }

    void TestArmingDoesNotDuplicateWorkerConsume()
    {
        SubmitSnapshot snapshot = CurrentTap("0123456789abcdef0123456789abcdef");
        const SubmitDecision queued = DecideSubmission(snapshot);
        assert(queued.action == SubmitAction::RequestConsume);
        snapshot.autoLogonArmed = true;
        snapshot.pendingNonce = queued.nonce;
        snapshot.consumeRequested = true;
        assert(DecideSubmission(snapshot).action == SubmitAction::WaitForConsume);
        snapshot.consumeRequested = false;
        snapshot.consumeInFlight = true;
        assert(DecideSubmission(snapshot).action == SubmitAction::WaitForConsume);
    }

    void TestRepeatedTapPollPreservesCurrentArm()
    {
        constexpr std::string_view nonce = "0123456789abcdef0123456789abcdef";
        assert(ShouldPreserveArmedTap(true, true, nonce, nonce));
        assert(ShouldPreserveArmedTap(true, true, nonce, std::nullopt));
        assert(!ShouldPreserveArmedTap(true, true, nonce, std::string_view{}));
        assert(!ShouldPreserveArmedTap(true, false, nonce, nonce));
        assert(!ShouldPreserveArmedTap(false, true, nonce, nonce));
        assert(!ShouldPreserveArmedTap(true, true, nonce,
                                       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    }

    void TestNewTapDoesNotReuseOlderPendingNonce()
    {
        FakeAuthService service;
        service.consumeResult.kind = PipeResultKind::Consumed;
        SubmitSnapshot snapshot = CurrentTap("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        snapshot.consumeRequested = true;
        snapshot.consumeInFlight = true;
        snapshot.pendingNonce = "11111111111111111111111111111111";

        const SubmitDecision decision = DecideSubmission(snapshot);
        assert(decision.action == SubmitAction::RequestConsume);
        assert(decision.nonce == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        service.Consume(decision.nonce);
        assert(service.consumedNonces.size() == 1);
        assert(service.consumedNonces[0] == snapshot.currentNonce);
    }
}

int main()
{
    for (bool armed : { false, true })
    {
        TestSuccessfulConsumeProducesSerializationAndWipesPassword(armed);
        TestConsumeFailuresNeverSerialize(armed);
        TestConsumeRequiresLiveTapAndPassword(armed);
    }
    TestArmingDoesNotDuplicateWorkerConsume();
    TestRepeatedTapPollPreservesCurrentArm();
    TestNewTapDoesNotReuseOlderPendingNonce();
    return 0;
}
