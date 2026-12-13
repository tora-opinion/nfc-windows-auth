#pragma once

#include "PipeClient.h"

#include <string>
#include <string_view>
#include <optional>

namespace NfcAuth
{
    enum class SubmitAction
    {
        NoTap,
        PasswordRequired,
        RequestConsume,
        ConsumeSynchronously,
        WaitForConsume,
        ConsumeFailed,
        Serialize
    };

    struct SubmitSnapshot
    {
        bool tapCurrent = false;
        bool passwordPresent = false;
        bool autoLogonArmed = false;
        bool consumed = false;
        bool consumeDone = false;
        bool consumeSucceeded = false;
        bool consumeRequested = false;
        bool consumeInFlight = false;
        std::string_view currentNonce;
        std::string_view pendingNonce;
    };

    struct SubmitDecision
    {
        SubmitAction action = SubmitAction::NoTap;
        std::string nonce;
    };

    SubmitDecision DecideSubmission(const SubmitSnapshot& snapshot);
    bool ShouldPreserveArmedTap(bool autoLogonArmed, bool tapCurrent,
                                std::string_view currentNonce,
                                std::optional<std::string_view> observedNonce) noexcept;
    bool IsConsumeAccepted(const PipeResult& result) noexcept;
    bool TakePasswordForSerialization(const SubmitDecision& decision,
                                     std::wstring& storedPassword,
                                     std::wstring* serializationPassword) noexcept;
}
