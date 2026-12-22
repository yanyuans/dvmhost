// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2025-2026 Bryan Biedenkapp, N2PLL
 *
 */
#include "fne/Defines.h"
#include "common/p25/kmm/KMMFactory.h"
#include "common/Log.h"
#include "common/Thread.h"
#include "common/Utils.h"
#include "network/TrafficNetwork.h"
#include "network/SubscriberOperationStore.h"
#include "network/P25OTARService.h"
#include "HostFNE.h"

using namespace network;
using namespace network::callhandler;
using namespace network::callhandler::packetdata;
using namespace network::frame;
using namespace network::udp;
using namespace p25;
using namespace p25::defines;
using namespace p25::crypto;
using namespace p25::kmm;

#include <cassert>
#include <chrono>
#include <cstdio>
#include <algorithm>
#include <iomanip>
#include <sstream>
#include <random>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

#if defined(ENABLE_SSL)
#include <openssl/rand.h>
#endif

// ---------------------------------------------------------------------------
//  Macros
// ---------------------------------------------------------------------------

// Macro helper to verbose log a generic KMM.
#define VERBOSE_LOG_KMM(_PCKT_STR, __LLID)                                              \
    if (m_verbose) {                                                                    \
        LogInfoEx(LOG_P25, "KMM, %s, llId = %u", _PCKT_STR.c_str(), __LLID);            \
    }

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

#define MAX_THREAD_CNT 4U

#define UPSTREAM_KEY_TIMEOUT_MS 1500U
// TIA-102.AACA-D section 7 permits the RK3 tTO response timer to be configured
// from 5 through 90 seconds (5-second default) - Harris subscribers can require
// more than the default to originate the encrypted Warm-Start acknowledgment so we
// set 10 seconds as the timeout value
#define WARM_START_TIMEOUT_MS 60000U
// A missed Warm-Start acknowledgment must be retried with the same temporary
// TEK; never fall through to a Rekey Command the SU cannot decrypt.
#define CHANGEOVER_RETRY_TIMEOUT_MS 15000U
#define CHANGEOVER_MAX_RETRIES 3U

// KMF-initiated rekey waits for an idle subscriber to be paged onto a data channel.
// The APX7000 does not accept a Warm-Start Command over a PDU (SAP $28) data call --
// it answers OSP NACK "packet undeliverable" -- so once the subscriber has been paged
// onto a data channel the exchange must be completed by the subscriber's own
// data-link-independent (UDP) HELLO, exactly as it is for a radio-initiated rekey.
#define REMOTE_REKEY_TIMEOUT_MS 90000U
#define REMOTE_REKEY_PAGE_INTERVAL_MS 4000U
#define REMOTE_REKEY_MAX_PAGES 18U
// how long to wait for the subscriber to originate a DLI HELLO after the page
#define REMOTE_REKEY_DLI_WAIT_MS 600000U
// KMF-initiated DLI commands are sent to the subscriber's DLI (IP) server port;
// 49644 is the Motorola DLI/IP default (the KFDtool DLI-IP default as well)
#define REMOTE_REKEY_DLI_PORT 49644U
// retry interval and cap for KMF-originated DLI Warm-Start commands
#define REMOTE_REKEY_DLI_ATTEMPT_INTERVAL_MS 90000U
#define REMOTE_REKEY_DLI_MAX_ATTEMPTS 6U
// while waiting, nudge a subscriber that has fallen off the data channel no more
// often than this (and at most REMOTE_REKEY_DLI_MAX_PAGES additional times)
#define REMOTE_REKEY_DLI_PAGE_INTERVAL_MS 60000U
#define REMOTE_REKEY_DLI_MAX_PAGES 10U

// ---------------------------------------------------------------------------
//  Global Functions
// ---------------------------------------------------------------------------

/**
 * @brief Returns the current time in milliseconds since an unspecified starting point (monotonic time).
 * @return Current time in milliseconds.
 */
static uint64_t monotonicMilliseconds()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

/**
 * @brief Erases a block of memory by setting all bytes to zero.
 * @param data Pointer to the memory block to erase.
 * @param length Length of the memory block in bytes.
 */
static void eraseBytes(uint8_t* data, size_t length)
{
    volatile uint8_t* p = data;
    while (length-- > 0U)
        *p++ = 0U;
}

/**
 * @brief Determines if a KMM message type is supported.
 * @param messageId The KMM message type identifier.
 * @return true if the message type is supported, false otherwise.
 */
bool isSupportedKMM(uint8_t messageId)
{
    switch (messageId) {
    case KMM_MessageType::CHANGE_RSI_CMD:
    case KMM_MessageType::CHANGE_RSI_RSP:
    case KMM_MessageType::CHANGEOVER_CMD:
    case KMM_MessageType::CHANGEOVER_RSP:
    case KMM_MessageType::HELLO:
    case KMM_MessageType::INVENTORY_CMD:
    case KMM_MessageType::INVENTORY_RSP:
    case KMM_MessageType::MODIFY_KEY_CMD:
    case KMM_MessageType::NAK:
    case KMM_MessageType::NO_SERVICE:
    case KMM_MessageType::REKEY_ACK:
    case KMM_MessageType::REKEY_CMD:
    case KMM_MessageType::ZEROIZE_CMD:
    case KMM_MessageType::ZEROIZE_RSP:
    case KMM_MessageType::DEREG_CMD:
    case KMM_MessageType::DEREG_RSP:
    case KMM_MessageType::REG_CMD:
    case KMM_MessageType::REG_RSP:
    case KMM_MessageType::UNABLE_TO_DECRYPT:
        return true;
    default:
        return false;
    }
}

/**
 * @brief Determines if a KMM message type allows unauthenticated processing.
 * @param messageId The KMM message type identifier.
 * @return true if the message type allows unauthenticated processing, false otherwise.
 */
bool allowsUnauthenticatedKMM(uint8_t messageId)
{
    switch (messageId) {
    case KMM_MessageType::HELLO:
    case KMM_MessageType::NO_SERVICE:
    case KMM_MessageType::DEREG_CMD:
    case KMM_MessageType::DEREG_RSP:
    case KMM_MessageType::REG_CMD:
    case KMM_MessageType::REG_RSP:
    case KMM_MessageType::UNABLE_TO_DECRYPT:
        return true;
    default:
        return false;
    }
}

/**
 * @brief Determines if a KMM message type requires outer encryption.
 * @param messageId The KMM message type identifier.
 * @return true if the message type requires outer encryption, false otherwise.
 */
bool requiresEncryptedKMM(uint8_t messageId)
{
    switch (messageId) {
    case KMM_MessageType::WARM_START_CMD:
    case KMM_MessageType::HELLO:
    case KMM_MessageType::NO_SERVICE:
    case KMM_MessageType::DEREG_CMD:
    case KMM_MessageType::DEREG_RSP:
    case KMM_MessageType::REG_CMD:
    case KMM_MessageType::REG_RSP:
    case KMM_MessageType::UNABLE_TO_DECRYPT:
        return false;
    default:
        return true;
    }
}

/** 
 * @brief Converts a peer key response into the local key representation. 
 * @param key The peer key item to convert.
 * @param algId The algorithm ID associated with the key.
 * @param keyLength The length of the key material.
 * @param rsi The requesting RSI (default is 0U).
 * @return The local representation of the key as an EKCKeyItem.
 */
static EKCKeyItem makeEKCKey(const p25::kmm::KeyItem& key, uint8_t algId, uint8_t keyLength, uint32_t rsi = 0U)
{
    if (keyLength == 0U || keyLength > P25DEF::MAX_ENC_KEY_LENGTH_BYTES)
        return EKCKeyItem();

    uint8_t material[P25DEF::MAX_ENC_KEY_LENGTH_BYTES] = { 0U };
    key.getKey(material);

    std::ostringstream hex;
    hex << std::hex << std::uppercase << std::setfill('0');
    for (uint8_t i = 0U; i < keyLength; ++i)
        hex << std::setw(2) << (uint32_t)material[i];

    EKCKeyItem result;
    result.rsiId(rsi);
    result.algId(algId);
    result.kId(key.kId());
    result.sln(key.sln());
    result.keyMaterial(hex.str());
    return result;
}

// ---------------------------------------------------------------------------
//  Class Declaration
// ---------------------------------------------------------------------------

/**
 * @brief Represents an opaque KMM frame that only decodes the header.
 */
class KMMOpaqueFrame final : public KMMFrame {
public:
    /** 
     * @brief Decodes the KMM frame header from the provided data.
     * @param data The raw data containing the KMM frame.
     * @return true if the header was successfully decoded, false otherwise.
     */
    bool decode(const uint8_t* data) override { return decodeHeader(data); }
    /**
     * @brief Encodes the KMM frame into the provided buffer.
     * @param buffer The buffer to write the encoded KMM frame into.
     */
    void encode(uint8_t*) override { }
};

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the P25OTARService class. */

P25OTARService::P25OTARService(TrafficNetwork* network, P25PacketData* packetData, bool debug, bool verbose) :
    m_socket(nullptr),
    m_frameQueue(nullptr),
    m_threadPool(MAX_THREAD_CNT, "otar"),
    m_network(network),
    m_packetData(packetData),
    m_rsiMessageNumber(),
    m_rsiInboundMessageNumber(),
    m_rsiInboundFingerprint(),
    m_dliRegistered(),
    m_allowNoUKEKRekey(false),
    m_debug(debug),
    m_verbose(verbose)
{
    assert(network != nullptr);
    assert(packetData != nullptr);
}

/* Finalizes a instance of the P25OTARService class. */

P25OTARService::~P25OTARService()
{
    // scope is intentional
    {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);
        for (auto& entry : m_warmStartTransactions)
            eraseBytes(entry.second.temporaryTEK.data(), entry.second.temporaryTEK.size());

        m_warmStartTransactions.clear();
    }

    if (m_frameQueue != nullptr)
        delete m_frameQueue;
    if (m_socket != nullptr)
        delete m_socket;
}

/* Helper used to process KMM frames from PDU data. */

bool P25OTARService::processDLD(const uint8_t* data, uint32_t len, uint32_t llId, uint8_t n, bool encrypted,
    uint8_t algoId, uint16_t kid, const uint8_t* mi)
{
    auto sendNack = [&](uint8_t nackType) {
        m_packetData->write_PDU_Ack_Response(PDUAckClass::NACK, nackType, n, llId, false);
    };

    uint8_t resolvedAlgoId = algoId;
    uint16_t resolvedKId = kid;
    uint8_t resolvedMI[MI_LENGTH_BYTES];
    ::memset(resolvedMI, 0x00U, MI_LENGTH_BYTES);

    if (m_debug)
        Utils::dump(1U, "P25OTARService::processDLD(), KMM Network Message", data, len);

    UInt8Array kmmPayload = std::make_unique<uint8_t[]>(len);
    ::memset(kmmPayload.get(), 0x00U, len);
    ::memcpy(kmmPayload.get(), data, len);

    if (encrypted) {
        // prefer metadata provided from decoded Auxiliary ES header
        if (mi != nullptr) {
            ::memcpy(resolvedMI, mi, MI_LENGTH_BYTES);
        }
        else {
            // AACA-D 12.2 encrypted DLD requires the Auxiliary ES context
            // do not guess at a non-standard payload-embedded layout
            LogError(LOG_P25, P25_KMM_STR ", encrypted DLD missing Auxiliary ES metadata");
            sendNack(PDUAckType::NACK_ILLEGAL);
            return false;
        }

        kmmPayload = cryptKMM(resolvedAlgoId, resolvedKId, resolvedMI, data, len, false);
        if (kmmPayload == nullptr) {
            LogError(LOG_P25, P25_KMM_STR ", unable to decrypt KMM, algoId = $%02X, kID = $%04X", resolvedAlgoId, resolvedKId);
            sendNack(PDUAckType::NACK_UNDELIVERABLE);
            return false;
        }

        if (m_debug)
            Utils::dump(1U, "P25OTARService::processDLD(), Decrypted KMM", kmmPayload.get(), len);
    }

    if (len < 10U || len > 512U || ((((uint32_t)kmmPayload[1U] << 8U) | kmmPayload[2U]) + 3U) != len) {
        LogWarning(LOG_P25, P25_KMM_STR ", invalid KMM length, len = %u", len);
        sendNack(PDUAckType::NACK_ILLEGAL);
        return false;
    }

    uint32_t payloadSize = 0U;
    // the payload is already decrypted -- preserve the outer encryption context so
    // processKMM can construct the encrypted/authenticated NACKs required by
    // AACA-D 6.22 and 7.4 without decrypting the request a second time
    std::vector<std::vector<uint8_t>> additionalResponses;
    UInt8Array pduUserData = processKMM(kmmPayload.get(), len, llId, false, &payloadSize,
        encrypted ? resolvedAlgoId : ALGO_UNENCRYPT, encrypted ? resolvedKId : 0U,
        encrypted ? resolvedMI : nullptr, false, &additionalResponses);
    if (pduUserData == nullptr || payloadSize == 0U) {
        // no OTAR response is required for this message; acknowledge successful processing
        m_packetData->write_PDU_Ack_Response(PDUAckClass::ACK, PDUAckType::ACK, n, llId, false);
        return true;
    }

    bool responseEncrypted = encrypted;
    if (!resolveResponseSecurity(pduUserData.get(), payloadSize, responseEncrypted,
        resolvedAlgoId, resolvedKId)) {
        LogError(LOG_P25, P25_KMM_STR ", secured response has no usable outer TEK context");
        sendNack(PDUAckType::NACK_UNDELIVERABLE);
        return false;
    }

    // remember the outer encryption context so an unanswered Changeover
    // can be retransmitted in the same form
    if (responseEncrypted && payloadSize >= 10U && pduUserData[0U] == KMM_MessageType::CHANGEOVER_CMD) {
        const uint32_t changeoverRsi = GET_UINT24(pduUserData.get(), 4U);
        std::lock_guard<std::mutex> lock(m_warmStartMutex);
        auto changeover = m_warmStartTransactions.find(changeoverRsi);
        if (changeover != m_warmStartTransactions.end() &&
            changeover->second.state == WarmStartState::WAIT_CHANGEOVER_RSP) {
            changeover->second.changeoverEncrypted = true;
            changeover->second.changeoverAlgId = resolvedAlgoId;
            changeover->second.changeoverKId = resolvedKId;
        }
    }

    // complete the inbound confirmed-delivery transaction before starting the
    // independent outbound KMM transaction -- the SU is still in stop-and-wait
    // for this N(R) and may discard an RK3 transmitted ahead of it
    m_packetData->write_PDU_Ack_Response(PDUAckClass::ACK, PDUAckType::ACK, n, llId, false);

    // lambda function to handle dispatching of KMM responses, including encryption if required
    auto dispatchResponse = [&](const uint8_t* response, uint32_t responseLength) -> bool {
        uint8_t responseMI[MI_LENGTH_BYTES];
        ::memset(responseMI, 0x00U, sizeof(responseMI));
        const uint8_t* outgoing = response;

        const bool traceWarmStart = m_debug && response != nullptr && responseLength >= 10U && response[0U] == KMM_MessageType::WARM_START_CMD;
        if (traceWarmStart) {
            const bool hasMessageNumber = ((response[3U] >> 4U) & 0x03U) == 0x02U;
            const uint16_t declaredLength = ((uint16_t)response[1U] << 8U) | response[2U];
            const uint16_t messageNumber = hasMessageNumber && responseLength >= 12U ? (((uint16_t)response[10U] << 8U) | response[11U]) : 0U;
            const uint32_t dstRSI = GET_UINT24(response, 4U);
            const uint32_t srcRSI = GET_UINT24(response, 7U);

            LogDebugEx(LOG_P25, "P25OTARService::dispatchResponse()",
                "outbound WARM_START_CMD, len = %u, declaredLen = %u, control = $%02X, responseKind = %u, hasMN = %u, MN = %u, complete = %u, dstRSI = %u, srcRSI = %u, outerEncrypted = %u, outerAlgId = $%02X, outerKId = $%04X",
                responseLength, declaredLength, response[3U], (response[3U] >> 6U) & 0x03U, hasMessageNumber, messageNumber, (response[3U] & 0x01U) == 0U, dstRSI, srcRSI, responseEncrypted, resolvedAlgoId, resolvedKId);

            Utils::dump(1U, "P25OTARService::dispatchResponse(), Outbound WARM_START_CMD KMM", response, responseLength);
        }

        UInt8Array encryptedResponse;
        if (responseEncrypted) {
            encryptedResponse = cryptKMM(resolvedAlgoId, resolvedKId, responseMI, response, responseLength, true);
            if (encryptedResponse == nullptr)
                return false;

            outgoing = encryptedResponse.get();
        }

        if (traceWarmStart) {
            if (responseEncrypted)
                Utils::dump(1U, "P25OTARService::dispatchResponse(), WARM_START_CMD Auxiliary ES MI", responseMI, MI_LENGTH_BYTES);

            Utils::dump(1U, "P25OTARService::dispatchResponse(), WARM_START_CMD KMM passed to PDU writer", outgoing, responseLength);
        }

        return m_packetData->write_PDU_KMM(outgoing, responseLength, llId, responseEncrypted,
            resolvedAlgoId, resolvedKId, responseEncrypted ? responseMI : nullptr);
    };

    // dispatch the initial KMM response
    if (!dispatchResponse(pduUserData.get(), payloadSize)) {
        if (responseEncrypted) {
            LogError(LOG_P25, P25_KMM_STR ", unable to encrypt or dispatch KMM response, algoId = $%02X, kID = $%04X", resolvedAlgoId, resolvedKId);
        }
        else {
            LogError(LOG_P25, P25_KMM_STR ", unable to dispatch KMM response, llId = %u", llId);
        }

        return false;
    }

    // dispatch any additional Rekey Command responses
    for (const std::vector<uint8_t>& response : additionalResponses) {
        if (!dispatchResponse(response.data(), (uint32_t)response.size())) {
            LogError(LOG_P25, P25_KMM_STR ", unable to dispatch additional Rekey Command, llId = %u", llId);
            return false;
        }
    }

    return true;
}

/* Starts a KMF-initiated rekey for a subscriber. */

bool P25OTARService::requestRekey(uint32_t rid)
{
    if (m_network == nullptr || m_packetData == nullptr)
        return false;

    if (!m_network->m_kmfServicesEnabled) {
        LogWarning(LOG_P25, P25_KMM_STR ", remote rekey rejected; KMF services are not enabled");
        return false;
    }

    if (!m_network->m_kmfWarmStart) {
        LogWarning(LOG_P25, P25_KMM_STR ", remote rekey rejected; Warm Start is disabled");
        return false;
    }

    lookups::RadioId ridEntry = m_network->m_ridLookup->find(rid);
    if (ridEntry.radioDefault()) {
        LogWarning(LOG_P25, P25_KMM_STR ", remote rekey rejected; RID %u has no key policy entry", rid);
        return false;
    }
    if (!ridEntry.radioEnabled()) {
        LogWarning(LOG_P25, P25_KMM_STR ", remote rekey rejected; RID %u disabled", rid);
        return false;
    }
    if (!ridEntry.canRekey()) {
        LogWarning(LOG_P25, P25_KMM_STR ", remote rekey rejected; RID %u not rekeyable", rid);
        return false;
    }

    EKCKeyItem keyItem = resolveUKEK(rid);
    if (keyItem.isInvalid()) {
        LogWarning(LOG_P25, P25_KMM_STR ", remote rekey rejected; no UKEK found for RID %u", rid);
        return false;
    }

    const uint64_t now = monotonicMilliseconds();
    std::lock_guard<std::mutex> lock(m_warmStartMutex);
    if (m_warmStartTransactions.find(rid) != m_warmStartTransactions.end() ||
        m_remoteRekeys.find(rid) != m_remoteRekeys.end()) {
        LogInfoEx(LOG_P25, P25_KMM_STR ", remote rekey already in progress, RID = %u", rid);
        return false;
    }

    m_network->subscriberOperations().start(SubscriberOperationStore::Protocol::P25,
        SubscriberOperationStore::Kind::KMM_REKEY, rid, 0U);

    RemoteRekey entry = RemoteRekey();
    entry.rsi = rid;
    entry.deadline = now + REMOTE_REKEY_TIMEOUT_MS;
    entry.nextPageAt = now;
    m_remoteRekeys[rid] = entry;

    LogInfoEx(LOG_P25, P25_KMM_STR ", remote rekey requested by KMF, RID = %u", rid);
    return true;
}

/* Clears the cached active keyset for all RSI. */

void P25OTARService::reloadKeysetState()
{
    std::lock_guard<std::mutex> lock(m_warmStartMutex);
    m_activeKeysetId.clear();
    m_pendingChangeoverKeyset.clear();
    LogInfoEx(LOG_P25, P25_KMM_STR ", active keyset cache cleared");
}

/* Advances KMF-initiated rekeys that are waiting for a data channel. */

void P25OTARService::clockRemoteRekeys(uint64_t now)
{
    if (m_packetData == nullptr)
        return;

    std::vector<uint32_t> pending;
    {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);
        pending.reserve(m_remoteRekeys.size());
        for (const auto& entry : m_remoteRekeys)
            pending.push_back(entry.first);
    }

    std::vector<uint32_t> page;
    std::vector<uint32_t> startDli;
    std::vector<uint32_t> waiting;
    std::vector<uint32_t> expiredNoChannel;
    std::vector<uint32_t> expiredNoDli;

    for (uint32_t rid : pending) {
        const bool ready = m_packetData->subscriberReadyForDownlink(rid);

        std::lock_guard<std::mutex> lock(m_warmStartMutex);
        auto it = m_remoteRekeys.find(rid);
        if (it == m_remoteRekeys.end())
            continue;

        // a radio-initiated DLI exchange already in progress owns this rekey;
        // drop the queued console request so it cannot interfere with it
        if (!it->second.waitingForDli && m_warmStartTransactions.find(rid) != m_warmStartTransactions.end()) {
            m_remoteRekeys.erase(it);
            LogInfoEx(LOG_P25, P25_KMM_STR ", remote rekey request satisfied by an active DLI exchange, RID = %u", rid);
            continue;
        }

        if (it->second.waitingForDli) {
            if (now >= it->second.dliDeadline) {
                expiredNoDli.push_back(rid);
                m_remoteRekeys.erase(it);
                continue;
            }

            const bool dliTransactionActive = m_warmStartTransactions.find(rid) != m_warmStartTransactions.end();

            // once the transaction advances past the Warm-Start acknowledgment
            // (REKEY_ACK, Changeover, Change-RSI) the rekey is being driven by
            // the subscriber; the queued console request has been satisfied
            if (dliTransactionActive) {
                auto transaction = m_warmStartTransactions.find(rid);
                if (transaction != m_warmStartTransactions.end() &&
                    transaction->second.state != WarmStartState::WAIT_WARM_ACK) {
                    m_remoteRekeys.erase(it);
                    LogInfoEx(LOG_P25, P25_KMM_STR ", remote rekey exchange in progress, clearing queued request, RID = %u", rid);
                    continue;
                }
            }

            // an APX does not accept a Warm-Start Command over a PDU data call, so
            // never fall back to write_PDU_KMM() here. Instead originate the DLI
            // exchange ourselves by sending the Warm-Start to the subscriber's DLI
            // (IP) port, and keep the passive HELLO path as a fallback.
            if (ready) {
                it->second.nextPageAt = now + REMOTE_REKEY_DLI_PAGE_INTERVAL_MS;
                if (!dliTransactionActive && now >= it->second.nextDliAttemptAt &&
                    it->second.dliAttempts < REMOTE_REKEY_DLI_MAX_ATTEMPTS) {
                    it->second.dliAttempts++;
                    it->second.nextDliAttemptAt = now + REMOTE_REKEY_DLI_ATTEMPT_INTERVAL_MS;
                    startDli.push_back(rid);
                }
                continue;
            }

            // the subscriber fell off the data channel; nudge it back if no DLI
            // transaction is already outstanding
            if (!dliTransactionActive && now >= it->second.nextPageAt &&
                it->second.dliPages < REMOTE_REKEY_DLI_MAX_PAGES) {
                it->second.dliPages++;
                it->second.nextPageAt = now + REMOTE_REKEY_DLI_PAGE_INTERVAL_MS;
                page.push_back(rid);
            }
            continue;
        }

        if (ready) {
            // the page succeeded and the subscriber is on a data channel; start the
            // KMF-originated DLI exchange immediately, then keep waiting for a HELLO
            it->second.waitingForDli = true;
            it->second.dliDeadline = now + REMOTE_REKEY_DLI_WAIT_MS;
            it->second.nextPageAt = now + REMOTE_REKEY_DLI_PAGE_INTERVAL_MS;
            it->second.nextDliAttemptAt = now;
            waiting.push_back(rid);
            continue;
        }

        if (now >= it->second.deadline || it->second.attempts >= REMOTE_REKEY_MAX_PAGES) {
            expiredNoChannel.push_back(rid);
            m_remoteRekeys.erase(it);
            continue;
        }

        if (now >= it->second.nextPageAt) {
            it->second.attempts++;
            it->second.nextPageAt = now + REMOTE_REKEY_PAGE_INTERVAL_MS;
            page.push_back(rid);
        }
    }

    for (uint32_t rid : page) {
        if (!m_packetData->pageSubscriber(rid))
            LogWarning(LOG_P25, P25_KMM_STR ", unable to page RID %u for remote rekey", rid);
    }

    // originate the DLI exchange outside the transaction lock
    for (uint32_t rid : startDli) {
        uint32_t payloadSize = 0U;
        UInt8Array warmStart = write_KMM_WarmStart_Command(rid, rid, &payloadSize, true);
        if (warmStart == nullptr) {
            LogError(LOG_P25, P25_KMM_STR ", unable to build DLI Warm-Start, RID = %u", rid);
            continue;
        }

        const uint32_t ipAddr = m_packetData->getIPAddress(rid);
        if (ipAddr == 0U) {
            LogWarning(LOG_P25, P25_KMM_STR ", no SNDCP address for DLI Warm-Start, RID = %u", rid);
            eraseWarmStart(rid);
            continue;
        }

        // AACA-D 12.3 version-0 DLI preamble: Format(1), MFID(1), ALGID(1),
        // KID(2), MI(9); the Warm-Start itself is unencrypted
        std::vector<uint8_t> datagram(14U + payloadSize, 0U);
        datagram[0U] = 0U;
        datagram[1U] = MFG_STANDARD;
        datagram[2U] = ALGO_UNENCRYPT;
        SET_UINT16(0U, datagram.data(), 3U);
        ::memcpy(datagram.data() + 14U, warmStart.get(), payloadSize);

        sockaddr_in dliAddress;
        ::memset(&dliAddress, 0x00U, sizeof(dliAddress));
        dliAddress.sin_family = AF_INET;
        dliAddress.sin_port = htons(REMOTE_REKEY_DLI_PORT);
        dliAddress.sin_addr.s_addr = htonl(ipAddr);

        sockaddr_storage address;
        ::memset(&address, 0x00U, sizeof(address));
        ::memcpy(&address, &dliAddress, sizeof(dliAddress));

        bool sent = false;
        if (m_frameQueue != nullptr) {
            sent = m_frameQueue->write(datagram.data(), (uint32_t)datagram.size(),
                address, (uint32_t)sizeof(dliAddress));
        }

        if (sent) {
            std::lock_guard<std::mutex> lock(m_warmStartMutex);
            auto it = m_warmStartTransactions.find(rid);
            if (it != m_warmStartTransactions.end()) {
                it->second.dliAddress = address;
                it->second.dliAddressLength = (uint32_t)sizeof(dliAddress);
                it->second.hasDLIEndpoint = true;
                it->second.kmfInitiated = true;
            }
        } else {
            eraseWarmStart(rid);
        }

        LogInfoEx(LOG_P25, P25_KMM_STR ", DLI Warm-Start %s, RID = %u, address = %s:%u",
            sent ? "sent" : "failed", rid, __IP_FROM_UINT(ipAddr).c_str(), REMOTE_REKEY_DLI_PORT);
    }

    for (uint32_t rid : waiting)
        LogInfoEx(LOG_P25, P25_KMM_STR ", RID %u reached a data channel; originating DLI rekey", rid);

    for (uint32_t rid : expiredNoChannel)
        LogWarning(LOG_P25, P25_KMM_STR ", remote rekey timed out waiting for RID %u to reach a data channel", rid);

    for (uint32_t rid : expiredNoDli)
        LogWarning(LOG_P25, P25_KMM_STR ", remote rekey timed out waiting for RID %u to originate a DLI HELLO (subscriber does not accept a Warm-Start over PDU)", rid);
}

/* Updates the timer by the passed number of milliseconds. */

void P25OTARService::clock(uint32_t ms)
{
    const uint64_t now = monotonicMilliseconds();
    std::vector<WarmStartTransaction> changeoverRetransmits;

    clockRemoteRekeys(now);

    // scope is intentional
    {
        // scope is intentional
        {
            std::lock_guard<std::mutex> lock(m_warmStartMutex);

            for (auto it = m_warmStartTransactions.begin(); it != m_warmStartTransactions.end();) {
                if (it->second.deadline > now) {
                    ++it;
                    continue;
                }

                if (it->second.state == WarmStartState::WAIT_WARM_ACK) {
                    // a retransmitted Warm-Start repeats its KMM MN, which the APX
                    // NAKs as a replayed message and abandons the exchange; wait the
                    // full transaction timeout and rely on the SNDCP PDU retransmits
                    LogWarning(LOG_P25, P25_KMM_STR ", Warm-Start acknowledgment timed out; aborting rekey, RSI = %u", it->first);
                    eraseBytes(it->second.temporaryTEK.data(), it->second.temporaryTEK.size());
                    it = m_warmStartTransactions.erase(it);
                } else if (it->second.state == WarmStartState::WAIT_CHANGEOVER_RSP &&
                    it->second.changeoverRetries < CHANGEOVER_MAX_RETRIES &&
                    !it->second.changeoverFrame.empty()) {
                    // the SU may have missed the Changeover Command; re-send the same
                    // KMM message number instead of abandoning the completed rekey
                    it->second.changeoverRetries++;
                    it->second.deadline = now + CHANGEOVER_RETRY_TIMEOUT_MS;
                    LogWarning(LOG_P25, P25_KMM_STR ", Changeover response timed out; retransmitting Changeover (%u/%u), RSI = %u",
                        uint32_t(it->second.changeoverRetries), uint32_t(CHANGEOVER_MAX_RETRIES), it->first);
                    changeoverRetransmits.push_back(it->second);
                    ++it;
                } else {
                    LogWarning(LOG_P25, P25_KMM_STR ", rekey transaction timed out, RSI = %u", it->first);
                    eraseBytes(it->second.temporaryTEK.data(), it->second.temporaryTEK.size());
                    it = m_warmStartTransactions.erase(it);
                }
            }
        }

        // retransmit the stored Changeover Command outside the transaction lock
        for (WarmStartTransaction& transaction : changeoverRetransmits) {
            bool sent = false;
            if (!transaction.changeoverFrame.empty()) {
                uint8_t responseMI[MI_LENGTH_BYTES];
                ::memset(responseMI, 0x00U, sizeof(responseMI));

                const uint8_t* outgoing = transaction.changeoverFrame.data();
                UInt8Array encryptedResponse = nullptr;
                if (transaction.changeoverEncrypted) {
                    encryptedResponse = cryptKMM(transaction.changeoverAlgId, transaction.changeoverKId, responseMI,
                        transaction.changeoverFrame.data(), (uint32_t)transaction.changeoverFrame.size(), true);
                    if (encryptedResponse != nullptr)
                        outgoing = encryptedResponse.get();
                }

                const bool encryptionReady = !transaction.changeoverEncrypted || encryptedResponse != nullptr;
                if (encryptionReady && transaction.hasDLIEndpoint && m_frameQueue != nullptr) {
                    std::vector<uint8_t> datagram(14U + transaction.changeoverFrame.size(), 0U);
                    datagram[0U] = 0U;
                    datagram[1U] = MFG_STANDARD;
                    datagram[2U] = transaction.changeoverEncrypted ? transaction.changeoverAlgId : ALGO_UNENCRYPT;
                    const uint16_t dliKId = transaction.changeoverEncrypted ? transaction.changeoverKId : 0U;
                    SET_UINT16(dliKId, datagram.data(), 3U);
                    if (transaction.changeoverEncrypted)
                        ::memcpy(datagram.data() + 5U, responseMI, MI_LENGTH_BYTES);
                    ::memcpy(datagram.data() + 14U, outgoing, transaction.changeoverFrame.size());
                    sent = m_frameQueue->write(datagram.data(), (uint32_t)datagram.size(),
                        transaction.dliAddress, transaction.dliAddressLength);
                } else if (encryptionReady && m_packetData != nullptr) {
                    sent = m_packetData->write_PDU_KMM(outgoing, (uint32_t)transaction.changeoverFrame.size(),
                        transaction.llId, transaction.changeoverEncrypted, transaction.changeoverAlgId,
                        transaction.changeoverKId, transaction.changeoverEncrypted ? responseMI : nullptr);
                }
            }

            LogInfoEx(LOG_P25, P25_KMM_STR ", Changeover retransmission %s, RSI = %u, attempt = %u, MN = %u",
                sent ? "sent" : "failed", transaction.rsi, uint32_t(transaction.changeoverRetries), uint32_t(transaction.changeoverMN));
        }
    }

    if (m_socket != nullptr) {
        sockaddr_storage address;
        uint32_t addrLen;
        int length = 0U;

        // read message
        UInt8Array buffer = m_frameQueue->read(length, address, addrLen);
        if (length > 0) {
            if (m_debug)
                Utils::dump(1U, "P25OTARService::clock(), KMM Network Message", buffer.get(), length);

            OTARPacketRequest* req = new OTARPacketRequest();
            req->obj = this;

            req->address = address;
            req->addrLen = addrLen;

            req->length = length;
            req->buffer = new uint8_t[length];
            ::memcpy(req->buffer, buffer.get(), length);

            // enqueue the task
            if (!m_threadPool.enqueue(new_pooltask(taskNetworkRx, req))) {
                LogError(LOG_P25, "Failed to task enqueue KMM network packet request, %s:%u", 
                    udp::Socket::address(address).c_str(), udp::Socket::port(address));
                if (req != nullptr) {
                    if (req->buffer != nullptr)
                        delete[] req->buffer;
                    delete req;
                }
            }
        }
    }
}

/* Opens a connection to the OTAR port. */

bool P25OTARService::open(const std::string& address, uint16_t port)
{
    m_socket = new Socket(port);
    m_frameQueue = new RawFrameQueue(m_socket, m_debug);

    sockaddr_storage addr;
    uint32_t addrLen;
    if (udp::Socket::lookup(address, port, addr, addrLen) != 0)
        addrLen = 0U;

    if (addrLen > 0U) {
        m_threadPool.start();

        if (m_socket != nullptr) {
            return m_socket->open(addr);
        }
    }

    return false;
}

/* Closes the connection to the OTAR port. */

void P25OTARService::close()
{
    // scope is intentional
    {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);

        // erase all warm start TEKs from memory
        for (auto& entry : m_warmStartTransactions)
            eraseBytes(entry.second.temporaryTEK.data(), entry.second.temporaryTEK.size());
        m_warmStartTransactions.clear();
    }

    if (m_socket != nullptr) {
        m_threadPool.stop();
        m_threadPool.wait();

        m_socket->close();
    }
}

/* Supplies a TEK returned asynchronously by an upstream master. */

void P25OTARService::cacheUpstreamTEK(const KeyItem& key, uint8_t algId, uint8_t keyLength)
{
    // validate the incoming upstream TEK before caching it
    if (key.keyFormat() != P25DEF::KMM_KEY_FORMAT_TEK || key.kId() == 0U ||
        algId == ALGO_UNENCRYPT || keyLength == 0U || keyLength > P25DEF::MAX_ENC_KEY_LENGTH_BYTES) {
        LogWarning(LOG_P25, P25_KMM_STR ", ignoring invalid upstream TEK response");
        return;
    }

    UpstreamKey value;
    value.key = key;
    value.algorithmId = algId;
    value.keyLength = keyLength;
    value.receivedAt = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();

    // scope is intentional
    {
        std::lock_guard<std::mutex> lock(m_upstreamKeyMutex);
        m_upstreamTEKs[((uint32_t)algId << 16U) | key.kId()] = value;
    }

    m_upstreamKeyReady.notify_all();
}

/* Supplies a UKEK returned asynchronously by an upstream master. */

void P25OTARService::cacheUpstreamUKEK(uint32_t rsi, const KeyItem& key, uint8_t algId, uint8_t keyLength)
{
    // validate the incoming upstream UKEK before caching it
    if (rsi == 0U || key.keyFormat() != P25DEF::KMM_KEY_FORMAT_KEK ||
        algId != ALGO_AES_256 || keyLength != P25DEF::MAX_ENC_KEY_LENGTH_BYTES) {
        LogWarning(LOG_P25, P25_KMM_STR ", ignoring invalid upstream UKEK response");
        return;
    }

    UpstreamKey value;
    value.key = key;
    value.algorithmId = algId;
    value.keyLength = keyLength;
    value.receivedAt = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();

    // scope is intentional
    {
        std::lock_guard<std::mutex> lock(m_upstreamKeyMutex);
        m_upstreamUKEKs[rsi] = value;
    }

    m_upstreamKeyReady.notify_all();
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Atomically reserves a contiguous range of outbound KMM message numbers. */

uint16_t P25OTARService::reserveOutboundMessageNumbers(uint32_t rsi, uint16_t count)
{
    assert(rsi != 0U);
    assert(count != 0U);

    static const char* KMM_MN_STATE_FILE = "/etc/dvm/otar_mn.state";

    uint16_t first = 0U;
    {
        std::lock_guard<std::mutex> lock(m_outboundMessageNumberMutex);
        auto it = m_rsiMessageNumber.find(rsi);
        if (it != m_rsiMessageNumber.end()) {
            first = it->second;
        } else {
            // the APX ignores a KMM whose message number repeats one it has
            // already processed (e.g. after a KMF restart), so persist the next
            // outbound message number across restarts
            FILE* state = ::fopen(KMM_MN_STATE_FILE, "rb");
            if (state != nullptr) {
                unsigned int value = 0U;
                if (::fscanf(state, "%u", &value) == 1 && value > 0U && value < 65535U)
                    first = (uint16_t)value;
                ::fclose(state);
            }
            if (first == 0U)
                first = 7U;
        }

        // reserve before constructing or dispatching the KMM -- a failed attempt
        // may skip numbers, which is valid; reusing a concurrently allocated MN
        // is not
        m_rsiMessageNumber[rsi] = (uint16_t)(first + count);

        FILE* state = ::fopen(KMM_MN_STATE_FILE, "wb");
        if (state != nullptr) {
            ::fprintf(state, "%u\n", (unsigned int)m_rsiMessageNumber[rsi]);
            ::fclose(state);
        }
    }

    if (m_debug) {
        LogDebugEx(LOG_P25, "P25OTARService::reserveOutboundMessageNumbers()",
            "reserved outbound KMM MN range, RSI = %u, first = %u, count = %u, next = %u",
            rsi, first, count, (uint16_t)(first + count));
    }

    return first;
}

/* Process a data frames from the network. */

void P25OTARService::taskNetworkRx(OTARPacketRequest* req)
{
    if (req != nullptr) {
        P25OTARService* network = static_cast<P25OTARService*>(req->obj);
        if (network == nullptr) {
            delete req;
            return;
        }

        // AACA-D 12.3: Version-0 DLI preamble is Format(1), MFID(1),
        // ALGID(1), KID(2), MI(9) = 14 octets
        if (req->length >= 24 && (req->buffer[0U] & 0xFFU) == 0U && req->buffer[1U] == MFG_STANDARD) {
            uint8_t algoId = req->buffer[2U];
            uint16_t kid = GET_UINT16(req->buffer, 3U);

            uint8_t mi[MI_LENGTH_BYTES];
            ::memset(mi, 0x00U, MI_LENGTH_BYTES);
            for (uint8_t i = 0; i < MI_LENGTH_BYTES; i++) {
                mi[i] = req->buffer[5U + i];
            }

            // KMM frame
            const uint32_t kmmLength = req->length - 14U;
            if (kmmLength > 465U) {
                LogWarning(LOG_P25, P25_KMM_STR ", invalid DLI KMM length, len = %u", kmmLength);
                if (req->buffer != nullptr) delete[] req->buffer;
                delete req;
                return;
            }

            UInt8Array buffer = std::make_unique<uint8_t[]>(kmmLength);
            ::memset(buffer.get(), 0x00U, kmmLength);
            ::memcpy(buffer.get(), req->buffer + 14U, kmmLength);

            bool encrypted = (algoId != ALGO_UNENCRYPT);
            if (encrypted) {
                buffer = network->cryptKMM(algoId, kid, mi, buffer.get(), kmmLength, false);
                if (buffer == nullptr) {
                    LogError(LOG_P25, P25_KMM_STR ", unable to decrypt KMM, algoId = $%02X, kID = $%04X", algoId, kid);
                    if (req->buffer != nullptr)
                        delete[] req->buffer;
                    delete req;
                    return;
                }
            }

            uint32_t payloadSize = 0U;
            std::vector<std::vector<uint8_t>> additionalResponses;
            UInt8Array pduUserData = network->processKMM(buffer.get(), kmmLength, 0U, false, &payloadSize,
                encrypted ? algoId : ALGO_UNENCRYPT, encrypted ? kid : 0U, encrypted ? mi : nullptr, true, &additionalResponses);
            if (pduUserData == nullptr || payloadSize == 0U) {
                if (network->m_debug)
                    LogDebug(LOG_P25, P25_KMM_STR ", no KMM response generated for network request");

                if (req->buffer != nullptr)
                    delete[] req->buffer;
                delete req;
                return;
            }

            if (network->m_network->m_kmfWarmStart) {
                // check if the KMM response is a warm start command and update the warm start transaction accordingly
                if (pduUserData[0U] == KMM_MessageType::WARM_START_CMD && payloadSize >= 10U) {
                    const uint32_t rsi = GET_UINT24(pduUserData.get(), 4U);

                    std::lock_guard<std::mutex> lock(network->m_warmStartMutex);
                    auto it = network->m_warmStartTransactions.find(rsi);
                    if (it != network->m_warmStartTransactions.end()) {
                        it->second.dliAddress = req->address;
                        it->second.dliAddressLength = req->addrLen;
                        it->second.hasDLIEndpoint = true;
                    }
                }
            }

            bool responseEncrypted = encrypted;
            if (!network->resolveResponseSecurity(pduUserData.get(), payloadSize,
                responseEncrypted, algoId, kid)) {
                LogError(LOG_P25, P25_KMM_STR ", secured DLI response has no usable outer TEK context");
                if (req->buffer != nullptr) delete[] req->buffer;
                delete req;
                return;
            }

            // remember the outer encryption context so an unanswered Changeover
            // can be retransmitted in the same form
            if (responseEncrypted && payloadSize >= 10U && pduUserData[0U] == KMM_MessageType::CHANGEOVER_CMD) {
                const uint32_t changeoverRsi = GET_UINT24(pduUserData.get(), 4U);
                std::lock_guard<std::mutex> lock(network->m_warmStartMutex);
                auto changeover = network->m_warmStartTransactions.find(changeoverRsi);
                if (changeover != network->m_warmStartTransactions.end() &&
                    changeover->second.state == WarmStartState::WAIT_CHANGEOVER_RSP) {
                    changeover->second.changeoverEncrypted = true;
                    changeover->second.changeoverAlgId = algoId;
                    changeover->second.changeoverKId = kid;
                }
            }

            // lambda function to send KMM responses, handling encryption if necessary
            auto sendResponse = [&](const uint8_t* response, uint32_t responseLength) -> bool {
                uint8_t responseMI[MI_LENGTH_BYTES] = { 0U };
                const uint8_t* outgoing = response;

                // encrypt the response if required
                UInt8Array encryptedResponse;
                if (responseEncrypted) {
                    encryptedResponse = network->cryptKMM(algoId, kid, responseMI, response, responseLength, true);
                    if (encryptedResponse == nullptr)
                        return false;
                    outgoing = encryptedResponse.get();
                }

                UInt8Array datagram = std::make_unique<uint8_t[]>(responseLength + 14U);
                ::memset(datagram.get(), 0x00U, responseLength + 14U);

                datagram[0U] = 0U;
                datagram[1U] = MFG_STANDARD;
                datagram[2U] = responseEncrypted ? algoId : ALGO_UNENCRYPT;
                const uint16_t dliKId = responseEncrypted ? kid : 0U;
                SET_UINT16(dliKId, datagram.get(), 3U);

                if (responseEncrypted)
                    ::memcpy(datagram.get() + 5U, responseMI, MI_LENGTH_BYTES);

                ::memcpy(datagram.get() + 14U, outgoing, responseLength);

                return network->m_frameQueue->write(datagram.get(), responseLength + 14U,
                    req->address, req->addrLen);
            };

            // send the initial DLI KMM response
            if (!sendResponse(pduUserData.get(), payloadSize)) {
                LogError(LOG_P25, P25_KMM_STR ", unable to send DLI KMM response");
            }
            else {
                for (const std::vector<uint8_t>& response : additionalResponses) {
                    if (!sendResponse(response.data(), (uint32_t)response.size())) {
                        LogError(LOG_P25, P25_KMM_STR ", unable to send additional DLI Rekey Command");
                        break;
                    }
                }
            }
        }

        if (req->buffer != nullptr)
            delete[] req->buffer;
        delete req;
    }
}

/* Helper used to process KMM frames. */

UInt8Array P25OTARService::processKMM(const uint8_t* data, uint32_t len, uint32_t llId, bool encrypted, uint32_t* payloadSize,
    uint8_t algoId, uint16_t kid, const uint8_t* mi, bool dataLinkIndependent, std::vector<std::vector<uint8_t>>* additionalResponses)
{
    if (payloadSize != nullptr)
        *payloadSize = 0U;

    if (data == nullptr || len < 10U || len > 512U ||
        ((((uint32_t)data[1U] << 8U) | data[2U]) + 3U) != len) {
        LogWarning(LOG_P25, P25_KMM_STR ", invalid KMM framing length, len = %u", len);
        return nullptr;
    }

    UInt8Array buffer = std::make_unique<uint8_t[]>(len);
    ::memset(buffer.get(), 0x00U, len);
    ::memcpy(buffer.get(), data, len);

    // handle DLD encrypted KMM frame
    if (encrypted) {
        uint8_t resolvedAlgoId = algoId;
        uint16_t resolvedKId = kid;

        uint8_t resolvedMI[MI_LENGTH_BYTES];
        ::memset(resolvedMI, 0x00U, MI_LENGTH_BYTES);

        // prefer metadata provided from decoded Auxiliary ES header
        if (mi != nullptr) {
            ::memcpy(resolvedMI, mi, MI_LENGTH_BYTES);
            buffer = cryptKMM(algoId, kid, resolvedMI, data, len, false);
        }
        else
            return nullptr;

        if (buffer == nullptr) {
            LogError(LOG_P25, P25_KMM_STR ", unable to decrypt KMM, algoId = $%02X, kID = $%04X", resolvedAlgoId, resolvedKId);
            return nullptr;
        }

        if (m_debug)
            Utils::dump(1U, "P25OTARService::processKMM(), (Decrypted) KMM Network Message", buffer.get(), len);
    }

    std::unique_ptr<KMMFrame> frame = KMMFactory::create(buffer.get(), len);
    if (frame == nullptr) {
        LogWarning(LOG_P25, P25_KMM_STR ", undecodable KMM packet");

        // a structurally valid but unsupported Message ID is the one factory
        // failure for which AACA-D 7.4 requires an RK3 KMM NACK -- decode only the
        // common header, then authenticate it before reflecting any fields
        const uint32_t declaredLength = len >= 3U ? ((((uint32_t)buffer[1U] << 8U) | buffer[2U]) + 3U) : 0U;
        const uint8_t mnCode = len >= 4U ? ((buffer[3U] >> 4U) & 0x03U) : 0xFFU;
        const uint8_t macType = len >= 4U ? ((buffer[3U] >> 2U) & 0x03U) : 0xFFU;
        const uint32_t minimumAuthenticatedLength = 10U + (mnCode == 2U ? 2U : 0U) + P25DEF::KMM_AES_MAC_LENGTH + 5U;
        if (len >= 1U && !isSupportedKMM(buffer[0U]) && declaredLength >= minimumAuthenticatedLength && declaredLength <= len &&
            (mnCode == 0U || mnCode == 2U) && macType == KMM_MAC::ENH_MAC) {
            KMMOpaqueFrame opaque;
            opaque.decode(buffer.get());

            // check if the opaque frame meets the criteria for generating a negative acknowledgment
            if (opaque.getDstLLId() == m_network->m_kmfRsi && opaque.getSrcLLId() != 0U && (llId == 0U || opaque.getSrcLLId() == llId) &&
                opaque.getResponseKind() == KMM_ResponseKind::IMMEDIATE && opaque.getMACType() == KMM_MAC::ENH_MAC && opaque.getMACAlgId() == ALGO_AES_256 &&
                (opaque.getMACFormat() == KMM_MAC_FORMAT_CBC || opaque.getMACFormat() == KMM_MAC_FORMAT_CMAC)) {
                EKCKeyItem key = resolveTEK(opaque.getMACKId(), opaque.getMACAlgId(), opaque.getSrcLLId());
                if (!key.isInvalid() && key.algId() == opaque.getMACAlgId()) {
                    uint8_t tek[P25DEF::MAX_ENC_KEY_LENGTH_BYTES] = { 0U };
                    key.getKey(tek);

                    // verify the MAC of the opaque frame using the resolved TEK
                    if (opaque.verifyMAC(tek, buffer.get(), len) && algoId != ALGO_UNENCRYPT) {
                        KMMAuthContext nackAuth;
                        nackAuth.authenticated = true;
                        nackAuth.hasMessageNumber = opaque.getHasMessageNumber();
                        nackAuth.messageNumber = opaque.getMessageNumber();
                        nackAuth.algorithmId = opaque.getMACAlgId();
                        nackAuth.keyId = opaque.getMACKId();
                        nackAuth.format = opaque.getMACFormat();

                        return write_KMM_NegativeAck(opaque.getSrcLLId(), opaque.getMessageId(), opaque.getHasMessageNumber() ? opaque.getMessageNumber() : 0U, 
                            KMM_Status::INVALID_MSG_ID, payloadSize, nackAuth);
                    }
                }
            }
        }
        return nullptr;
    }

    // if configured to forge the source LLID, forge it, if it is set to the default value of 1
    if (m_network->m_kmfForgeSrcLLId && frame->getSrcLLId() == 1U) {
        frame->setSrcLLId(llId);
    }

    // AACA-D 7.4: validate addressing, MN/MAC coupling, authentication and
    // anti-replay state before executing message-specific behavior
    if (frame->getDstLLId() != m_network->m_kmfRsi || frame->getSrcLLId() == 0U ||
        (llId != 0U && frame->getSrcLLId() != llId)) {
        LogWarning(LOG_P25, P25_KMM_STR ", invalid source/destination RSI, llId = %u, srcLlId = %u, dstLlId = %u, kmfRSI = %u", llId, frame->getSrcLLId(), frame->getDstLLId(),
            m_network->m_kmfRsi);
        return nullptr;
    }

    const bool outerEncrypted = algoId != ALGO_UNENCRYPT;
    if (requiresEncryptedKMM(frame->getMessageId()) && !outerEncrypted) {
        LogWarning(LOG_P25, P25_KMM_STR ", encrypted KMM required, messageId = $%02X, RSI = %u",
            frame->getMessageId(), frame->getSrcLLId());

        return nullptr;
    }

    // initialize the authentication context based on the frame's MAC information
    KMMAuthContext auth;
    auth.hasMessageNumber = frame->getHasMessageNumber();
    auth.messageNumber = frame->getMessageNumber();
    auth.algorithmId = frame->getMACAlgId();
    auth.keyId = frame->getMACKId();
    auth.format = frame->getMACFormat();
    LogInfoEx(LOG_P25, P25_KMM_STR ", inbound KMM header, msgId = $%02X, respKind = %u, macType = $%02X, macAlg = $%02X, macKId = $%04X, macFormat = $%02X, MN = %u",
        frame->getMessageId(), frame->getResponseKind(), frame->getMACType(), frame->getMACAlgId(), frame->getMACKId(), frame->getMACFormat(), frame->getMessageNumber());

    // AACA-D Table 79 requires DLI registration -- registration itself and a
    // repeated deregistration are allowed before registered service exists
    if (dataLinkIndependent && frame->getMessageId() == KMM_MessageType::HELLO &&
        m_dliRegistered.find(frame->getSrcLLId()) == m_dliRegistered.end()) {
        lookups::RadioId ridEntry = m_network->m_ridLookup->find(frame->getSrcLLId());
        if (!ridEntry.radioDefault() && ridEntry.radioEnabled()) {
            m_dliRegistered[frame->getSrcLLId()] = true;
            LogInfoEx(LOG_P25, P25_KMM_STR ", implicit DLI registration on HELLO for provisioned RSI = %u", frame->getSrcLLId());
        }
    }
    // a KMF-originated Warm-Start creates the transaction before the subscriber has
    // ever registered over DLI; a response that correlates with that transaction
    // must be accepted even though no HELLO has been seen yet
    bool dliTransactionPending = false;
    if (dataLinkIndependent) {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);
        dliTransactionPending = m_warmStartTransactions.find(frame->getSrcLLId()) != m_warmStartTransactions.end();
    }

    if (dataLinkIndependent && frame->getMessageId() != KMM_MessageType::REG_CMD && frame->getMessageId() != KMM_MessageType::DEREG_CMD &&
        m_dliRegistered.find(frame->getSrcLLId()) == m_dliRegistered.end() && !dliTransactionPending) {
        LogWarning(LOG_P25, P25_KMM_STR ", rejecting unregistered DLI RSI = %u", frame->getSrcLLId());
        if (frame->getResponseKind() == KMM_ResponseKind::IMMEDIATE)
            return write_KMM_NoService(llId, frame->getSrcLLId(), payloadSize, auth);

        return nullptr;
    }

    // lambda function to create a negative acknowledgment (NACK) for the KMM frame
    auto makeNack = [&](uint8_t status) -> UInt8Array {
        // table 55 requires a NACK to be encrypted and authenticated - prefer
        // the request MAC TEK; when it is unavailable, the outer AES TEK is the
        // only established common authentication key available to this service
        if (!auth.authenticated && algoId == ALGO_AES_256 && kid != 0U) {
            EKCKeyItem outerTek = resolveTEK(kid, algoId, frame->getSrcLLId());
            if (!outerTek.isInvalid() && outerTek.algId() == ALGO_AES_256) {
                auth.authenticated = true;
                auth.algorithmId = ALGO_AES_256;
                auth.keyId = kid;
                auth.format = KMM_MAC_FORMAT_CBC;
            }
        }

        if (frame->getResponseKind() != KMM_ResponseKind::IMMEDIATE || algoId == ALGO_UNENCRYPT || !auth.authenticated)
            return nullptr;

        return write_KMM_NegativeAck(frame->getSrcLLId(), frame->getMessageId(),
            frame->getHasMessageNumber() ? frame->getMessageNumber() : 0U,
            status, payloadSize, auth);
    };

    // check if a MAC is required and present for the KMM frame
    if (frame->getMACType() == KMM_MAC::NO_MAC && (frame->getHasMessageNumber() || !allowsUnauthenticatedKMM(frame->getMessageId()))) {
        LogWarning(LOG_P25, P25_KMM_STR ", MAC required for message type/MN, RSI = %u", frame->getSrcLLId());
        return makeNack(KMM_Status::INVALID_MSG_NUMBER);
    }

    // verify the MAC if it is present
    if (frame->getMACType() != KMM_MAC::NO_MAC) {
        if (frame->getMACType() != KMM_MAC::ENH_MAC || frame->getMACAlgId() != ALGO_AES_256 ||
            (frame->getMACFormat() != KMM_MAC_FORMAT_CBC && frame->getMACFormat() != KMM_MAC_FORMAT_CMAC)) {
            LogWarning(LOG_P25, P25_KMM_STR ", unsupported MAC type/algorithm, RSI = %u", frame->getSrcLLId());
            return nullptr;
        }

        // determine the appropriate MAC key ID and resolve the corresponding TEK
        uint16_t macKeyId = frame->getMACKId();
        EKCKeyItem macTek;
        if (frame->getMessageId() == KMM_MessageType::REKEY_ACK &&
            static_cast<KMMRekeyAck*>(frame.get())->getAckMessageId() == KMM_MessageType::WARM_START_CMD) {
            std::lock_guard<std::mutex> lock(m_warmStartMutex);
            auto it = m_warmStartTransactions.find(frame->getSrcLLId());
            if (it != m_warmStartTransactions.end())
                macKeyId = it->second.temporaryKId;
        }

        macTek = resolveTEK(macKeyId, frame->getMACAlgId(), frame->getSrcLLId());

        if (macTek.isInvalid() || macTek.algId() != frame->getMACAlgId()) {
            LogWarning(LOG_P25, P25_KMM_STR ", MAC TEK not found, RSI = %u", frame->getSrcLLId());
            return makeNack(KMM_Status::ITEM_NOT_EXIST);
        }

        auth.authenticated = true;
        auth.keyId = macKeyId;

        uint8_t tek[P25DEF::MAX_ENC_KEY_LENGTH_BYTES];
        ::memset(tek, 0x00U, sizeof(tek));
        macTek.getKey(tek);

        if (!frame->verifyMAC(tek, buffer.get(), len)) {
            if (frame->getMessageId() == KMM_MessageType::NAK) {
                KMMNegativeAck* nack = static_cast<KMMNegativeAck*>(frame.get());
                LogWarning(LOG_P25, P25_KMM_STR ", received unauthenticated KMM NACK, RSI = %u, rejectedMessageId = $%02X, rejectedMN = %u, status = $%02X (%s), headerMN = %u, macKId = $%04X, macFormat = $%02X",
                    frame->getSrcLLId(), nack->getNakMessageId(), nack->getMessageNumber(), nack->getStatus(), statusToString(nack->getStatus()).c_str(),
                    nack->KMMFrame::getMessageNumber(), frame->getMACKId(), frame->getMACFormat());
            }

            LogWarning(LOG_P25, P25_KMM_STR ", invalid MAC, RSI = %u", frame->getSrcLLId());
            return makeNack(KMM_Status::INVALID_MAC);
        }
    }

    // an authenticated KMM that correlates with a KMF-originated DLI transaction
    // proves a provisioned subscriber; remember the registration for this session
    if (dataLinkIndependent && auth.authenticated && dliTransactionPending &&
        m_dliRegistered.find(frame->getSrcLLId()) == m_dliRegistered.end()) {
        m_dliRegistered[frame->getSrcLLId()] = true;
        LogInfoEx(LOG_P25, P25_KMM_STR ", implicit DLI registration on authenticated KMM for RSI = %u", frame->getSrcLLId());
    }

    // validate the inbound message number (MN) and maintain a fingerprint for replay protection;
    // a NAK legitimately repeats the last processed inbound MN in its header, so it is
    // correlated against the outstanding transaction rather than the replay window below
    if (frame->getHasMessageNumber() && frame->getMessageId() != KMM_MessageType::NAK) {
        const uint32_t rsi = frame->getSrcLLId();
        const uint16_t received = frame->getMessageNumber();

        // compute a fingerprint for the received message to detect replay attacks
        uint64_t fingerprint = 1469598103934665603ULL;
        const uint32_t declared = (((uint32_t)buffer[1U] << 8U) | buffer[2U]) + 3U;
        for (uint32_t i = 0U; i < declared; ++i) {
            fingerprint ^= buffer[i];
            fingerprint *= 1099511628211ULL;
        }

        // check the last received message number for this RSI to detect replayed messages
        auto lastIt = m_rsiInboundMessageNumber.find(rsi);
        if (lastIt != m_rsiInboundMessageNumber.end()) {
            const uint16_t last = lastIt->second;
            const uint16_t distance = (uint16_t)(received - last);
            const bool identicalRetry = distance == 0U &&
                frame->getResponseKind() == KMM_ResponseKind::IMMEDIATE &&
                m_rsiInboundFingerprint.find(rsi) != m_rsiInboundFingerprint.end() &&
                m_rsiInboundFingerprint[rsi] == fingerprint;

            // log a warning if an identical retry is detected but the message number is otherwise invalid
            if (!identicalRetry && (distance == 0U || distance >= 1680U)) {
                LogWarning(LOG_P25, P25_KMM_STR ", invalid/replayed message number, RSI = %u, MN = %u", rsi, received);
                return makeNack(KMM_Status::INVALID_MSG_NUMBER);
            }
        }

        m_rsiInboundMessageNumber[rsi] = received;
        m_rsiInboundFingerprint[rsi] = fingerprint;
    }

    if (llId == 0U) {
        llId = frame->getSrcLLId();
    }

    // a data-link-independent exchange proves the subscriber is driving the rekey
    // itself; drop any queued console page request so it cannot interfere with the
    // DLI exchange (the HELLO path below completes the rekey over DLI)
    if (dataLinkIndependent) {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);
        // a HELLO that follows an unanswered KMF-originated Warm-Start expects a
        // fresh command; reuse of the old MN is NAK'd by an APX as a replay
        if (frame->getMessageId() == KMM_MessageType::HELLO) {
            auto warm = m_warmStartTransactions.find(frame->getSrcLLId());
            if (warm != m_warmStartTransactions.end() &&
                warm->second.state == WarmStartState::WAIT_WARM_ACK && warm->second.kmfInitiated) {
                eraseBytes(warm->second.temporaryTEK.data(), warm->second.temporaryTEK.size());
                m_warmStartTransactions.erase(warm);
                LogInfoEx(LOG_P25, P25_KMM_STR ", discarded unanswered KMF DLI Warm-Start after HELLO, RID = %u", frame->getSrcLLId());
            }
        }

        if (m_remoteRekeys.erase(frame->getSrcLLId()) > 0U)
            LogInfoEx(LOG_P25, P25_KMM_STR ", DLI KMM received, clearing queued remote rekey request, RID = %u", frame->getSrcLLId());
    }

    // a valid KMM response proves the SU received the outstanding downlink even
    // when its link-layer OSP ACK was lost or used an unexpected status byte;
    // clear the pending record and unblock the next KMM command immediately
    if (frame->getMessageId() != KMM_MessageType::HELLO && m_packetData != nullptr) {
        m_packetData->acknowledgeSNDCPDownlink(llId);
    }

    // handle the KMM message based on its type
    switch (frame->getMessageId()) {
        case KMM_MessageType::CHANGEOVER_RSP:
        {
            m_network->subscriberOperations().complete(SubscriberOperationStore::Protocol::P25, SubscriberOperationStore::Kind::KMM_CHANGEOVER, llId, 0U);

            KMMChangeover* kmm = static_cast<KMMChangeover*>(frame.get());
            {
                std::lock_guard<std::mutex> lock(m_warmStartMutex);
                auto pending = m_pendingChangeoverKeyset.find(kmm->getSrcLLId());
                const uint8_t target = (pending != m_pendingChangeoverKeyset.end()) ? pending->second : kmm->getActiveKeysetId();
                if (pending != m_pendingChangeoverKeyset.end())
                    m_pendingChangeoverKeyset.erase(pending);
                if (target != 0U && kmm->getActiveKeysetId() != 0U) {
                    m_activeKeysetId[kmm->getSrcLLId()] = target;
                    FILE* state = ::fopen("/etc/dvm/otar_keyset.state", "wb");
                    if (state != nullptr) {
                        for (const auto& entry : m_activeKeysetId)
                            ::fprintf(state, "%u %u\n", (unsigned int)entry.first, (unsigned int)entry.second);
                        ::fclose(state);
                    }
                }
            }
            LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, supersededKeysetId = $%02X, activeKeysetId = $%02X", kmm->toString().c_str(),
                llId, kmm->getSupersededKeysetId(), kmm->getActiveKeysetId());

            bool completionPending = false;
            {
                std::lock_guard<std::mutex> lock(m_warmStartMutex);
                auto warm = m_warmStartTransactions.find(kmm->getSrcLLId());
                completionPending = warm != m_warmStartTransactions.end() &&
                    warm->second.state == WarmStartState::WAIT_CHANGEOVER_RSP;
            }
            if (completionPending) {
                const uint16_t changeRsiMN = reserveOutboundMessageNumbers(llId);
                UInt8Array changeRsi = write_KMM_ChangeRSI_Command(llId, kmm->getSrcLLId(),
                    changeRsiMN, changeRsiMN, payloadSize, auth, true);
                if (changeRsi == nullptr)
                    eraseWarmStart(kmm->getSrcLLId());
                return changeRsi;
            }
        }
        break;

        case KMM_MessageType::HELLO:
        {
            KMMHello* kmm = static_cast<KMMHello*>(frame.get());
            uint8_t respKind = kmm->getResponseKind();
            if (m_verbose) {
                std::string flagStr;
                switch (kmm->getFlag()) {
                case KMM_HelloFlag::REKEY_REQUEST_UKEK:
                    flagStr = "rekey requested with UKEK";
                    break;
                case KMM_HelloFlag::REKEY_REQUEST_NO_UKEK:
                    flagStr = "rekey requested with no UKEK";
                    break;
                default:
                    flagStr = "unknown flag";
                    break;
                }

                LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, flag = $%02X (%s), auth = %u, MN = %u", kmm->toString().c_str(),
                    llId, kmm->getFlag(), flagStr.c_str(), auth.authenticated, kmm->getMessageNumber());
            }

            // ignore Response Kind 2 command requests initiated from a SU
            if (respKind == KMM_ResponseKind::DELAYED) {
                LogWarning(LOG_P25, P25_KMM_STR ", %s, discarding SU initiated Response Kind 2 command, llId = %u", kmm->toString().c_str(), llId);
                return nullptr;
            }

            // response Kind 1 requests no OTAR response message
            if (respKind == KMM_ResponseKind::NONE) {
                if (m_verbose) {
                    LogInfoEx(LOG_P25, P25_KMM_STR ", %s, Response Kind 1 request, no OTAR response sent, llId = %u", kmm->toString().c_str(), llId);
                }
                return nullptr;
            }

            // respond with No-Service if KMF services are disabled
            if (!m_network->m_kmfServicesEnabled)
                return write_KMM_NoService(llId, kmm->getSrcLLId(), payloadSize, auth);
            else {
                if (kmm->getFlag() == KMM_HelloFlag::REKEY_REQUEST_UKEK ||
                    (kmm->getFlag() == KMM_HelloFlag::REKEY_REQUEST_NO_UKEK && m_allowNoUKEKRekey)) {
                    lookups::RadioId ridEntry = m_network->m_ridLookup->find(kmm->getSrcLLId());
                    if (ridEntry.radioDefault()) {
                        LogInfoEx(LOG_P25, P25_KMM_STR ", %s, rekey denied; RID %u has no key policy entry", kmm->toString().c_str(), kmm->getSrcLLId());
                        return write_KMM_NoService(llId, kmm->getSrcLLId(), payloadSize, auth);
                    }

                    if (!ridEntry.radioEnabled()) {
                        LogInfoEx(LOG_P25, P25_KMM_STR ", %s, rekey denied; RID %u disabled", kmm->toString().c_str(), kmm->getSrcLLId());
                        return write_KMM_NoService(llId, kmm->getSrcLLId(), payloadSize, auth);
                    }

                    if (!ridEntry.canRekey()) {
                        LogInfoEx(LOG_P25, P25_KMM_STR ", %s, rekey denied; RID %u not rekeyable", kmm->toString().c_str(), kmm->getSrcLLId());
                        return write_KMM_NoService(llId, kmm->getSrcLLId(), payloadSize, auth);
                    }

                    // send rekey-command
                    EKCKeyItem keyItem = resolveUKEK(kmm->getSrcLLId());
                    if (keyItem.isInvalid()) {
                        LogInfoEx(LOG_P25, P25_KMM_STR ", %s, no UKEK found for rekey request, llId = %u", kmm->toString().c_str(), llId);
                        return write_KMM_NoService(llId, kmm->getSrcLLId(), payloadSize, auth);
                    } else {
                        m_network->subscriberOperations().start(SubscriberOperationStore::Protocol::P25, SubscriberOperationStore::Kind::KMM_REKEY, llId, 0U);
                        if (m_network->m_kmfWarmStart) {
                            // an authenticated Hello proves a common TEK already exists -- otherwise establish
                            // a temporary security context before sending the Rekey Command
                            if (auth.authenticated)
                                return write_KMM_Rekey_Command(llId, kmm->getSrcLLId(), kmm->getFlag(), payloadSize, auth, additionalResponses);

                            return write_KMM_WarmStart_Command(llId, kmm->getSrcLLId(), payloadSize, dataLinkIndependent);
                        } else {
                            LogInfoEx(LOG_P25, P25_KMM_STR ", %s, warm start disabled performing direct rekey, llId = %u", kmm->toString().c_str(), llId);
                            return write_KMM_Rekey_Command(llId, kmm->getSrcLLId(), kmm->getFlag(), payloadSize, auth, additionalResponses);
                        }
                    }
                } else {
                    LogInfoEx(LOG_P25, P25_KMM_STR ", %s, rekey request denied, llId = %u", kmm->toString().c_str(), llId);
                    return write_KMM_NoService(llId, kmm->getSrcLLId(), payloadSize, auth);
                }
            }
        }
        break;

        case KMM_MessageType::NAK:
        {
            KMMNegativeAck* kmm = static_cast<KMMNegativeAck*>(frame.get());
            LogWarning(LOG_P25, P25_KMM_STR ", authenticated %s, llId = %u, rejectedMessageId = $%02X, rejectedMN = %u, status = $%02X (%s), headerMN = %u",
                kmm->toString().c_str(), llId, kmm->getNakMessageId(), kmm->getMessageNumber(), kmm->getStatus(), statusToString(kmm->getStatus()).c_str(),
                kmm->KMMFrame::getMessageNumber());

            // AACA-D 8.2.1: an authenticated Invalid Message Number NAK for
            // an outstanding Rekey starts a same-RSI Change-RSI procedure.
            // The NAK header supplies the current authenticated SU MN; the
            // body identifies the exact rejected outbound transaction.
            if (auth.authenticated && kmm->getStatus() == KMM_Status::INVALID_MSG_NUMBER &&
                kmm->getNakMessageId() == KMM_MessageType::REKEY_CMD &&
                kmm->getHasMessageNumber()) {
                bool correlated = false;
                {
                    std::lock_guard<std::mutex> lock(m_warmStartMutex);
                    auto it = m_warmStartTransactions.find(kmm->getSrcLLId());
                    correlated = it != m_warmStartTransactions.end() &&
                        it->second.state == WarmStartState::WAIT_REKEY_ACK &&
                        std::find(it->second.pendingRekeyMNs.begin(), it->second.pendingRekeyMNs.end(), kmm->getMessageNumber()) != it->second.pendingRekeyMNs.end();
                }

                // if the NAK is correlated with an outstanding Rekey transaction, initiate a Change-RSI procedure
                if (correlated) {
                    const uint16_t currentSUMN = kmm->KMMFrame::getMessageNumber();
                    const uint16_t initialMN = (uint16_t)(currentSUMN + 1U);
                    return write_KMM_ChangeRSI_Command(llId, kmm->getSrcLLId(), currentSUMN, initialMN, payloadSize, auth);
                }

                LogWarning(LOG_P25, P25_KMM_STR ", ignoring uncorrelated Invalid-MN NAK, RSI = %u, rejectedMN = %u", kmm->getSrcLLId(), kmm->getMessageNumber());
            }
        }
        break;

        case KMM_MessageType::CHANGE_RSI_RSP:
        {
            KMMChangeRSI* kmm = static_cast<KMMChangeRSI*>(frame.get());
            bool completionPending = false;
            bool completionAccepted = false;
            uint16_t completionInitialMN = 0U;

            {
                std::lock_guard<std::mutex> lock(m_warmStartMutex);
                auto it = m_warmStartTransactions.find(kmm->getSrcLLId());
                if (it != m_warmStartTransactions.end() && it->second.state == WarmStartState::WAIT_COMPLETION_RSI_RSP) {
                    completionPending = true;
                    if (kmm->getOldRSI() == kmm->getSrcLLId() && kmm->getNewRSI() == kmm->getSrcLLId() &&
                        kmm->getStatus() == KMM_Status::CMD_PERFORMED && auth.authenticated &&
                        auth.keyId == it->second.changeRsiMACKId && kmm->KMMFrame::getMessageNumber() == it->second.resynchronizedMN) {
                        completionInitialMN = it->second.resynchronizedMN;
                        completionAccepted = true;
                    }
                }
            }

            if (completionPending) {
                if (!completionAccepted) {
                    LogWarning(LOG_P25, P25_KMM_STR ", failed Change-RSI rekey completion response, RSI = %u, status = $%02X, authKid = $%04X, MN = %u", kmm->getSrcLLId(), kmm->getStatus(), auth.keyId, kmm->KMMFrame::getMessageNumber());
                    eraseWarmStart(kmm->getSrcLLId());
                    return nullptr;
                }

                {
                    std::lock_guard<std::mutex> lock(m_outboundMessageNumberMutex);
                    m_rsiMessageNumber[kmm->getSrcLLId()] = (uint16_t)(completionInitialMN + 1U);
                    FILE* state = ::fopen("/etc/dvm/otar_mn.state", "wb");
                    if (state != nullptr) {
                        ::fprintf(state, "%u\n", (unsigned int)m_rsiMessageNumber[kmm->getSrcLLId()]);
                        ::fclose(state);
                    }
                }
                m_rsiInboundMessageNumber[kmm->getSrcLLId()] = kmm->KMMFrame::getMessageNumber();

                LogInfoEx(LOG_P25, P25_KMM_STR ", Change-RSI rekey completion acknowledged, RSI = %u, initialMN = %u, authKid = $%04X", kmm->getSrcLLId(), completionInitialMN, auth.keyId);
                m_network->subscriberOperations().complete(SubscriberOperationStore::Protocol::P25, SubscriberOperationStore::Kind::KMM_CHANGERSI, llId, 0U);
                eraseWarmStart(kmm->getSrcLLId());
                return nullptr;
            }

            bool resynchronized = false;
            uint16_t initialMN = 0U;

            // scope is intentional
            {
                std::lock_guard<std::mutex> lock(m_warmStartMutex);
                auto it = m_warmStartTransactions.find(kmm->getSrcLLId());
                if (it != m_warmStartTransactions.end() && it->second.state == WarmStartState::WAIT_CHANGE_RSI_RSP &&
                    kmm->getOldRSI() == kmm->getSrcLLId() && kmm->getNewRSI() == kmm->getSrcLLId() &&
                    kmm->getStatus() == KMM_Status::CMD_PERFORMED && auth.authenticated &&
                    auth.keyId == it->second.changeRsiMACKId && kmm->KMMFrame::getMessageNumber() == it->second.resynchronizedMN) {
                    initialMN = it->second.resynchronizedMN;
                    resynchronized = true;
                }
            }

            if (!resynchronized) {
                LogWarning(LOG_P25, P25_KMM_STR ", unsolicited or failed Change-RSI resynchronization response, RSI = %u", kmm->getSrcLLId());
                return nullptr;
            }

            // Change-RSI establishes the body MN as the initial value for both
            // directions. The response just consumed that value inbound; the
            // next KMF-originated command therefore starts at initial + 1.
            {
                std::lock_guard<std::mutex> lock(m_outboundMessageNumberMutex);
                m_rsiMessageNumber[kmm->getSrcLLId()] = (uint16_t)(initialMN + 1U);
            }
            m_rsiInboundMessageNumber[kmm->getSrcLLId()] = kmm->KMMFrame::getMessageNumber();

            LogInfoEx(LOG_P25, P25_KMM_STR ", Change-RSI MN resynchronization completed, RSI = %u, initialMN = %u", kmm->getSrcLLId(), initialMN);
            m_network->subscriberOperations().complete(SubscriberOperationStore::Protocol::P25, SubscriberOperationStore::Kind::KMM_CHANGERSI, llId, 0U);

            return write_KMM_Rekey_Command(llId, kmm->getSrcLLId(),
                KMM_HelloFlag::REKEY_REQUEST_UKEK, payloadSize, auth,
                additionalResponses, false);
        }
        break;

        case KMM_MessageType::REKEY_ACK:
        {
            KMMRekeyAck* kmm = static_cast<KMMRekeyAck*>(frame.get());
            bool rekeyComplete = false;
            uint8_t changeoverSupersededKeysetId = 1U;
            uint8_t changeoverActiveKeysetId = 2U;
            LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, ackMessageId = $%02X, numOfStatus = %u", kmm->toString().c_str(),
                llId, kmm->getAckMessageId(), kmm->getNumberOfKeyStatus());

            if (kmm->getNumberOfKeyStatus() > 0U) {
                for (auto entry : kmm->getKeyStatus()) {
                    LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, algId = $%02X, kId = $%04X, status = $%02X (%s)", kmm->toString().c_str(),
                        llId, entry.algId(), entry.kId(), entry.status(), statusToString(entry.status()).c_str());
                }
            }

            // handle Warm-Start acknowledgment if the received Rekey Ack corresponds to a Warm-Start command
            if (kmm->getAckMessageId() == KMM_MessageType::WARM_START_CMD) {
                bool validWarmAck = false;
                uint16_t temporaryKId = 0U;

                // scope is intentional
                {
                    std::lock_guard<std::mutex> lock(m_warmStartMutex);

                    auto it = m_warmStartTransactions.find(kmm->getSrcLLId());
                    const bool tempKeyAuthenticated = it != m_warmStartTransactions.end() &&
                        auth.authenticated && auth.keyId == it->second.temporaryKId;
                    const bool messageNumberMatched = it != m_warmStartTransactions.end() &&
                        kmm->getHasMessageNumber() && kmm->getMessageNumber() == it->second.warmStartMN;
                    validWarmAck = it != m_warmStartTransactions.end() &&
                        it->second.state == WarmStartState::WAIT_WARM_ACK &&
                        (messageNumberMatched || tempKeyAuthenticated);

                    if (it != m_warmStartTransactions.end() && it->second.state == WarmStartState::WAIT_WARM_ACK) {
                        LogInfoEx(LOG_P25, P25_KMM_STR ", Warm-Start acknowledgment correlation, RSI = %u, hasMN = %u, MN = %u, expectedMN = %u, authKeyId = $%04X, tempKId = $%04X, valid = %u",
                            kmm->getSrcLLId(), kmm->getHasMessageNumber() ? 1U : 0U, kmm->getMessageNumber(), it->second.warmStartMN,
                            auth.keyId, it->second.temporaryKId, validWarmAck ? 1U : 0U);
                    }

                    // if the Warm-Start acknowledgment is valid, update the transaction state and deadline
                    if (validWarmAck) {
                        temporaryKId = it->second.temporaryKId;
                        it->second.state = WarmStartState::WAIT_REKEY_ACK;
                        it->second.deadline = monotonicMilliseconds() + WARM_START_TIMEOUT_MS;
                    }
                }

                if (!validWarmAck) {
                    LogWarning(LOG_P25, P25_KMM_STR ", unsolicited or mismatched Warm-Start acknowledgment, RSI = %u", kmm->getSrcLLId());
                    return nullptr;
                }

                bool temporaryKeyAccepted = false;
                for (const auto& status : kmm->getKeyStatus()) {
                    if (status.algId() == ALGO_AES_256 && status.kId() == temporaryKId &&
                        status.status() == KMM_Status::CMD_PERFORMED)
                        temporaryKeyAccepted = true;
                }

                if (!temporaryKeyAccepted) {
                    eraseWarmStart(kmm->getSrcLLId());
                    return nullptr;
                }

                UInt8Array rekey = write_KMM_Rekey_Command(llId, kmm->getSrcLLId(), KMM_HelloFlag::REKEY_REQUEST_UKEK, 
                    payloadSize, auth, additionalResponses, true);
                if (rekey == nullptr)
                    eraseWarmStart(kmm->getSrcLLId());

                return rekey;
            }

            // rekey acknowledgments must correlate to every emitted Rekey batch and be
            // authenticated by one of the permanent TEKs delivered by the transaction
            {
                std::lock_guard<std::mutex> lock(m_warmStartMutex);

                // find the warm start transaction corresponding to the source LLID
                auto it = m_warmStartTransactions.find(kmm->getSrcLLId());
                if (it != m_warmStartTransactions.end() && it->second.state == WarmStartState::WAIT_REKEY_ACK) {
                    auto mn = std::find(it->second.pendingRekeyMNs.begin(), it->second.pendingRekeyMNs.end(), kmm->getMessageNumber());
                    bool statusesAccepted = kmm->getAckMessageId() == KMM_MessageType::REKEY_CMD && kmm->getHasMessageNumber() && mn != it->second.pendingRekeyMNs.end() &&
                        kmm->getNumberOfKeyStatus() > 0U;

                    // verify that each key status in the acknowledgment is accepted and corresponds to a permitted final key ID
                    for (const auto& status : kmm->getKeyStatus()) {
                        statusesAccepted = statusesAccepted && status.status() == KMM_Status::CMD_PERFORMED &&
                            std::find(it->second.permittedFinalKIds.begin(), it->second.permittedFinalKIds.end(),
                                status.kId()) != it->second.permittedFinalKIds.end();
                    }

                    // the APX authenticates the rekey acknowledgment with the temporary TEK
                    // from warm start; some radios use one of the delivered permanent TEKs
                    const bool macByTemporaryTEK = auth.keyId != 0U && auth.keyId == it->second.temporaryKId;
                    const bool macByPermanentTEK =
                        std::find(it->second.permittedFinalKIds.begin(), it->second.permittedFinalKIds.end(), auth.keyId) != it->second.permittedFinalKIds.end();
                    const bool authorized = statusesAccepted && (macByTemporaryTEK || macByPermanentTEK);

                    // check if the rekey acknowledgment is authorized
                    if (!authorized) {
                        LogWarning(LOG_P25, P25_KMM_STR ", rekey acknowledgment not authorized, RSI = %u, authKid = $%04X, tempKid = $%04X, statusesAccepted = %d", kmm->getSrcLLId(), auth.keyId, it->second.temporaryKId, statusesAccepted ? 1 : 0);
                        eraseBytes(it->second.temporaryTEK.data(), it->second.temporaryTEK.size());
                        m_warmStartTransactions.erase(it);
                    } else {
                        it->second.pendingRekeyMNs.erase(mn);
                        it->second.deadline = monotonicMilliseconds() + WARM_START_TIMEOUT_MS;

                        // if there are no more pending rekey message numbers, keep the transaction
                        // alive until changeover/Change-RSI completes the rekey request
                        if (it->second.pendingRekeyMNs.empty()) {
                            rekeyComplete = true;
                            changeoverSupersededKeysetId = it->second.supersededKeysetId;
                            changeoverActiveKeysetId = it->second.activeKeysetId;
                            eraseBytes(it->second.temporaryTEK.data(), it->second.temporaryTEK.size());
                            it->second.state = WarmStartState::WAIT_CHANGEOVER_RSP;
                            it->second.deadline = monotonicMilliseconds() + WARM_START_TIMEOUT_MS;
                        }
                    }
                }
            }

            // if the rekey process is complete, issue a changeover command
            if (rekeyComplete && m_network->m_kmfChangeoverAfterRekey) {
                m_network->subscriberOperations().complete(SubscriberOperationStore::Protocol::P25, SubscriberOperationStore::Kind::KMM_REKEY, llId, 0U);

                {
                    std::lock_guard<std::mutex> lock(m_warmStartMutex);
                    m_pendingChangeoverKeyset[kmm->getSrcLLId()] = changeoverActiveKeysetId;
                }
                return write_KMM_Changeover_Command(llId, kmm->getSrcLLId(), changeoverSupersededKeysetId, changeoverActiveKeysetId, payloadSize);
            }
            else if (rekeyComplete) {
                m_network->subscriberOperations().complete(SubscriberOperationStore::Protocol::P25, SubscriberOperationStore::Kind::KMM_REKEY, llId, 0U);
                const uint16_t changeRsiMN = reserveOutboundMessageNumbers(llId);
                UInt8Array changeRsi = write_KMM_ChangeRSI_Command(llId, kmm->getSrcLLId(),
                    changeRsiMN, changeRsiMN, payloadSize, auth, true);
                if (changeRsi == nullptr)
                    eraseWarmStart(kmm->getSrcLLId());
                return changeRsi;
            }
        }
        break;

        case KMM_MessageType::DEREG_CMD:
        {
            KMMDeregistrationCommand* kmm = static_cast<KMMDeregistrationCommand*>(frame.get());
            eraseWarmStart(kmm->getSrcLLId());
            uint8_t respKind = kmm->getResponseKind();
            LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u", kmm->toString().c_str(), llId);

            // ignore Response Kind 2 command requests initiated from a SU
            if (respKind == KMM_ResponseKind::DELAYED) {
                LogWarning(LOG_P25, P25_KMM_STR ", %s, discarding SU initiated Response Kind 2 command, llId = %u", kmm->toString().c_str(), llId);
                return nullptr;
            }

            // response Kind 1 requests no OTAR response message
            if (respKind == KMM_ResponseKind::NONE) {
                if (m_verbose) {
                    LogInfoEx(LOG_P25, P25_KMM_STR ", %s, Response Kind 1 request, no OTAR response sent, llId = %u", kmm->toString().c_str(), llId);
                }
                return nullptr;
            }

            // respond with No-Service if KMF services are disabled
            if (!m_network->m_kmfServicesEnabled)
                return write_KMM_NoService(llId, kmm->getSrcLLId(), payloadSize, auth);
            else {
                m_dliRegistered.erase(kmm->getSrcLLId());
                return write_KMM_Dereg_Response(llId, kmm->getSrcLLId(), payloadSize, auth);
            }
        }
        break;
        case KMM_MessageType::REG_CMD:
        {
            KMMRegistrationCommand* kmm = static_cast<KMMRegistrationCommand*>(frame.get());
            if (kmm->getKMFRSI() != m_network->m_kmfRsi || !m_network->m_kmfServicesEnabled)
                return write_KMM_NoService(llId, kmm->getSrcLLId(), payloadSize, auth);

            m_dliRegistered[kmm->getSrcLLId()] = true;
            KMMRegistrationResponse response;
            response.setSrcLLId(m_network->m_kmfRsi);
            response.setDstLLId(kmm->getSrcLLId());
            response.setResponseKind(KMM_ResponseKind::NONE);
            response.setStatus(KMM_Status::CMD_PERFORMED);
            return encode_KMM_Response(response, payloadSize, auth);
        }
        break;
        case KMM_MessageType::REG_RSP:
        {
            KMMRegistrationResponse* kmm = static_cast<KMMRegistrationResponse*>(frame.get());
            LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, status = $%02X (%s)", kmm->toString().c_str(),
                llId, kmm->getStatus(), statusToString(kmm->getStatus()).c_str());
        }
        break;

        case KMM_MessageType::UNABLE_TO_DECRYPT:
        {
            KMMUnableToDecrypt* kmm = static_cast<KMMUnableToDecrypt*>(frame.get());
            LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, status = $%02X (%s)", kmm->toString().c_str(),
                llId, kmm->getStatus(), statusToString(kmm->getStatus()).c_str());
        }
        break;

        default:
        {
            LogWarning(LOG_P25, P25_KMM_STR ", unsupported inbound messageId = $%02X, RSI = %u", frame->getMessageId(), frame->getSrcLLId());
            return makeNack(KMM_Status::INVALID_MSG_ID);
        }
        break;
    } // switch (frame->getMessageId())

    return nullptr;
}

/* Encrypt/decrypt KMM frame. */

UInt8Array P25OTARService::cryptKMM(uint8_t algoId, uint16_t kid, uint8_t* mi, const uint8_t* buffer, uint32_t len, bool encrypt)
{
    assert(buffer != nullptr);

    // AACA-D 12.4: a DLD KMM is at most 512 octets including the three
    // octets excluded from Message Length
    if (len < 10U || len > 512U) {
        LogError(LOG_P25, P25_KMM_STR ", invalid DLD KMM length, len = %u", len);
        return nullptr;
    }

    P25Crypto crypto;
    if (!encrypt)
        crypto.setMI(mi);
    else {
        crypto.generateMI();
        crypto.getMI(mi);
    }

    UInt8Array outBuffer = std::make_unique<uint8_t[]>(len);
    ::memset(outBuffer.get(), 0x00U, len);
    ::memcpy(outBuffer.get(), buffer, len);

    if (algoId == P25DEF::ALGO_UNENCRYPT)
        return outBuffer;

    ::EKCKeyItem keyItem = resolveTEK(kid, algoId);
    // find() searches the existing EKC <Keys> collection only. UKEKs are kept
    // in the separate <UKEKs> collection and are available only via findUKEK().
    if (!keyItem.isInvalid()) {
        uint8_t key[P25DEF::MAX_ENC_KEY_LENGTH_BYTES];
        ::memset(key, 0x00U, P25DEF::MAX_ENC_KEY_LENGTH_BYTES);
        uint8_t keyLength = keyItem.getKey(key);

        if (m_network->m_debug)
            LogDebugEx(LOG_P25, "P25OTARService::cryptKMM()", "keyLength = %u", keyLength);

        LogInfoEx(LOG_P25, P25_KMM_STR ", algId = $%02X, kID = $%04X", algoId, kid);
        crypto.setTEKAlgoId(algoId);
        crypto.setKey(key, keyLength);
        crypto.generateKeystream();

        switch (algoId) {
        case P25DEF::ALGO_AES_256:
            crypto.cryptAES_PDU(outBuffer.get(), len);
            return outBuffer;
        default:
            LogError(LOG_P25, "unsupported KEK algorithm, algoId = $%02X", algoId);
            break;
        }
    }
    else {
        LogError(LOG_P25, P25_KMM_STR ", unable to %s outer KMM, KEK not found, algId = $%02X, kId = $%04X",
            encrypt ? "encrypt" : "decrypt", algoId, kid);
    }

    return nullptr;
}

/* Resolves a TEK locally, then from an upstream replica master. */

EKCKeyItem P25OTARService::resolveTEK(uint16_t kid, uint8_t algorithmId, uint32_t requestingRSI) const
{
    // attempt to resolve the TEK locally first, then from a warm start, and finally from an upstream replica master
    EKCKeyItem local = m_network->m_cryptoLookup->find(kid);
    if (!local.isInvalid() && (algorithmId == ALGO_UNENCRYPT || local.algId() == algorithmId))
        return local;

    // attempt to resolve the TEK from a warm start if it was not found locally
    EKCKeyItem temporary = resolveWarmStartTEK(kid, requestingRSI);
    if (!temporary.isInvalid() && (algorithmId == ALGO_UNENCRYPT || temporary.algId() == algorithmId))
        return temporary;

    const uint32_t lookupId = ((uint32_t)algorithmId << 16U) | kid;
    const uint64_t requestedAt = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();

    // scope is intentional
    {
        std::lock_guard<std::mutex> lock(m_upstreamKeyMutex);
        m_upstreamTEKs.erase(lookupId);
    }

    if (!m_network->requestUpstreamTEK(kid, algorithmId, requestingRSI))
        return EKCKeyItem();

    // wait for the upstream TEK to be received or until the timeout expires
    std::unique_lock<std::mutex> lock(m_upstreamKeyMutex);
    const bool received = m_upstreamKeyReady.wait_for(lock,
        std::chrono::milliseconds(UPSTREAM_KEY_TIMEOUT_MS), [&]() {
            auto it = m_upstreamTEKs.find(lookupId);
            return it != m_upstreamTEKs.end() && it->second.receivedAt >= requestedAt;
        });

    if (!received)
        return EKCKeyItem();

    const UpstreamKey result = m_upstreamTEKs[lookupId];

    return makeEKCKey(result.key, result.algorithmId, result.keyLength);
}

/* Resolves a UKEK locally, then from an upstream replica master. */

EKCKeyItem P25OTARService::resolveUKEK(uint32_t rsi) const
{
    // attempt to resolve the UKEK locally first, then from an upstream replica master
    EKCKeyItem local = m_network->m_cryptoLookup->findUKEK(rsi);
    if (!local.isInvalid())
        return local;

    // if the UKEK was not found locally, request it from an upstream replica master
    const uint64_t requestedAt = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();

    // scope is intentional
    {
        std::lock_guard<std::mutex> lock(m_upstreamKeyMutex);
        m_upstreamUKEKs.erase(rsi);
    }

    if (!m_network->requestUpstreamUKEK(rsi))
        return EKCKeyItem();

    // wait for the upstream UKEK to be received or until the timeout expires
    std::unique_lock<std::mutex> lock(m_upstreamKeyMutex);
    const bool received = m_upstreamKeyReady.wait_for(lock,
        std::chrono::milliseconds(UPSTREAM_KEY_TIMEOUT_MS), [&]() {
            auto it = m_upstreamUKEKs.find(rsi);
            return it != m_upstreamUKEKs.end() && it->second.receivedAt >= requestedAt;
        });

    if (!received)
        return EKCKeyItem();

    const UpstreamKey result = m_upstreamUKEKs[rsi];

    return makeEKCKey(result.key, result.algorithmId, result.keyLength, rsi);
}

/* Resolves a temporary TEK belonging to an active Warm-Start transaction. */

EKCKeyItem P25OTARService::resolveWarmStartTEK(uint16_t kid, uint32_t rsi) const
{
    std::lock_guard<std::mutex> lock(m_warmStartMutex);

    // iterate through active warm-start transactions to find the matching temporary TEK
    for (const auto& entry : m_warmStartTransactions) {
        const WarmStartTransaction& transaction = entry.second;
        if (transaction.temporaryKId != kid || (rsi != 0U && entry.first != rsi))
            continue;

        std::ostringstream hex;
        hex << std::hex << std::uppercase << std::setfill('0');
        for (uint8_t byte : transaction.temporaryTEK)
            hex << std::setw(2) << (uint32_t)byte;

        EKCKeyItem key;
        key.rsiId(entry.first);
        key.algId(ALGO_AES_256);
        key.kId(kid);
        key.sln(0U);
        key.keyMaterial(hex.str());
        return key;
    }

    return EKCKeyItem();
}

/* Erases a warm start transaction for the given requesting RSI. */

void P25OTARService::eraseWarmStart(uint32_t rsi)
{
    std::lock_guard<std::mutex> lock(m_warmStartMutex);

    // find the warm start transaction for the given RSI and erase it if it exists
    auto it = m_warmStartTransactions.find(rsi);
    if (it != m_warmStartTransactions.end()) {
        eraseBytes(it->second.temporaryTEK.data(), it->second.temporaryTEK.size());
        m_warmStartTransactions.erase(it);
    }
}

/* Resolves the required outer-encryption context for a generated response. */

bool P25OTARService::resolveResponseSecurity(const uint8_t* data, uint32_t len, bool& encrypted,
    uint8_t& algoId, uint16_t& kid) const
{
    if (data == nullptr) {
        LogError(LOG_P25, P25_KMM_STR ", cannot resolve outer encryption for a null generated response");
        return false;
    }

    const uint8_t messageId = len > 0U ? data[0U] : KMM_MessageType::NULL_CMD;
    const uint32_t declaredLength = len >= 3U ?
        ((((uint32_t)data[1U] << 8U) | data[2U]) + 3U) : 0U;
    if (len < 10U || len > 512U || declaredLength != len) {
        LogError(LOG_P25, P25_KMM_STR ", cannot outer-encrypt generated KMM: invalid length, messageId = $%02X, declared/actual = %u/%u",
            messageId, declaredLength, len);
        return false;
    }

    // check if the message is a warm start command, which does not require outer encryption
    if (messageId == KMM_MessageType::WARM_START_CMD) {
        encrypted = false;
        algoId = ALGO_UNENCRYPT;
        kid = 0U;
        return true;
    }

    if (!requiresEncryptedKMM(messageId))
        return true;

    // this is locally generated and its total length has already been checked;
    // decode only the common header: the bounded air-facing factory intentionally
    // rejects nested-count messages such as RK3 until it has a structural validator
    KMMOpaqueFrame response;
    if (!response.decode(data) || response.getMACType() != KMM_MAC::ENH_MAC ||
        response.getMACAlgId() != ALGO_AES_256 || response.getMACKId() == 0U) {
        LogError(LOG_P25, P25_KMM_STR ", generated KMM requires outer encryption but has no usable enhanced-MAC TEK context, messageId = $%02X, macType = $%02X, macAlgId = $%02X, macKId = $%04X",
            messageId, response.getMACType(), response.getMACAlgId(), response.getMACKId());
        return false;
    }

    // resolve the outer TEK for the generated KMM response
    EKCKeyItem outerTek = resolveTEK(response.getMACKId(), response.getMACAlgId(), response.getDstLLId());
    if (outerTek.isInvalid()) {
        LogError(LOG_P25, P25_KMM_STR ", generated KMM requires outer encryption but MAC TEK was not found, messageId = $%02X, algId = $%02X, kId = $%04X",
            messageId, response.getMACAlgId(), response.getMACKId());
        return false;
    }

    if (outerTek.algId() != response.getMACAlgId()) {
        LogError(LOG_P25, P25_KMM_STR ", generated KMM outer TEK algorithm mismatch, messageId = $%02X, required/found algId = $%02X/$%02X, kId = $%04X",
            messageId, response.getMACAlgId(), outerTek.algId(), response.getMACKId());
        return false;
    }

    algoId = response.getMACAlgId();
    kid = response.getMACKId();
    encrypted = true;

    if (m_debug) {
        LogDebugEx(LOG_P25, "P25OTARService::resolveResponseSecurity()",
            "selected outer encryption for generated KMM, messageId = $%02X, algId = $%02X, kId = $%04X",
            messageId, algoId, kid);
    }

    return true;
}

/* Helper used to return a Rekey-Command KMM to the calling SU. */

UInt8Array P25OTARService::write_KMM_Rekey_Command(uint32_t llId, uint32_t kmmRSI, uint8_t flags, uint32_t* payloadSize,
    const KMMAuthContext& auth, std::vector<std::vector<uint8_t>>* additionalResponses, bool useWarmStartTEK)
{
    uint8_t mi[MI_LENGTH_BYTES];
    ::memset(mi, 0x00U, MI_LENGTH_BYTES);

    P25Crypto crypto;
    crypto.generateMI();
    crypto.getMI(mi);

    KMMRekeyCommand outKmm = KMMRekeyCommand();

    uint8_t kekKey[P25DEF::MAX_ENC_KEY_LENGTH_BYTES];
    ::memset(kekKey, 0x00U, P25DEF::MAX_ENC_KEY_LENGTH_BYTES);

    uint8_t kekAlgId = P25DEF::ALGO_UNENCRYPT;
    uint16_t kekKId = 0U;

    // the inner key-wrapping KEK is always the UKEK; during warm start the
    // temporary TEK only protects the outer KMM and MAC until the permanent
    // TEKs have been delivered
    ::EKCKeyItem keyItem = resolveUKEK(kmmRSI);
    ::EKCKeyItem warmStartTekItem;
    if (useWarmStartTEK) {
        uint16_t temporaryKId = 0U;

        // scope is intentional
        {
            std::lock_guard<std::mutex> lock(m_warmStartMutex);

            // look up the warm start transaction for the given RSI
            auto it = m_warmStartTransactions.find(kmmRSI);
            if (it != m_warmStartTransactions.end())
                temporaryKId = it->second.temporaryKId;
        }

        if (temporaryKId != 0U)
            warmStartTekItem = resolveWarmStartTEK(temporaryKId, kmmRSI);
    }

    // if a valid key item was resolved, extract its key, algorithm ID, and key ID
    if (!keyItem.isInvalid()) {
        uint8_t keyLength = keyItem.getKey(kekKey);

        kekAlgId = keyItem.algId();
        kekKId = keyItem.kId();

        if (m_network->m_debug)
            LogDebugEx(LOG_P25, "P25OTARService::cryptKMM()", "keyLength = %u", keyLength);
    }
    else {
        if (!m_allowNoUKEKRekey) {
            LogError(LOG_P25, P25_KMM_STR", %s, aborting rekey, no KEK to keyload with, llId = %u, RSI = %u", outKmm.toString().c_str(),
                outKmm.getSrcLLId(), outKmm.getDstLLId());
            return nullptr;
        } else {
            LogWarning(LOG_P25, P25_KMM_STR", %s, WARNING WARNING WARNING, rekey without KEK enabled, WARNING WARNING WARNING, keys transmitted in the clear, llId = %u, RSI = %u", outKmm.toString().c_str(),
                outKmm.getSrcLLId(), outKmm.getDstLLId());
        }
    }

    outKmm.setDecryptInfoFmt(KMM_DECRYPT_INSTRUCT_NONE);
    outKmm.setSrcLLId(m_network->m_kmfRsi);
    outKmm.setDstLLId(kmmRSI);

    outKmm.setMACType(KMM_MAC::ENH_MAC);
    outKmm.setMACFormat(auth.authenticated ? auth.format : KMM_MAC_FORMAT_CBC);
    outKmm.setHasMessageNumber(true);

    outKmm.setAlgId(kekAlgId);
    outKmm.setKId(kekKId);

    lookups::RadioId ridEntry = m_network->m_ridLookup->find(kmmRSI);
    std::vector<uint16_t> allowedKIds;
    if (ridEntry.radioDefault()) {
        LogWarning(LOG_P25, P25_KMM_STR ", %s, aborting rekey, RID %u has no key policy entry", outKmm.toString().c_str(), kmmRSI);
        return nullptr;
    }

    allowedKIds = ridEntry.allowedKIds();

    // AACA-D 13.5: the MAC key is a TEK, never the UKEK used for inner
    // key wrap; select an AES TEK already authorized for this subscriber
    EKCKeyItem macTekItem;
    if (useWarmStartTEK) {
        macTekItem = warmStartTekItem;
    } else if (auth.authenticated) {
        macTekItem = resolveTEK(auth.keyId, auth.algorithmId, kmmRSI);

        // ensure that the resolved MAC TEK is valid and authorized for this subscriber
        if (macTekItem.isInvalid() || macTekItem.algId() != auth.algorithmId ||
            (!allowedKIds.empty() && std::find(allowedKIds.begin(), allowedKIds.end(), auth.keyId) == allowedKIds.end())) {
            LogError(LOG_P25, P25_KMM_STR ", %s, authenticated request MAC TEK is not authorized for response, RSI = %u",
                outKmm.toString().c_str(), kmmRSI);
            return nullptr;
        }
    } else {
        // attempt to find a suitable MAC TEK from the local key storage
        for (const EKCKeyItem& candidate : m_network->m_cryptoLookup->keys()) {
            if (candidate.algId() == ALGO_AES_256 &&
                (allowedKIds.empty() || std::find(allowedKIds.begin(), allowedKIds.end(),
                    (uint16_t)candidate.kId()) != allowedKIds.end())) {
                macTekItem = candidate;
                break;
            }
        }

        // if no suitable MAC TEK was found locally, attempt to resolve from upstream
        if (macTekItem.isInvalid()) {
            for (uint16_t allowedKId : allowedKIds) {
                macTekItem = resolveTEK(allowedKId, ALGO_AES_256, kmmRSI);
                if (!macTekItem.isInvalid())
                    break;
            }
        }
    }

    // ensure that a valid MAC TEK (Traffic Encryption Key) has been selected for the KMM response
    if (macTekItem.isInvalid()) {
        LogError(LOG_P25, P25_KMM_STR ", %s, no common AES TEK available for MAC, RSI = %u",
            outKmm.toString().c_str(), kmmRSI);
        return nullptr;
    }

    uint8_t macTek[P25DEF::MAX_ENC_KEY_LENGTH_BYTES];
    ::memset(macTek, 0x00U, sizeof(macTek));
    macTekItem.getKey(macTek);
    outKmm.setMACAlgId(macTekItem.algId());
    outKmm.setMACKId((uint16_t)macTekItem.kId());

    uint8_t supersededKeysetId = 1U;
    uint8_t rekeyKeysetId = 2U;
    {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);
        auto activeIt = m_activeKeysetId.find(kmmRSI);
        if (activeIt == m_activeKeysetId.end()) {
            FILE* state = ::fopen("/etc/dvm/otar_keyset.state", "rb");
            if (state != nullptr) {
                unsigned int stateRsi = 0U;
                unsigned int stateKeyset = 0U;
                while (::fscanf(state, "%u %u", &stateRsi, &stateKeyset) == 2) {
                    if (stateKeyset >= 1U && stateKeyset <= 15U)
                        m_activeKeysetId[stateRsi] = (uint8_t)stateKeyset;
                }
                ::fclose(state);
                activeIt = m_activeKeysetId.find(kmmRSI);
            }
        }
        if (activeIt != m_activeKeysetId.end() && activeIt->second != 0U)
            supersededKeysetId = activeIt->second;
        rekeyKeysetId = (supersededKeysetId == 1U) ? 2U : 1U;
    }

    KeysetItem ks;
    ks.keysetId(rekeyKeysetId);
    ks.algId(ALGO_AES_256); // we currently can only OTAR AES256 keys
    if (kekAlgId != P25DEF::ALGO_UNENCRYPT)
        ks.keyLength(P25DEF::MAX_WRAPPED_ENC_KEY_LENGTH_BYTES);
    else
        ks.keyLength(P25DEF::MAX_ENC_KEY_LENGTH_BYTES);

    // build the authorized TEK set from local storage and fill policy-listed
    // misses from an upstream replica master
    std::vector<EKCKeyItem> rekeyItems = m_network->m_cryptoLookup->keys();
    for (uint16_t allowedKId : allowedKIds) {
        const bool present = std::any_of(rekeyItems.begin(), rekeyItems.end(),
            [allowedKId](const EKCKeyItem& item) { return item.kId() == allowedKId; });

        // if the allowed key ID is not present locally, attempt to resolve it from upstream
        if (!present) {
            EKCKeyItem upstream = resolveTEK(allowedKId, ALGO_AES_256, kmmRSI);
            if (!upstream.isInvalid())
                rekeyItems.push_back(upstream);
        }
    }

    // iterate through all available AES-256 keys and prepare them for inclusion in the KMM response
    for (EKCKeyItem keyItem : rekeyItems) {
        if (keyItem.algId() != ALGO_AES_256) {
            LogWarning(LOG_P25, P25_KMM_STR", %s, ignoring kId = %u, is not an AES-256 key, llId = %u, RSI = %u", outKmm.toString().c_str(),
                keyItem.kId(), outKmm.getSrcLLId(), outKmm.getDstLLId());
            continue;
        }

        // check if this keyItem is allowed for the RID
        if (!allowedKIds.empty() && std::find(allowedKIds.begin(), allowedKIds.end(), (uint16_t)keyItem.kId()) == allowedKIds.end()) {
            if (m_verbose) {
                LogInfoEx(LOG_P25, P25_KMM_STR ", %s, skipping kId = %u; not allowed for RID %u", outKmm.toString().c_str(),
                    keyItem.kId(), kmmRSI);
            }
            continue;
        }

        uint8_t key[P25DEF::MAX_WRAPPED_ENC_KEY_LENGTH_BYTES];
        ::memset(key, 0x00U, P25DEF::MAX_WRAPPED_ENC_KEY_LENGTH_BYTES);
        uint8_t keyLength = keyItem.getKey(key);

        // encrypt key
        UInt8Array wrappedKey = nullptr;
        if (kekAlgId != P25DEF::ALGO_UNENCRYPT) {
            wrappedKey = crypto.cryptAES_TEK(kekKey, key, keyLength);
            keyLength = P25DEF::MAX_WRAPPED_ENC_KEY_LENGTH_BYTES;
        } else {
            wrappedKey = std::make_unique<uint8_t[]>(P25DEF::MAX_WRAPPED_ENC_KEY_LENGTH_BYTES);
            ::memcpy(wrappedKey.get(), key, keyLength);
        }

        p25::kmm::KeyItem ki = p25::kmm::KeyItem();
        ki.keyFormat(KMM_KEY_FORMAT_TEK);
        ki.kId((uint16_t)keyItem.kId());
        ki.sln((uint16_t)keyItem.sln());
        ki.setKey(wrappedKey.get(), keyLength);

        ks.push_back(ki);
    }

    if (ks.keys().size() == 0U) {
        LogWarning(LOG_P25, P25_KMM_STR", %s, aborting rekey, no keys to keyload, llId = %u, RSI = %u", outKmm.toString().c_str(),
            outKmm.getSrcLLId(), outKmm.getDstLLId());
        return nullptr;
    }

    // AACA-D permits a multi-KMM response and defines the D bit as
    // "more to follow". Emit independently authenticated RK3 Rekey Commands,
    // each with its own monotonically increasing MN and no more than four
    // wrapped keys. Each command is answered by its own Rekey-Acknowledgment.
    static constexpr size_t MAX_KEYS_PER_REKEY = 4U;
    static constexpr uint32_t MAX_NATIVE_ENCRYPTED_KMM_LENGTH = (19U * P25_PDU_CONFIRMED_DATA_LENGTH_BYTES) - 13U - 4U;
    const std::vector<p25::kmm::KeyItem> keys = ks.keys();
    const size_t batchCount = (keys.size() + MAX_KEYS_PER_REKEY - 1U) / MAX_KEYS_PER_REKEY;
    const uint16_t mn = reserveOutboundMessageNumbers(llId, (uint16_t)batchCount);
    UInt8Array firstFrame;

    // prepare to batch keys into multiple RK3 Rekey Commands if necessary
    if (additionalResponses != nullptr)
        additionalResponses->clear();

    // iterate over each batch of keys and construct the corresponding RK3 Rekey Command
    for (size_t batchIndex = 0U; batchIndex < batchCount; batchIndex++) {
        KeysetItem batchKeyset;
        batchKeyset.keysetId(ks.keysetId());
        batchKeyset.algId(ks.algId());
        batchKeyset.keyLength(ks.keyLength());

        const size_t begin = batchIndex * MAX_KEYS_PER_REKEY;
        const size_t end = std::min(begin + MAX_KEYS_PER_REKEY, keys.size());
        for (size_t i = begin; i < end; i++)
            batchKeyset.push_back(keys[i]);

        // KMMRekeyCommand owns its MI buffer and is intentionally built per
        // packet here -- do not copy outKmm: the KMM classes are not
        // safely copyable, and every RK3 is an independent authenticated KMM
        KMMRekeyCommand batch;
        batch.setDecryptInfoFmt(KMM_DECRYPT_INSTRUCT_NONE);
        batch.setSrcLLId(m_network->m_kmfRsi);
        batch.setDstLLId(kmmRSI);
        batch.setMACType(KMM_MAC::ENH_MAC);
        batch.setMACFormat(auth.authenticated ? auth.format : KMM_MAC_FORMAT_CBC);
        batch.setHasMessageNumber(true);
        batch.setAlgId(kekAlgId);
        batch.setKId(kekKId);
        batch.setMACAlgId(macTekItem.algId());
        batch.setMACKId((uint16_t)macTekItem.kId());
        batch.setKeysets(std::vector<KeysetItem>{batchKeyset});
        batch.setMessageNumber((uint16_t)(mn + batchIndex));
        batch.setComplete((batchIndex + 1U) == batchCount);
        LogInfoEx(LOG_P25, P25_KMM_STR ", generated REKEY_CMD, MN = %u, macAlg = $%02X, macKId = $%04X, macFormat = $%02X, authFormat = $%02X, authKeyId = $%04X",
            batch.getMessageNumber(), batch.getMACAlgId(), batch.getMACKId(), batch.getMACFormat(), auth.format, auth.keyId);

        // check if the frame length exceeds the maximum allowed native encrypted KMM length
        const uint32_t frameLength = batch.fullLength();
        if (frameLength > MAX_NATIVE_ENCRYPTED_KMM_LENGTH) {
            LogError(LOG_P25, P25_KMM_STR ", %s, four-key rekey batch exceeds native PDU transport, len/max = %u/%u, llId = %u, RSI = %u",
                batch.toString().c_str(), frameLength, MAX_NATIVE_ENCRYPTED_KMM_LENGTH,
                batch.getSrcLLId(), batch.getDstLLId());
            return write_KMM_NoService(llId, kmmRSI, payloadSize, auth);
        }

        std::vector<uint8_t> encoded(frameLength, 0x00U);
        batch.encode(encoded.data());
        batch.generateMAC(macTek, encoded.data());

        if (m_verbose) {
            LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, kId = $%04X, RSI = %u, batch = %u/%u, keyCount = %u, moreToFollow = %u",
                batch.toString().c_str(), batch.getSrcLLId(), batch.getKId(), batch.getDstLLId(), uint32_t(batchIndex + 1U),
                uint32_t(batchCount), uint32_t(end - begin), batch.getComplete() ? 0U : 1U);
        }

        if (batchIndex == 0U) {
            if (payloadSize != nullptr)
                *payloadSize = frameLength;

            firstFrame = std::make_unique<uint8_t[]>(frameLength);
            ::memcpy(firstFrame.get(), encoded.data(), frameLength);
        }
        else if (additionalResponses != nullptr) {
            additionalResponses->push_back(std::move(encoded));
        }
    }

    // track every Rekey transaction so changeover is issued only after all of its
    // batches are acknowledged; warm start reuses its existing transaction
    // direct Rekey creates the transaction here
    {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);

        // look up the Warm Start transaction, or replace any stale direct-rekey
        // transaction with the newly emitted command sequence.
        auto it = m_warmStartTransactions.find(kmmRSI);
        if (!useWarmStartTEK) {
            if (it != m_warmStartTransactions.end())
                eraseBytes(it->second.temporaryTEK.data(), it->second.temporaryTEK.size());

            WarmStartTransaction transaction;
            transaction.state = WarmStartState::WAIT_REKEY_ACK;
            transaction.llId = llId;
            transaction.rsi = kmmRSI;
            transaction.supersededKeysetId = supersededKeysetId;
            transaction.activeKeysetId = rekeyKeysetId;
            for (const p25::kmm::KeyItem& deliveredKey : keys)
                transaction.permittedFinalKIds.push_back(deliveredKey.kId());

            m_warmStartTransactions[kmmRSI] = std::move(transaction);
            it = m_warmStartTransactions.find(kmmRSI);
        }

        if (it != m_warmStartTransactions.end()) {
            it->second.pendingRekeyMNs.clear();

            for (size_t batchIndex = 0U; batchIndex < batchCount; ++batchIndex)
                it->second.pendingRekeyMNs.push_back((uint16_t)(mn + batchIndex));

            it->second.supersededKeysetId = supersededKeysetId;
            it->second.activeKeysetId = rekeyKeysetId;
            it->second.deadline = monotonicMilliseconds() + WARM_START_TIMEOUT_MS;
            LogInfoEx(LOG_P25, P25_KMM_STR ", rekey keyset selection, RSI = %u, supersededKeysetId = $%02X, activeKeysetId = $%02X",
                kmmRSI, supersededKeysetId, rekeyKeysetId);
        }
    }

    return firstFrame;
}

/* Builds the clear, temporary-TEK-authenticated Warm-Start Command. */

UInt8Array P25OTARService::write_KMM_WarmStart_Command(uint32_t llId, uint32_t kmmRSI,
    uint32_t* payloadSize, bool dataLinkIndependent)
{
    if (payloadSize != nullptr)
        *payloadSize = 0U;

    // ensure that the UKEK is resolved and valid before proceeding
    EKCKeyItem ukek = resolveUKEK(kmmRSI);
    if (ukek.isInvalid() || ukek.algId() != ALGO_AES_256) {
        LogWarning(LOG_P25, P25_KMM_STR ", cannot start Warm Start; AES-256 UKEK unavailable, RSI = %u", kmmRSI);
        return nullptr;
    }

    uint8_t ukekBytes[P25DEF::MAX_ENC_KEY_LENGTH_BYTES] = { 0U };
    if (ukek.getKey(ukekBytes) != P25DEF::MAX_ENC_KEY_LENGTH_BYTES)
        return nullptr;

    WarmStartTransaction transaction;
    bool reuseWarmStart = false;
    {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);
        auto existing = m_warmStartTransactions.find(kmmRSI);
        if (existing != m_warmStartTransactions.end() &&
            existing->second.state == WarmStartState::WAIT_WARM_ACK &&
            existing->second.temporaryKId != 0U)
        {
            transaction = existing->second;
            transaction.llId = llId;
            transaction.deadline = monotonicMilliseconds() + WARM_START_TIMEOUT_MS;
            transaction.warmStartRetries = 0U;
            reuseWarmStart = true;
        }
    }

    if (!reuseWarmStart) {
    {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);
        auto existing = m_warmStartTransactions.find(kmmRSI);
        if (existing != m_warmStartTransactions.end()) {
            if (existing->second.state == WarmStartState::WAIT_CHANGEOVER_RSP ||
                existing->second.state == WarmStartState::WAIT_COMPLETION_RSI_RSP ||
                existing->second.state == WarmStartState::WAIT_REKEY_ACK) {
                eraseBytes(existing->second.temporaryTEK.data(), existing->second.temporaryTEK.size());
                m_warmStartTransactions.erase(existing);
            }
            else {
                return nullptr;
            }
        }
    }
    // initialize a new warm start transaction for this RSI
    transaction.llId = llId;
    transaction.rsi = kmmRSI;
    transaction.warmStartMN = reserveOutboundMessageNumbers(llId);
    transaction.deadline = monotonicMilliseconds() + WARM_START_TIMEOUT_MS;
    transaction.warmStartRetries = 0U;
    transaction.dataLinkIndependent = dataLinkIndependent;

    lookups::RadioId ridEntry = m_network->m_ridLookup->find(kmmRSI);
    if (ridEntry.radioDefault() || !ridEntry.radioEnabled() || !ridEntry.canRekey())
        return nullptr;

    transaction.permittedFinalKIds = ridEntry.allowedKIds();
    if (transaction.permittedFinalKIds.empty()) {
        for (const EKCKeyItem& item : m_network->m_cryptoLookup->keys()) {
            if (item.algId() == ALGO_AES_256)
                transaction.permittedFinalKIds.push_back((uint16_t)item.kId());
        }
    }

    if (transaction.permittedFinalKIds.empty())
        return nullptr;

#if defined(ENABLE_SSL)
    // generate a cryptographically secure random temporary TEK for the warm start transaction
    if (RAND_bytes(transaction.temporaryTEK.data(), transaction.temporaryTEK.size()) != 1) {
        LogError(LOG_P25, P25_KMM_STR ", cryptographic random generation failed for Warm Start, RSI = %u", kmmRSI);
        return nullptr;
    }
#else
    LogError(LOG_P25, P25_KMM_STR ", Warm Start requires OpenSSL cryptographic random generation");
    return nullptr;
#endif

    // allocate a nonzero ALGID/KID pair not used by the local store or another
    // outstanding Warm-Start transaction
    std::random_device random;
    for (uint32_t attempts = 0U; attempts < 65535U && transaction.temporaryKId == 0U; ++attempts) {
        const uint16_t candidate = (uint16_t)random();
        if (candidate == 0U || !m_network->m_cryptoLookup->find(candidate).isInvalid())
            continue;
        bool pending = false;

        // scope is intentional
        {
            std::lock_guard<std::mutex> lock(m_warmStartMutex);

            // check if the candidate KID is already pending in another warm start transaction
            for (const auto& item : m_warmStartTransactions) {
                if (item.second.temporaryKId == candidate) {
                    pending = true;
                    break;
                }
            }
        }

        if (!pending)
            transaction.temporaryKId = candidate;
    }

    if (transaction.temporaryKId == 0U) {
        eraseBytes(transaction.temporaryTEK.data(), transaction.temporaryTEK.size());
        return nullptr;
    }
    }

    P25Crypto crypto;
    UInt8Array wrapped = crypto.cryptAES_TEK(ukekBytes, transaction.temporaryTEK.data(), P25DEF::MAX_ENC_KEY_LENGTH_BYTES);
    eraseBytes(ukekBytes, sizeof(ukekBytes));
    if (wrapped == nullptr) {
        eraseBytes(transaction.temporaryTEK.data(), transaction.temporaryTEK.size());
        return nullptr;
    }

    KeyItem warmKey;
    warmKey.keyFormat(KMM_KEY_FORMAT_TEK);
    warmKey.sln(0U);
    warmKey.kId(transaction.temporaryKId);
    warmKey.setKey(wrapped.get(), P25DEF::MAX_WRAPPED_ENC_KEY_LENGTH_BYTES);

    // build the Warm-Start command with the wrapped TEK and associated metadata
    KMMWarmStartCommand outKmm;
    outKmm.setSrcLLId(m_network->m_kmfRsi);
    outKmm.setDstLLId(kmmRSI);
    outKmm.setResponseKind(KMM_ResponseKind::IMMEDIATE);
    outKmm.setHasMessageNumber(true);
    outKmm.setMessageNumber(transaction.warmStartMN);
    outKmm.setMACType(KMM_MAC::ENH_MAC);
    outKmm.setMACAlgId(ALGO_AES_256);
    // AACA-D defines the Warm-Start MAC trailer KID as undefined. Correlation is
    // performed from the RSI transaction; do not expose a meaningful lookup ID.
    outKmm.setMACKId(0U);
    outKmm.setMACFormat(KMM_MAC_FORMAT_CBC);
    outKmm.setDecryptInfoFmt(KMM_DECRYPT_INSTRUCT_NONE);
    outKmm.setKEKAlgId(ukek.algId());
    outKmm.setKEKKId((uint16_t)ukek.kId());
    outKmm.setKeyLength(P25DEF::MAX_WRAPPED_ENC_KEY_LENGTH_BYTES);
    outKmm.setTEKAlgId(ALGO_AES_256);
    outKmm.setKey(warmKey);

    // encode the Warm-Start command and generate its MAC
    const uint32_t length = outKmm.fullLength();
    UInt8Array encoded = std::make_unique<uint8_t[]>(length);
    ::memset(encoded.get(), 0x00U, length);
    outKmm.encode(encoded.get());
    outKmm.generateMAC(transaction.temporaryTEK.data(), encoded.get());

    // remember the exact clear Warm-Start frame so a missed acknowledgment can be
    // retried with the same temporary TEK/KID/MN
    transaction.warmStartFrame.assign(encoded.get(), encoded.get() + length);

    // scope is intentional
    {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);

        // erase any previous warm start transaction for this RSI before storing the new one;
        // keep the frame but do not carry the old retry budget into a fresh Warm-Start
        auto old = m_warmStartTransactions.find(kmmRSI);
        if (old != m_warmStartTransactions.end())
            eraseBytes(old->second.temporaryTEK.data(), old->second.temporaryTEK.size());

        transaction.warmStartRetries = 0U;
        m_warmStartTransactions[kmmRSI] = transaction;
    }

    eraseBytes(transaction.temporaryTEK.data(), transaction.temporaryTEK.size());

    if (payloadSize != nullptr)
        *payloadSize = length;

    if (m_verbose) {
        LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, RSI = %u, temporaryKId = $%04X",
            outKmm.toString().c_str(), llId, kmmRSI, warmKey.kId());
    }

    return encoded;
}

/* Builds a same-RSI Change-RSI Command used to resynchronize message numbers. */

UInt8Array P25OTARService::write_KMM_ChangeRSI_Command(uint32_t llId, uint32_t kmmRSI,
    uint16_t currentSUMN, uint16_t initialMN, uint32_t* payloadSize,
    const KMMAuthContext& auth, bool completion)
{
    if (payloadSize != nullptr)
        *payloadSize = 0U;
    if (!auth.authenticated || auth.algorithmId != ALGO_AES_256)
        return nullptr;

    // resolve the TEK to be used for generating the MAC of the Change-RSI command
    EKCKeyItem macTekItem;
    if (completion) {
        lookups::RadioId ridEntry = m_network->m_ridLookup->find(kmmRSI);
        const std::vector<uint16_t> allowedKIds = ridEntry.allowedKIds();

        // completion follows the rekey and must use a delivered permanent TEK,
        // never the warm-start temporary TEK which the SU erases on REKEY_ACK
        if (auth.keyId != 0U &&
            (allowedKIds.empty() || std::find(allowedKIds.begin(), allowedKIds.end(), auth.keyId) != allowedKIds.end()))
            macTekItem = resolveTEK(auth.keyId, auth.algorithmId, kmmRSI);

        if (macTekItem.isInvalid()) {
            for (const EKCKeyItem& candidate : m_network->m_cryptoLookup->keys()) {
                if (candidate.algId() == ALGO_AES_256 &&
                    (allowedKIds.empty() || std::find(allowedKIds.begin(), allowedKIds.end(), (uint16_t)candidate.kId()) != allowedKIds.end())) {
                    macTekItem = candidate;
                    break;
                }
            }
        }

        if (macTekItem.isInvalid()) {
            for (uint16_t allowedKId : allowedKIds) {
                macTekItem = resolveTEK(allowedKId, ALGO_AES_256, kmmRSI);
                if (!macTekItem.isInvalid())
                    break;
            }
        }
    }
    else {
        if (auth.keyId == 0U)
            return nullptr;
        macTekItem = resolveTEK(auth.keyId, auth.algorithmId, kmmRSI);
    }

    if (macTekItem.isInvalid()) {
        LogError(LOG_P25, P25_KMM_STR ", cannot build Change-RSI Command; authenticated TEK unavailable, RSI = %u", kmmRSI);
        return nullptr;
    }

    // build the Change-RSI command structure
    KMMChangeRSI outKmm;
    outKmm.setSrcLLId(m_network->m_kmfRsi);
    outKmm.setDstLLId(kmmRSI);
    outKmm.setOldRSI(kmmRSI);
    outKmm.setNewRSI(kmmRSI);
    outKmm.setInitialMessageNumber(initialMN);
    outKmm.setHasMessageNumber(true);
    outKmm.setMessageNumber(currentSUMN);
    outKmm.setMACType(KMM_MAC::ENH_MAC);
    outKmm.setMACAlgId(macTekItem.algId());
    outKmm.setMACKId((uint16_t)macTekItem.kId());
    outKmm.setMACFormat(completion ? (uint8_t)KMM_MAC_FORMAT_CBC : auth.format);

    // encode the Change-RSI command and prepare it for MAC generation
    const uint32_t frameLength = outKmm.fullLength();
    UInt8Array encoded = std::make_unique<uint8_t[]>(frameLength);
    ::memset(encoded.get(), 0x00U, frameLength);
    outKmm.encode(encoded.get());

    uint8_t macTek[P25DEF::MAX_ENC_KEY_LENGTH_BYTES] = { 0U };
    macTekItem.getKey(macTek);
    outKmm.generateMAC(macTek, encoded.get());
    eraseBytes(macTek, sizeof(macTek));

    // scope is intentional
    {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);
        auto it = m_warmStartTransactions.find(kmmRSI);
        if (it == m_warmStartTransactions.end())
            return nullptr;

        it->second.state = completion ? WarmStartState::WAIT_COMPLETION_RSI_RSP : WarmStartState::WAIT_CHANGE_RSI_RSP;
        it->second.changeRsiCommandMN = currentSUMN;
        it->second.resynchronizedMN = initialMN;
        it->second.changeRsiMACKId = (uint16_t)macTekItem.kId();
        it->second.deadline = monotonicMilliseconds() + WARM_START_TIMEOUT_MS;
    }

    if (!completion)
        m_network->subscriberOperations().start(SubscriberOperationStore::Protocol::P25, SubscriberOperationStore::Kind::KMM_CHANGERSI, llId, 0U);
    else
        LogInfoEx(LOG_P25, P25_KMM_STR ", generated rekey completion Change-RSI Command, RSI = %u, headerMN = %u, initialMN = %u, macKId = $%04X", kmmRSI, currentSUMN, initialMN, (uint16_t)macTekItem.kId());

    if (payloadSize != nullptr)
        *payloadSize = frameLength;

    if (m_verbose) {
        LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, RSI = %u, currentSUMN = %u, initialMN = %u",
            outKmm.toString().c_str(), llId, kmmRSI, currentSUMN, initialMN);
    }

    return encoded;
}

/* Helper used to build a Changeover-Command KMM for an SU. */

UInt8Array P25OTARService::write_KMM_Changeover_Command(uint32_t llId, uint32_t kmmRSI,
    uint8_t supersededKeysetId, uint8_t activeKeysetId, uint32_t* payloadSize)
{
    if (payloadSize != nullptr)
        *payloadSize = 0U;

    // look up the RID entry for the given RSI and verify its eligibility for a Changeover command
    lookups::RadioId ridEntry = m_network->m_ridLookup->find(kmmRSI);
    if (ridEntry.radioDefault() || !ridEntry.radioEnabled() || !ridEntry.canRekey()) {
        LogWarning(LOG_P25, P25_KMM_STR ", cannot build Changeover Command; RID %u has no eligible key policy", kmmRSI);
        return nullptr;
    }

    // determine the allowed KIDs for this RSI based on its key policy
    const std::vector<uint16_t> allowedKIds = ridEntry.allowedKIds();
    EKCKeyItem macTekItem;
    for (const EKCKeyItem& candidate : m_network->m_cryptoLookup->keys()) {
        if (candidate.algId() == ALGO_AES_256 &&
            (allowedKIds.empty() || std::find(allowedKIds.begin(), allowedKIds.end(),
                (uint16_t)candidate.kId()) != allowedKIds.end())) {
            macTekItem = candidate;
            break;
        }
    }

    // if no suitable MAC TEK was found in the local key store, attempt to resolve one from the network
    if (macTekItem.isInvalid()) {
        for (uint16_t allowedKId : allowedKIds) {
            macTekItem = resolveTEK(allowedKId, ALGO_AES_256, kmmRSI);
            if (!macTekItem.isInvalid())
                break;
        }
    }

    if (macTekItem.isInvalid()) {
        LogError(LOG_P25, P25_KMM_STR ", cannot build Changeover Command; no authorized AES TEK for RSI = %u", kmmRSI);
        return nullptr;
    }

    m_network->subscriberOperations().start(SubscriberOperationStore::Protocol::P25, SubscriberOperationStore::Kind::KMM_CHANGEOVER, llId, 0U);

    const uint16_t mn = reserveOutboundMessageNumbers(llId);

    // build the KMM Changeover command using the determined MAC TEK and message number
    KMMChangeover outKmm;
    outKmm.setSrcLLId(m_network->m_kmfRsi);
    outKmm.setDstLLId(kmmRSI);
    outKmm.setSupersededKeysetId(supersededKeysetId);
    outKmm.setActiveKeysetId(activeKeysetId);
    outKmm.setHasMessageNumber(true);
    outKmm.setMessageNumber(mn);
    outKmm.setMACType(KMM_MAC::ENH_MAC);
    outKmm.setMACAlgId(macTekItem.algId());
    outKmm.setMACKId((uint16_t)macTekItem.kId());
    outKmm.setMACFormat(KMM_MAC_FORMAT_CBC);

    // encode the Changeover command and generate its MAC
    const uint32_t frameLength = outKmm.fullLength();
    UInt8Array encoded = std::make_unique<uint8_t[]>(frameLength);
    ::memset(encoded.get(), 0x00U, frameLength);
    outKmm.encode(encoded.get());

    uint8_t macTek[P25DEF::MAX_ENC_KEY_LENGTH_BYTES] = { 0U };
    macTekItem.getKey(macTek);
    outKmm.generateMAC(macTek, encoded.get());

    // retain the encoded command so an unanswered Changeover can be retransmitted
    // without abandoning an otherwise completed rekey
    {
        std::lock_guard<std::mutex> lock(m_warmStartMutex);
        auto it = m_warmStartTransactions.find(kmmRSI);
        if (it != m_warmStartTransactions.end() && it->second.state == WarmStartState::WAIT_CHANGEOVER_RSP) {
            it->second.changeoverFrame.assign(encoded.get(), encoded.get() + frameLength);
            it->second.changeoverMN = mn;
            it->second.changeoverRetries = 0U;
            it->second.changeoverEncrypted = false;
            it->second.changeoverAlgId = 0U;
            it->second.changeoverKId = 0U;
            it->second.llId = llId;
            it->second.deadline = monotonicMilliseconds() + CHANGEOVER_RETRY_TIMEOUT_MS;
        }
    }

    if (payloadSize != nullptr)
        *payloadSize = frameLength;

    if (m_verbose) {
        LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, RSI = %u, supersededKeysetId = $%02X, activeKeysetId = $%02X",
            outKmm.toString().c_str(), llId, kmmRSI, supersededKeysetId, activeKeysetId);
    }

    return encoded;
}

/* Helper used to return a Registration-Command KMM to the calling SU. */

UInt8Array P25OTARService::write_KMM_Reg_Command(uint32_t llId, uint32_t kmmRSI, uint32_t* payloadSize)
{
    KMMRegistrationCommand outKmm = KMMRegistrationCommand();
    outKmm.setSrcLLId(m_network->m_kmfRsi);
    outKmm.setDstLLId(kmmRSI);

    if (m_verbose) {
        LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, RSI = %u", outKmm.toString().c_str(), outKmm.getSrcLLId(), outKmm.getDstLLId());
    }

    const uint32_t frameLength = outKmm.fullLength();
    if (payloadSize != nullptr)
        *payloadSize = frameLength;

    // encode the Registration-Command KMM and prepare it for transmission
    UInt8Array kmmFrame = std::make_unique<uint8_t[]>(frameLength);
    outKmm.encode(kmmFrame.get());
    return kmmFrame;
}

/* Helper used to return a Deregistration-Response KMM to the calling SU. */

UInt8Array P25OTARService::write_KMM_Dereg_Response(uint32_t llId, uint32_t kmmRSI, uint32_t* payloadSize,
    const KMMAuthContext& auth)
{
    KMMDeregistrationResponse outKmm = KMMDeregistrationResponse();
    outKmm.setSrcLLId(m_network->m_kmfRsi);
    outKmm.setDstLLId(kmmRSI);
    outKmm.setStatus(KMM_Status::CMD_PERFORMED);

    if (m_verbose) {
        LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, RSI = %u", outKmm.toString().c_str(), outKmm.getSrcLLId(), outKmm.getDstLLId());
    }

    return encode_KMM_Response(outKmm, payloadSize, auth);
}

/* Helper used to return a No-Service KMM to the calling SU. */

UInt8Array P25OTARService::write_KMM_NoService(uint32_t llId, uint32_t kmmRSI, uint32_t* payloadSize,
    const KMMAuthContext& auth)
{
    KMMNoService outKmm = KMMNoService();
    outKmm.setSrcLLId(m_network->m_kmfRsi);
    outKmm.setDstLLId(kmmRSI);

    if (m_verbose) {
        LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, RSI = %u", outKmm.toString().c_str(), outKmm.getSrcLLId(), outKmm.getDstLLId());
    }

    return encode_KMM_Response(outKmm, payloadSize, auth);
}

/* Helper used to return a secured Negative-Acknowledgment KMM. */

UInt8Array P25OTARService::write_KMM_NegativeAck(uint32_t kmmRSI, uint8_t messageId,
    uint16_t messageNumber, uint8_t status, uint32_t* payloadSize, const KMMAuthContext& auth)
{
    if (!auth.authenticated)
        return nullptr;

    KMMNegativeAck outKmm;
    outKmm.setSrcLLId(m_network->m_kmfRsi);
    outKmm.setDstLLId(kmmRSI);
    outKmm.setNakMessageId(messageId);
    outKmm.setMessageNumber(messageNumber);
    outKmm.setStatus(status);

    LogWarning(LOG_P25, P25_KMM_STR ", %s, RSI = %u, messageId = $%02X, MN = %u, status = $%02X",
         outKmm.toString().c_str(), kmmRSI, messageId, messageNumber, status);

    return encode_KMM_Response(outKmm, payloadSize, auth);
}

/* Encodes a response using the authenticated request's MAC format and MN. */

UInt8Array P25OTARService::encode_KMM_Response(KMMFrame& frame, uint32_t* payloadSize,
    const KMMAuthContext& auth)
{
    uint8_t macTek[P25DEF::MAX_ENC_KEY_LENGTH_BYTES];
    ::memset(macTek, 0x00U, sizeof(macTek));

    if (auth.authenticated) {
        EKCKeyItem key = resolveTEK(auth.keyId, auth.algorithmId, frame.getDstLLId());
        if (key.isInvalid() || key.algId() != auth.algorithmId)
            return nullptr;

        key.getKey(macTek);
        frame.setMACType(KMM_MAC::ENH_MAC);
        frame.setMACAlgId(auth.algorithmId);
        frame.setMACKId(auth.keyId);
        frame.setMACFormat(auth.format);
        if (auth.hasMessageNumber) {
            frame.setHasMessageNumber(true);
            frame.setMessageNumber(auth.messageNumber);
        }
    }

    // encode the KMM response and generate its MAC if authenticated
    const uint32_t frameLength = frame.fullLength();
    if (payloadSize != nullptr)
        *payloadSize = frameLength;

    UInt8Array encoded = std::make_unique<uint8_t[]>(frameLength);
    ::memset(encoded.get(), 0x00U, frameLength);
    frame.encode(encoded.get());
    if (auth.authenticated)
        frame.generateMAC(macTek, encoded.get());

    return encoded;
}

/* Helper used to return a Zeroize KMM to the calling SU. */

UInt8Array P25OTARService::write_KMM_Zeroize(uint32_t llId, uint32_t kmmRSI, uint32_t* payloadSize)
{
    KMMZeroize outKmm = KMMZeroize();
    outKmm.setSrcLLId(m_network->m_kmfRsi);
    outKmm.setDstLLId(kmmRSI);

    if (m_verbose) {
        LogInfoEx(LOG_P25, P25_KMM_STR ", %s, llId = %u, RSI = %u", outKmm.toString().c_str(),
            outKmm.getSrcLLId(), outKmm.getDstLLId());
    }

    // encode the Zeroize KMM and prepare it for transmission
    const uint32_t frameLength = outKmm.fullLength();
    if (payloadSize != nullptr)
        *payloadSize = frameLength;

    UInt8Array kmmFrame = std::make_unique<uint8_t[]>(frameLength);
    outKmm.encode(kmmFrame.get());
    return kmmFrame;
}

/* Helper used to convert a KMM response to a human-readable string. */

std::string P25OTARService::statusToString(uint8_t status)
{
    switch (status) {
    case KMM_Status::CMD_PERFORMED:
        return std::string("CMD_PERFORMED (Command Performed)");
    case KMM_Status::CMD_NOT_PERFORMED:
        return std::string("CMD_NOT_PERFORMED (Command Not Performed)");

    case KMM_Status::ITEM_NOT_EXIST:
        return std::string("ITEM_NOT_EXIST (Item Does Not Exist)");
    case KMM_Status::INVALID_MSG_ID:
        return std::string("INVALID_MSG_ID (Invalid Message ID)");
    case KMM_Status::INVALID_MAC:
        return std::string("INVALID_MAC (Invalid MAC)");

    case KMM_Status::OUT_OF_MEMORY:
        return std::string("OUT_OF_MEMORY (Out of Memory)");
    case KMM_Status::FAILED_TO_DECRYPT:
        return std::string("FAILED_TO_DECRYPT (Failed to Decrypt)");

    case KMM_Status::INVALID_MSG_NUMBER:
        return std::string("INVALID_MSG_NUMBER (Invalid Message Number)");
    case KMM_Status::INVALID_KID:
        return std::string("INVALID_KID (Invalid Key ID)");
    case KMM_Status::INVALID_ALGID:
        return std::string("INVALID_ALGID (Invalid Algorithm ID)");
    case KMM_Status::INVALID_MFID:
        return std::string("INVALID_MFID (Invalid Manufacturer ID)");

    case KMM_Status::MI_ALL_ZERO:
        return std::string("MI_ALL_ZERO (Message Indicator All Zero)");
    case KMM_Status::KEY_FAIL:
        return std::string("KEY_FAIL (Key Failure)");

    case KMM_Status::UNKNOWN:
    default:
        return std::string("UNKNOWN (Unknown Status)");
    }
}
