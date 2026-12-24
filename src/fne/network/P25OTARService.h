// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 * 
 *  Copyright (C) 2025 Bryan Biedenkapp, N2PLL
 *
 */
/**
 * @file P25OTARService.h
 * @ingroup fne_network
 * @file P25OTARService.cpp
 * @ingroup fne_network
 */
#if !defined(__P25_OTAR_SERVICE_H__)
#define __P25_OTAR_SERVICE_H__

#if defined(CATCH2_TEST_COMPILATION)
class FNETestHooks;
#endif

#include "fne/Defines.h"
#include "common/concurrent/unordered_map.h"
#include "common/p25/P25Defines.h"
#include "common/p25/Crypto.h"
#include "common/p25/kmm/KMMFrame.h"
#include "common/p25/kmm/KeysetItem.h"
#include "common/network/udp/Socket.h"
#include "common/network/RawFrameQueue.h"
#include "network/TrafficNetwork.h"
#include "network/callhandler/packetdata/P25PacketData.h"

#include <condition_variable>
#include <array>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace network
{
    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Represents the data required for a OTAR network packet handler thread.
     * @ingroup fne_network
     */
    struct OTARPacketRequest : thread_t {
        sockaddr_storage address;               //!< IP Address and Port. 
        uint32_t addrLen;                       //!< 
        int length = 0U;                        //!< Length of raw data buffer
        uint8_t *buffer;                        //!< Raw data buffer
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Implements the P25 OTAR service.
     * @ingroup fne_network
     */
    class HOST_SW_API P25OTARService {
#if defined(CATCH2_TEST_COMPILATION)
        friend class ::FNETestHooks;
#endif
    public:
        /**
         * @brief Type of KMF-initiated remote command.
         * @ingroup fne_network
         */
        enum class RemoteCommandType : uint8_t {
            INVENTORY = 0U,         //!< Inventory query (keyset and key IDs).
            ZEROIZE = 1U,           //!< Zeroize command.
            MODIFY_KEY = 2U         //!< Modify key or erase key command.
        };

        /**
         * @brief Represents one key entry returned by a remote inventory response.
         * @ingroup fne_network
         */
        struct RemoteInventoryEntry {
            uint8_t keysetId = 0U;  //!< Keyset ID.
            uint16_t sln = 0U;      //!< Slot Logical Number (SLN).
            uint8_t algId = 0U;     //!< Algorithm ID.
            uint16_t kid = 0U;      //!< Key ID.
        };

        /**
         * @brief Represents one key status returned by a remote modify key acknowledgment.
         * @ingroup fne_network
         */
        struct RemoteKeyStatus {
            uint8_t algId = 0U;     //!< Algorithm ID.
            uint16_t kid = 0U;      //!< Key ID.
            uint8_t status = 0U;    //!< KMM status byte.
        };

        /**
         * @brief Radio SNDCP / static IP information for Web UI and REST.
         * @ingroup fne_network
         */
        struct RadioIPInfo {
            std::string ip;                 //!< IPv4 address as a dotted quad.
            std::string ipSource;           //!< "SNDCP", "RID" or "NONE".
            bool authorized = false;        //!< Flag indicating the IP source is authorized.
            uint8_t accessMode = 0U;        //!< Data access mode value (SNDCP binding only).
            std::string accessModeName;     //!< "conventional", "trunked" or "unknown".
            uint8_t nsapi = 0U;             //!< NSAPI (SNDCP binding only).
            bool hasNSAPI = false;          //!< Flag indicating the NSAPI is valid.
            std::string origin;             //!< Binding origin name or "rid-acl"/"none".
            uint64_t lastSeen = 0U;         //!< Last seen timestamp in Unix milliseconds, or zero.
        };

        /**
         * @brief Result snapshot of the most recent KMF-initiated remote command for a RID.
         * @ingroup fne_network
         */
        struct RemoteCommandStatus {
            bool valid = false;                             //!< Flag indicating a command has been recorded.
            RemoteCommandType type = RemoteCommandType::INVENTORY; //!< Command type.
            std::string typeName;                           //!< "inventory", "zeroize" or "modify-key".
            std::string state;                              //!< "pending", "succeeded" or "failed".
            std::string error;                              //!< Failure reason; empty on success or while pending.
            uint32_t inventoryType = 0U;                    //!< Raw inventoryType of the last inventory response.
            std::vector<uint8_t> activeKeysetIds;           //!< Active keyset IDs returned by the radio.
            std::vector<uint8_t> inactiveKeysetIds;         //!< Inactive keyset IDs returned by the radio.
            std::vector<RemoteInventoryEntry> activeKeys;   //!< Active keys returned by the radio.
            std::vector<uint16_t> keyIds;                   //!< Key IDs from key-ID-only inventory responses.
            bool zeroizeOk = false;                         //!< Flag indicating a zeroize response was received.
            uint8_t modifyKeysetId = 0U;                    //!< Requested keyset ID for a modify/erase command.
            uint16_t modifySln = 0U;                        //!< Requested SLN for a modify/erase command.
            uint16_t modifyKid = 0U;                        //!< Requested key ID for a modify/erase command.
            bool modifyErase = false;                       //!< Flag indicating the request was an erase.
            std::vector<RemoteKeyStatus> modifyStatuses;    //!< Key statuses returned by the radio.
            uint64_t updatedAt = 0U;                        //!< Last update timestamp in Unix milliseconds.
        };

        /**
         * @brief Initializes a new instance of the P25OTARService class.
         * @param network Instance of the TrafficNetwork class.
         * @param packetData Instance of the P25PacketData class.
         * @param debug Flag indicating whether debug is enabled.
         * @param verbose Flag indicating whether verbose logging is enabled.
         */
        P25OTARService(TrafficNetwork* network, network::callhandler::packetdata::P25PacketData* packetData, bool debug, bool verbose);
        /**
         * @brief Finalizes a instance of the P25OTARService class.
         */
        ~P25OTARService();

        /**
         * @brief Helper used to process KMM frames from PDU data.
         * @param[in] data Network data buffer.
         * @param len Length of data.
         * @param encrypted Flag indicating whether or not the KMM frame is encrypted.
         * @param llId Logical Link ID.
         * @param n Send Sequence Number.
         * @param encrypted Flag indicating whether or not the KMM frame is encrypted.
         * @returns bool True, if KMM processed, otherwise false.
         */
        bool processDLD(const uint8_t* data, uint32_t len, uint32_t llId, uint8_t n, bool encrypted,
            uint8_t algoId = P25DEF::ALGO_UNENCRYPT, uint16_t kid = 0U, const uint8_t* mi = nullptr);

        /**
         * @brief Updates the timer by the passed number of milliseconds.
         * @param ms Number of milliseconds.
         */
        void clock(uint32_t ms);

        /**
         * @brief Opens a connection to the OTAR port.
         * @param address Hostname/IP address to listen on.
         * @param port Port number.
         * @returns bool True, if connection is opened, otherwise false.
         */
        bool open(const std::string& address, uint16_t port);

        /**
         * @brief Closes the connection to the OTAR port.
         */
        void close();

        /** 
         * @brief Supplies a TEK returned asynchronously by an upstream master. 
         * @param key The TEK key item.
         * @param algId The algorithm identifier for the TEK.
         * @param keyLength The length of the TEK key in bytes.
         * 
         */
        void cacheUpstreamTEK(const p25::kmm::KeyItem& key, uint8_t algId, uint8_t keyLength);
        /** 
         * @brief Supplies a UKEK returned asynchronously by an upstream master. 
         * @param rsi The Radio Subscriber Identifier associated with the UKEK.
         * @param key The UKEK key item.
         * @param algId The algorithm identifier for the UKEK.
         * @param keyLength The length of the UKEK key in bytes.
         */
        void cacheUpstreamUKEK(uint32_t rsi, const p25::kmm::KeyItem& key, uint8_t algId, uint8_t keyLength);

        /**
         * @brief Starts a KMF-initiated rekey for a subscriber.
         * @param rid Subscriber radio ID.
         * @returns bool True if the rekey request was accepted, otherwise false.
         */
        bool requestRekey(uint32_t rid);

        /**
         * @brief Clears the cached per-RSI active keyset so the next rekey re-reads
         *        the active keyset state file.
         */
        void reloadKeysetState();

        /**
         * @brief Starts a KMF-initiated inventory query for a subscriber.
         * @param rid Subscriber radio ID.
         * @returns bool True if the inventory request was accepted, otherwise false.
         */
        bool requestInventory(uint32_t rid);

        /**
         * @brief Starts a KMF-initiated zeroize for a subscriber.
         * @param rid Subscriber radio ID.
         * @returns bool True if the zeroize request was accepted, otherwise false.
         */
        bool requestZeroize(uint32_t rid);

        /**
         * @brief Starts a KMF-initiated key erase for a subscriber.
         * @param rid Subscriber radio ID.
         * @param keysetId Target keyset ID.
         * @param sln Target slot logical number.
         * @param kid Target key ID.
         * @returns bool True if the erase request was accepted, otherwise false.
         */
        bool requestEraseKey(uint32_t rid, uint8_t keysetId, uint16_t sln, uint16_t kid);

        /**
         * @brief Starts a KMF-initiated modify key for a subscriber.
         * @param rid Subscriber radio ID.
         * @param keysetId Target keyset ID.
         * @param sln Target slot logical number.
         * @param kid Target key ID.
         * @param algId Key algorithm ID; must be AES-256.
         * @param key Key material; must not be null and is never logged.
         * @param keyLength Key material length in bytes; must be 32 for AES-256.
         * @returns bool True if the modify key request was accepted, otherwise false.
         */
        bool requestModifyKey(uint32_t rid, uint8_t keysetId, uint16_t sln, uint16_t kid, uint8_t algId,
            const uint8_t* key, uint32_t keyLength);

        /**
         * @brief Determines whether a remote command is pending for a subscriber.
         * @param rid Subscriber radio ID.
         * @returns bool True if a remote command is pending, otherwise false.
         */
        bool hasPendingRemoteCommand(uint32_t rid) const;

        /**
         * @brief Retrieves radio SNDCP / static IP information for Web UI and REST.
         * @param rid Subscriber radio ID.
         * @param[out] info Radio IP information.
         * @returns bool True if an IP address is known, otherwise false.
         */
        bool getRadioIPInfo(uint32_t rid, RadioIPInfo& info);

        /**
         * @brief Retrieves the result snapshot of the most recent remote command for a subscriber.
         * @param rid Subscriber radio ID.
         * @param[out] status Remote command status snapshot.
         * @returns bool True if a remote command result exists, otherwise false.
         */
        bool getRemoteCommandStatus(uint32_t rid, RemoteCommandStatus& status) const;

    private:
        /**
         * @brief Context for KMM message authentication.
         */
        struct KMMAuthContext {
            bool authenticated = false;                     //!< Indicates if the KMM message is authenticated.
            bool hasMessageNumber = false;                  //!< Indicates if the KMM message has a message number.
            uint16_t messageNumber = 0U;                    //!< Message number of the KMM message.
            uint8_t algorithmId = P25DEF::ALGO_UNENCRYPT;   //!< Algorithm ID used for the KMM message.
            uint16_t keyId = 0U;                            //!< Key ID used for the KMM message.
            uint16_t format = P25DEF::KMM_MAC_FORMAT_CBC;   //!< MAC format used for the KMM message.
        };

        /**
         * @brief Represents an upstream key received from the master.
         */
        struct UpstreamKey {
            p25::kmm::KeyItem key;                          //!< The key item for the upstream key.
            uint8_t algorithmId = P25DEF::ALGO_UNENCRYPT;   //!< Algorithm ID for the upstream key.
            uint8_t keyLength = 0U;                         //!< Length of the upstream key in bytes.
            uint64_t receivedAt = 0U;                       //!< Timestamp when the upstream key was received.
        };

        /**
         * @brief Represents the state of a warm start transaction.
         */
        enum class WarmStartState : uint8_t 
        {
            /**
             * @brief Waiting for the warm start acknowledgment from the master.
             */
            WAIT_WARM_ACK,
            /**
             * @brief Waiting for the rekey acknowledgment from the master.
             */
            WAIT_REKEY_ACK,
            /**
             * @brief Waiting for the changeover response before completing rekey.
             */
            WAIT_CHANGEOVER_RSP,
            /**
             * @brief Waiting for the Change-RSI response that completes a rekey request.
             */
            WAIT_COMPLETION_RSI_RSP,
            /**
             * @brief Waiting for the Change-RSI response used to resynchronize MNs.
             */
            WAIT_CHANGE_RSI_RSP
        };

        /**
         * @brief Represents a warm start transaction.
         */
        struct WarmStartTransaction {
            WarmStartState state = WarmStartState::WAIT_WARM_ACK; //!< Current state of the warm start transaction.
            uint32_t llId = 0U;                             //!< Logical link ID associated with the warm start transaction.
            uint32_t rsi = 0U;                              //!< Subscriber RSI associated with the warm start transaction.
            uint16_t temporaryKId = 0U;                     //!< Temporary key ID used in the warm start transaction.
            uint16_t warmStartMN = 0U;                      //!< Message number for the warm start transaction.
            uint64_t deadline = 0U;                         //!< Deadline for the warm start transaction.
            std::vector<uint8_t> warmStartFrame;            //!< Encoded Warm-Start KMM frame (without DLI preamble).
            uint8_t warmStartRetries = 0U;                  //!< Warm-Start retransmissions already sent.
            bool dataLinkIndependent = false;               //!< Indicates if the warm start transaction is data link independent.
            bool hasDLIEndpoint = false;                    //!< Indicates if the warm start transaction has a data link independent endpoint.
            sockaddr_storage dliAddress{};                  //!< Address of the data link independent endpoint.
            uint32_t dliAddressLength = 0U;                 //!< Length of the data link independent endpoint address.
            std::array<uint8_t, P25DEF::MAX_ENC_KEY_LENGTH_BYTES> temporaryTEK{}; //!< Temporary TEK used in the warm start transaction.
            std::vector<uint16_t> permittedFinalKIds;       //!< Permitted final key IDs for the warm start transaction.
            std::vector<uint16_t> pendingRekeyMNs;          //!< Pending rekey message numbers for the warm start transaction.
            std::vector<uint8_t> changeoverFrame;           //!< Encoded Changeover Command KMM for retransmission.
            uint16_t changeoverMN = 0U;                     //!< Message number of the Changeover Command.
            uint8_t changeoverRetries = 0U;                 //!< Changeover retransmissions already sent.
            bool changeoverEncrypted = false;               //!< Indicates the Changeover Command needs outer encryption.
            uint8_t changeoverAlgId = 0U;                   //!< Outer encryption algorithm for the Changeover Command.
            uint16_t changeoverKId = 0U;                    //!< Outer encryption key ID for the Changeover Command.
            uint16_t changeRsiCommandMN = 0U;               //!< Header MN used by the Change-RSI command.
            uint16_t resynchronizedMN = 0U;                 //!< New initial inbound/outbound MN carried by Change-RSI.
            uint16_t changeRsiMACKId = 0U;                  //!< TEK used to authenticate the Change-RSI transaction.
            uint8_t supersededKeysetId = 1U;                //!< Keyset being deactivated by this rekey.
            uint8_t activeKeysetId = 2U;                    //!< Inactive keyset receiving the new keys.
            bool kmfInitiated = false;                      //!< True when the KMF originated the DLI Warm-Start.
        };

        /**
         * @brief Represents a KMF-initiated rekey waiting for the subscriber to reach a data channel.
         * @ingroup fne_network
         */
        struct RemoteRekey {
            uint32_t rsi = 0U;              //!< Subscriber RSI.
            uint64_t deadline = 0U;         //!< Deadline for bringing the subscriber onto a data channel.
            uint64_t nextPageAt = 0U;       //!< Timestamp of the next data page.
            uint64_t dliDeadline = 0U;      //!< Deadline for the subscriber to initiate the DLI exchange.
            uint64_t nextDliAttemptAt = 0U; //!< Timestamp of the next KMF-originated DLI Warm-Start.
            uint8_t attempts = 0U;          //!< Data pages sent for this request.
            uint8_t dliPages = 0U;          //!< Data pages sent while awaiting the DLI exchange.
            uint8_t dliAttempts = 0U;       //!< DLI Warm-Starts sent for this request.
            bool waitingForDli = false;     //!< True once a page has reached a data channel and a HELLO is awaited.
        };

        /**
         * @brief State machine state of a KMF-initiated remote command.
         */
        enum class RemoteCommandState : uint8_t {
            WAIT_CHANNEL,           //!< Waiting for the subscriber to be paged onto a data channel.
            WAIT_DLI_HELLO,         //!< Data channel reached; HELLO probe may be sent and awaited.
            WAIT_WARM_START_ACK,    //!< Warm-Start sent; awaiting REKEY_ACK with the temporary TEK.
            COMMAND_SENT,           //!< Command transmitted; awaiting the subscriber response.
            INVENTORY_ACTIVE_KEYS,  //!< Active keyset inventory collected; awaiting ListActiveKeys pages.
            COMPLETE,               //!< Command completed (successfully or with error).
            FAILED                  //!< Command failed.
        };

        /**
         * @brief Represents a KMF-initiated non-rekey remote command (inventory/zeroize/modify key).
         * @ingroup fne_network
         */
        struct RemoteCommand {
            uint32_t rsi = 0U;                              //!< Subscriber RSI.
            RemoteCommandType type = RemoteCommandType::INVENTORY; //!< Command type.
            RemoteCommandState state = RemoteCommandState::WAIT_CHANNEL; //!< Current state.
            uint16_t lastMessageNumber = 0U;                //!< Message number of the last command sent to the radio.
            bool warmStartUsed = false;                     //!< True when a Warm-Start temporary TEK context was established for this command.
            uint16_t warmStartKId = 0U;                     //!< Temporary KID established by the Warm-Start.
            uint64_t deadline = 0U;                         //!< Overall deadline.
            uint64_t nextPageAt = 0U;                       //!< Timestamp of the next data page.
            uint64_t dliDeadline = 0U;                      //!< Deadline for the subscriber to originate a DLI HELLO.
            uint64_t nextDliAttemptAt = 0U;                 //!< Timestamp of the next DLI HELLO probe.
            uint64_t responseDeadline = 0U;                 //!< Deadline for the pending response.
            uint8_t attempts = 0U;                          //!< Data pages sent.
            uint8_t dliPages = 0U;                          //!< Data pages sent while awaiting the DLI exchange.
            uint8_t dliAttempts = 0U;                       //!< DLI commands sent.
            uint8_t inventoryStage = 0U;                    //!< 0 = active keysets, 1 = inactive keysets, 2 = active keys, 3 = done.
            uint8_t inventoryExpected = 0U;                 //!< Wire inventoryType expected from the radio (0x02/0x03/0xFD).
            uint8_t inventoryRounds = 0U;                   //!< ListActiveKeys pages issued.
            uint32_t inventoryMarker = 0U;                  //!< Last inventory marker returned by the radio.
            uint8_t modifyKeysetId = 1U;                    //!< Keyset ID used by a modify/erase command.
            uint16_t modifySln = 0U;                        //!< SLN used by a modify/erase command.
            uint16_t modifyKid = 0U;                        //!< KID used by a modify/erase command.
            uint8_t modifyAlgId = 0U;                       //!< Algorithm ID used by a modify/erase command.
            bool modifyErase = false;                       //!< True when the command is a key erase.
            std::array<uint8_t, P25DEF::MAX_ENC_KEY_LENGTH_BYTES> keyMaterial{}; //!< Key material; zeroized on completion.
            uint32_t keyLength = 0U;                        //!< Key material length in bytes.
            uint32_t inventoryType = 0U;                    //!< Raw inventoryType of the last inventory response.
            std::vector<uint8_t> activeKeysetIds;           //!< Active keyset IDs collected.
            std::vector<uint8_t> inactiveKeysetIds;         //!< Inactive keyset IDs collected.
            std::vector<RemoteInventoryEntry> activeKeys;   //!< Active keys collected.
            std::vector<uint16_t> keyIds;                   //!< Key IDs from key-ID-only responses.
            std::vector<RemoteKeyStatus> modifyStatuses;    //!< Modify key statuses returned by the radio.
            bool zeroizeOk = false;                         //!< True when a zeroize response was received.
            std::string error;                              //!< Failure reason; empty on success.
            uint64_t updatedAt = 0U;                        //!< Last update timestamp in Unix milliseconds.
        };

        /**
         * @brief Resolves the permanent authorized TEK used to authenticate a KMF-originated command.
         * @param[in] kmmRSI Destination RSI.
         * @param[in] auth Authentication context from the inbound HELLO.
         * @param[out] macTekItem Resolved TEK item.
         * @returns bool True when an authorized AES-256 TEK is available, otherwise false.
         */
        bool selectRemoteCommandTEK(uint32_t kmmRSI, const KMMAuthContext& auth, EKCKeyItem& macTekItem);

        /**
         * @brief Builds an authenticated KMF-originated Inventory, Zeroize or Modify-Key command.
         * @param[in] kmmRSI Destination RSI.
         * @param[in] cmd Remote command definition (inventory type / key material / erase flag).
         * @param[in] auth Authentication context from the inbound HELLO.
         * @param[in] macTekItem Authorized TEK used for MAC and outer encryption.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @param[out] macKId Key ID of the TEK used for MAC and outer encryption.
         * @param[out] messageNumber Message number assigned to the command.
         * @returns UInt8Array Buffer containing the encoded KMM command, or nullptr on failure.
         */
        UInt8Array build_KMM_Remote_Command(uint32_t kmmRSI, const RemoteCommand& cmd, const KMMAuthContext& auth,
            const EKCKeyItem& macTekItem, uint32_t* payloadSize, uint16_t* macKId, uint16_t* messageNumber);

        /**
         * @brief Advances the active remote command stage and returns the next command to transmit.
         * @param[in] kmmRSI Destination RSI.
         * @param[in] auth Authentication context from the inbound HELLO.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @returns UInt8Array Buffer containing the encoded KMM command, or nullptr when nothing is sent.
         */
        UInt8Array next_Remote_Command(uint32_t kmmRSI, const KMMAuthContext& auth, uint32_t* payloadSize);

        /**
         * @brief Starts a remote command operation after validating inputs and policy.
         * @param[in] rid Subscriber radio ID.
         * @param[in] cmd Remote command definition.
         * @returns bool True if the command was queued, otherwise false.
         */
        bool startRemoteCommand(uint32_t rid, const RemoteCommand& cmd);

        /**
         * @brief Returns a stable name for a remote command type.
         * @param[in] type Remote command type.
         * @returns const char* Command type name.
         */
        static const char* remoteCommandTypeName(RemoteCommandType type);

        /**
         * @brief Returns a stable name for a packet data access mode.
         * @param[in] mode Data access mode value.
         * @returns const char* Access mode name.
         */
        static const char* accessModeName(uint8_t mode);

        /**
         * @brief Returns a stable name for a packet data binding origin.
         * @param[in] origin Data binding origin value.
         * @returns const char* Binding origin name.
         */
        static const char* bindingOriginName(uint8_t origin);

        /**
         * @brief Completes and removes a pending remote command, recording its status snapshot.
         * @param[in] rid Subscriber radio ID.
         * @param[in] success Flag indicating success.
         * @param[in] resultValue Result value passed to the subscriber operation store.
         * @param[in] error Failure reason; ignored on success.
         */
        void finishRemoteCommand(uint32_t rid, bool success, uint32_t resultValue, const std::string& error);

        /**
         * @brief Advances KMF-initiated remote commands.
         * @param now Current monotonic time in milliseconds.
         */
        void clockRemoteCommands(uint64_t now);

        /**
         * @brief Clears stored remote command key material for a RID.
         * @param[in] rid Subscriber radio ID.
         */
        void eraseRemoteCommandKey(uint32_t rid);

        /**
         * @brief Parses a raw inventory response body and updates the pending command.
         * @param[in] cmd Pending remote command.
         * @param[in] body Pointer to the first inventory body octet (inventoryType).
         * @param bodyLength Number of body octets available.
         * @returns bool True when the response was parsed, otherwise false.
         */
        static bool parseInventoryResponse(RemoteCommand& cmd, const uint8_t* body, uint32_t bodyLength);

        /**
         * @brief Parses a raw rekey-acknowledgment body for a modify key command.
         * @param[in] cmd Pending remote command.
         * @param[in] body Pointer to the first acknowledgment body octet (ackMessageId).
         * @param bodyLength Number of body octets available.
         * @returns bool True when the acknowledgment was parsed, otherwise false.
         */
        static bool parseModifyKeyAck(RemoteCommand& cmd, const uint8_t* body, uint32_t bodyLength);

        /**
         * @brief Parses a raw negative-acknowledgment body tolerantly.
         * @param[in] body Pointer to the first NAK body octet (acknowledged message ID).
         * @param bodyLength Number of body octets available.
         * @param[out] ackMessageId Acknowledged message ID.
         * @param[out] status KMM status byte.
         * @param[out] messageNumber Acknowledged message number, or zero if absent.
         * @returns bool True when the NAK was parsed, otherwise false.
         */
        static bool parseNegativeAck(const uint8_t* body, uint32_t bodyLength, uint8_t& ackMessageId, uint8_t& status, uint16_t& messageNumber);

        network::udp::Socket* m_socket;
        network::RawFrameQueue* m_frameQueue;

        ThreadPool m_threadPool;

        TrafficNetwork* m_network;
        network::callhandler::packetdata::P25PacketData* m_packetData;

        concurrent::unordered_map<uint32_t, uint16_t> m_rsiMessageNumber;
        concurrent::unordered_map<uint32_t, uint16_t> m_rsiInboundMessageNumber;
        concurrent::unordered_map<uint32_t, uint64_t> m_rsiInboundFingerprint;
        concurrent::unordered_map<uint32_t, bool> m_dliRegistered;

        mutable std::mutex m_outboundMessageNumberMutex;

        bool m_allowNoUKEKRekey;

        bool m_debug;
        bool m_verbose;

        mutable std::mutex m_upstreamKeyMutex;
        mutable std::condition_variable m_upstreamKeyReady;
        mutable std::unordered_map<uint32_t, UpstreamKey> m_upstreamTEKs;
        mutable std::unordered_map<uint32_t, UpstreamKey> m_upstreamUKEKs;
        mutable std::mutex m_warmStartMutex;
        mutable std::unordered_map<uint32_t, WarmStartTransaction> m_warmStartTransactions;
        std::unordered_map<uint32_t, RemoteRekey> m_remoteRekeys;
        std::unordered_map<uint32_t, RemoteCommand> m_remoteCommands;
        std::unordered_map<uint32_t, RemoteCommandStatus> m_remoteCommandStatus;
        std::unordered_map<uint32_t, uint64_t> m_kmfHelloPending;  //!< RSI -> expiry of an unanswered KMF-originated DLI Hello.
        std::unordered_map<uint32_t, uint8_t> m_activeKeysetId;
        std::unordered_map<uint32_t, uint8_t> m_pendingChangeoverKeyset;

        /** 
         * @brief Atomically reserves one or more outbound KMM message numbers. 
         * @param[in] rsi Radio Subscriber Identifier (RSI) for which to reserve message numbers.
         * @param[in] count Number of outbound message numbers to reserve.
         * @returns The first reserved outbound message number.
         * 
         */
        uint16_t reserveOutboundMessageNumbers(uint32_t rsi, uint16_t count = 1U);

        /**
         * @brief Entry point to process a given network packet.
         * @param arg Instance of the OTARPacketRequest structure.
         */
        static void taskNetworkRx(OTARPacketRequest* req);

        /**
         * @brief Helper used to process KMM frames.
         * @param[in] data Network data buffer.
         * @param len Length of data.
         * @param encrypted Flag indicating whether or not the KMM frame is encrypted.
         * @param llId Logical Link ID.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @param algoId Algorithm ID.
         * @param kid Key ID.
         * @param mi Message Indicator.
         * @param dataLinkIndependent Flag indicating whether the KMM frame is data-link independent.
         * @param additionalResponses Optional container for additional KMM responses.
         * @returns UInt8Array Buffer containing the processed KMM frame (if any).
         */
        UInt8Array processKMM(const uint8_t* data, uint32_t len, uint32_t llId, bool encrypted, uint32_t* payloadSize,
            uint8_t algoId = P25DEF::ALGO_UNENCRYPT, uint16_t kid = 0U, const uint8_t* mi = nullptr,
            bool dataLinkIndependent = false, std::vector<std::vector<uint8_t>>* additionalResponses = nullptr);

        /**
         * @brief Encrypt/decrypt KMM frame.
         * @param[in] algoId Algorithm ID.
         * @param[in] kid Key ID.
         * @param mi Message Indicator.
         * @param[in] buffer KMM frame buffer.
         * @param len Length of KMM frame buffer.
         * @param encrypt True to encrypt, false to decrypt.
         * @returns UInt8Array Buffer containing the encrypted/decrypted KMM frame.
         */
        UInt8Array cryptKMM(uint8_t algoId, uint16_t kid, uint8_t* mi, const uint8_t* buffer, uint32_t len, bool encrypt = false);

        /** 
         * @brief Resolves a TEK locally, then from an upstream replica master. 
         * @param[in] kid Key ID.
         * @param[in] algorithmId Algorithm ID.
         * @param[in] requestingRSI Requesting RSI (default is 0U).
         * @return Resolved TEK as an EKCKeyItem.
         * 
         */
        EKCKeyItem resolveTEK(uint16_t kid, uint8_t algorithmId, uint32_t requestingRSI = 0U) const;
        /** 
         * @brief Resolves a UKEK locally, then from an upstream replica master. 
         * @param[in] rsi Requesting RSI (default is 0U).
         * @return Resolved UKEK as an EKCKeyItem.
         */
        EKCKeyItem resolveUKEK(uint32_t rsi) const;

        /**
         * @brief Resolves a warm start TEK locally, then from an upstream replica master.
         * @param[in] kid Key ID.
         * @param[in] rsi Requesting RSI (default is 0U).
         * @return Resolved warm start TEK as an EKCKeyItem.
         */
        EKCKeyItem resolveWarmStartTEK(uint16_t kid, uint32_t rsi = 0U) const;
        /**
         * @brief Erases a warm start transaction for the given requesting RSI.
         * @param[in] rsi Requesting RSI.
         */
        void eraseWarmStart(uint32_t rsi);

        /**
         * @brief Advances KMF-initiated rekeys that are waiting for a data channel.
         * @param now Current monotonic time in milliseconds.
         */
        void clockRemoteRekeys(uint64_t now);

        /**
         * @brief Resolves the required outer-encryption context for a locally generated KMM response.
         * @param[in] data Encoded plaintext KMM response.
         * @param len Length of the encoded response.
         * @param[in,out] encrypted Whether outer encryption is already in use or is required.
         * @param[in,out] algoId Outer-encryption algorithm ID.
         * @param[in,out] kid Outer-encryption key ID.
         * @return True when the response has a valid usable security context.
         */
        bool resolveResponseSecurity(const uint8_t* data, uint32_t len, bool& encrypted,
            uint8_t& algoId, uint16_t& kid) const;

        /**
         * @brief Helper used to return a Rekey-Command KMM to the calling SU.
         * @param llId Logical Link Address.
         * @param kmmRSI KMM Radio Set Identifier.
         * @param flags Hello KMM flags.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @param auth Authentication context containing MAC/MN fields to mirror.
         * @param additionalResponses Optional container for additional KMM responses.
         * @returns UInt8Array Buffer containing the processed KMM frame (if any).
         */
        UInt8Array write_KMM_Rekey_Command(uint32_t llId, uint32_t kmmRSI, uint8_t flags, uint32_t* payloadSize,
            const KMMAuthContext& auth, std::vector<std::vector<uint8_t>>* additionalResponses = nullptr,
            bool useWarmStartTEK = false);

        /**
         * @brief Builds an authenticated KMF-originated KMM Hello (AACA-1 KMF Initiated Rekey).
         * @param llId Logical Link Address used to track the outbound message number.
         * @param kmmRSI Destination KMM Radio Set Identifier.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @param flag Hello flag.
         * @param[out] macKId Key ID of the authorized AES TEK used for MAC and outer encryption.
         * @returns UInt8Array Buffer containing the encoded KMM Hello frame.
         */
        UInt8Array write_KMM_Hello_Command(uint32_t llId, uint32_t kmmRSI, uint32_t* payloadSize,
            uint8_t flag, uint16_t* macKId);

        /**
         * @brief Builds and records an RK3 Warm-Start transaction.
         * @param llId Logical Link Address.
         * @param kmmRSI KMM Radio Set Identifier.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @param dataLinkIndependent Flag indicating whether the KMM frame is data-link independent.
         * @returns UInt8Array Buffer containing the processed KMM frame (if any).
         */
        UInt8Array write_KMM_WarmStart_Command(uint32_t llId, uint32_t kmmRSI, uint32_t* payloadSize,
            bool dataLinkIndependent = false);

        /**
         * @brief Builds an authenticated Changeover-Command KMM for an SU.
         * @param llId Logical Link Address used to track the outbound message number.
         * @param kmmRSI Destination KMM Radio Set Identifier.
         * @param supersededKeysetId Keyset ID being superseded.
         * @param activeKeysetId Keyset ID becoming active.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @returns Encoded KMM Changeover Command, or nullptr if no authorized MAC TEK is available.
         */
        UInt8Array write_KMM_Changeover_Command(uint32_t llId, uint32_t kmmRSI,
            uint8_t supersededKeysetId, uint8_t activeKeysetId, uint32_t* payloadSize);

        /**
         * @brief Builds an authenticated same-RSI Change-RSI command for MN resynchronization.
         */
        UInt8Array write_KMM_ChangeRSI_Command(uint32_t llId, uint32_t kmmRSI,
            uint16_t currentSUMN, uint16_t initialMN, uint32_t* payloadSize,
            const KMMAuthContext& auth, bool completion = false);

        /**
         * @brief Helper used to return a Registration-Command KMM to the calling SU.
         * @param llId Logical Link Address.
         * @param kmmRSI KMM Radio Set Identifier.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @returns UInt8Array Buffer containing the processed KMM frame (if any).
         */
        UInt8Array write_KMM_Reg_Command(uint32_t llId, uint32_t kmmRSI, uint32_t* payloadSize);

        /**
         * @brief Helper used to return a Deregistration-Response KMM to the calling SU.
         * @param llId Logical Link Address.
         * @param kmmRSI KMM Radio Set Identifier.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @param auth Authentication context containing MAC/MN fields to mirror.
         * @returns UInt8Array Buffer containing the processed KMM frame (if any).
         */
        UInt8Array write_KMM_Dereg_Response(uint32_t llId, uint32_t kmmRSI, uint32_t* payloadSize,
            const KMMAuthContext& auth);

        /**
         * @brief Helper used to return a No-Service KMM to the calling SU.
         * @param llId Logical Link Address.
         * @param kmmRSI KMM Radio Set Identifier.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @param auth Authentication context containing MAC/MN fields to mirror.
         * @returns UInt8Array Buffer containing the processed KMM frame (if any).
         */
        UInt8Array write_KMM_NoService(uint32_t llId, uint32_t kmmRSI, uint32_t* payloadSize,
            const KMMAuthContext& auth);

        /**
         * @brief Builds an authenticated KMM Negative-Acknowledgment.
         * @param kmmRSI Destination KMM Radio Set Identifier.
         * @param messageId Message ID being rejected.
         * @param messageNumber Message Number being rejected, or zero if absent.
         * @param status AACA-D Table 56 status.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @param auth Authentication context for the secured response.
         * @returns Encoded KMM NACK, or nullptr when no authenticated response can be made.
         */
        UInt8Array write_KMM_NegativeAck(uint32_t kmmRSI, uint8_t messageId, uint16_t messageNumber,
            uint8_t status, uint32_t* payloadSize, const KMMAuthContext& auth);

        /** 
         * @brief Encodes a response and mirrors an authenticated request's MAC/MN fields. 
         * @param frame KMM frame to encode.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @param auth Authentication context containing MAC/MN fields to mirror.
         */
        UInt8Array encode_KMM_Response(p25::kmm::KMMFrame& frame, uint32_t* payloadSize,
            const KMMAuthContext& auth);

        /**
         * @brief Helper used to return a Zeroize KMM to the calling SU.
         * @param llId Logical Link Address.
         * @param kmmRSI KMM Radio Set Identifier.
         * @param[out] payloadSize Size of the returned KMM payload.
         * @returns UInt8Array Buffer containing the processed KMM frame (if any).
         */
        UInt8Array write_KMM_Zeroize(uint32_t llId, uint32_t kmmRSI, uint32_t* payloadSize);

        /**
         * @brief Helper used to convert a KMM response to a human-readable string.
         * @param status Status.
         */
        std::string statusToString(uint8_t status);
    };
} // namespace network

#endif // __P25_OTAR_SERVICE_H__
