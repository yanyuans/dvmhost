// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2024,2026 Bryan Biedenkapp, N2PLL
 *
 */
#include "Defines.h"
#include "p25/P25Defines.h"
#include "p25/sndcp/SNDCPCtxActAccept.h"
#include "Log.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::sndcp;

#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the SNDCPCtxActAccept class. */

SNDCPCtxActAccept::SNDCPCtxActAccept() : SNDCPPacket(),
    m_version(1U),
    m_priority(4U),
    m_readyTimer(SNDCPReadyTimer::TEN_SECONDS),
    m_standbyTimer(SNDCPStandbyTimer::ONE_MINUTE),
    m_nat(SNDCPNAT::IPV4_STATIC_ADDR),
    m_ipAddress(0U),
    m_mtu(SNDCP_MTU_510),
    m_mdpco(0U),
    m_sndcpDAC(1U)
{
    m_pduType = SNDCP_PDUType::ACT_TDS_CTX;
}

/* Decode a SNDCP context activation response. */

bool SNDCPCtxActAccept::decode(const uint8_t* data, uint32_t length)
{
    if (data == nullptr || length < 13U)
        return false;

    /* stub */

    return true;
}

/* Encode a SNDCP context activation response. */

void SNDCPCtxActAccept::encode(uint8_t* data)
{
    assert(data != nullptr);

    SNDCPPacket::encodeHeader(data, true);

    data[1U] = ((m_priority << 4U) & 0xF0U) +                                       // Priority
        (m_readyTimer & 0x0FU);                                                     // Ready Timer
    data[2U] = ((m_standbyTimer << 4U) & 0xF0U) +                                   // Standby Timer
        (m_nat & 0x0FU);                                                            // NAT

    if (m_version >= 3U) {
        uint32_t o = 3U;
        if (m_nat == SNDCPNAT::IPV4_DYN_ADDR) {
            data[o++] = (uint8_t)((m_ipAddress >> 24) & 0xFFU);                     // IP Address
            data[o++] = (uint8_t)((m_ipAddress >> 16) & 0xFFU);
            data[o++] = (uint8_t)((m_ipAddress >> 8) & 0xFFU);
            data[o++] = (uint8_t)((m_ipAddress >> 0) & 0xFFU);
        }

        data[o++] = 0U;                                                             // IPHC
        data[o++] = 0U;                                                             // VJ TCP Slots
        data[o++] = 0U;                                                             // TCP Slots
        SET_UINT16(0U, data, o); o += 2U;                                           // Non-TCP Slots
        data[o++] = 0x01U;                                                          // MAX_INT_FHD
        data[o++] = 0x00U;                                                          // MAX_TME_FHD
        data[o++] = 0x3CU;                                                          // MAX_HDR_SIZE
        data[o++] = ((m_mtu << 4U) & 0xF0U);                                        // MTU
        data[o++] = (m_mdpco & 0x0FU);                                              // MDPCO
        SET_UINT16(m_sndcpDAC, data, o); o += 2U;                                   // Data Access Control
        data[o++] = 0U;                                                             // APN
        data[o++] = 0U;                                                             // PCO
        data[o++] = 0U;                                                             // MSO
        return;
    }

    data[3U] = (uint8_t)((m_ipAddress >> 24) & 0xFFU);                              // IP Address
    data[4U] = (uint8_t)((m_ipAddress >> 16) & 0xFFU);
    data[5U] = (uint8_t)((m_ipAddress >> 8) & 0xFFU);
    data[6U] = (uint8_t)((m_ipAddress >> 0) & 0xFFU);

    data[9U] = ((m_mtu << 4U) & 0xF0U);                                             // MTU

    data[10U] = (m_mdpco & 0x0FU);                                                  // MDPCO

    SET_UINT16(m_sndcpDAC, data, 11U);                                              // Data Access Control

    if (m_version == 2U) {
        data[13U] = 0U;                                                             // APN
        data[14U] = 0U;                                                             // PCO
    }
}

// ---------------------------------------------------------------------------
//  Protected Class Members
// ---------------------------------------------------------------------------

/* Internal helper to copy the the class. */

void SNDCPCtxActAccept::copy(const SNDCPCtxActAccept& data)
{
    m_version = data.m_version;
    m_priority = data.m_priority;
    m_readyTimer = data.m_readyTimer;
    m_standbyTimer = data.m_standbyTimer;
    m_nat = data.m_nat;

    m_ipAddress = data.m_ipAddress;

    m_mtu = data.m_mtu;
}
