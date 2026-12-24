// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2018-2026 Bryan Biedenkapp, N2PLL
 *
 */
#include "Defines.h"
#include "p25/P25Defines.h"
#include "p25/data/DataBlock.h"
#include "edac/CRC.h"
#include "Log.h"
#include "Utils.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::data;

#include <cassert>
#include <cstring>
#include <vector>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a copy instance of the DataBlock class. */

DataBlock::DataBlock(const DataBlock& data) : DataBlock()
{
    copy(data);
}

/* Initializes a new instance of the DataBlock class. */

DataBlock::DataBlock() :
    m_serialNo(0U),
    m_lastBlock(false),
    m_trellis(),
    m_fmt(PDUFormatType::CONFIRMED),
    m_headerSap(0U),
    m_data(nullptr)
{
    m_data = new uint8_t[P25_PDU_CONFIRMED_DATA_LENGTH_BYTES];
}

/* Finalizes a instance of the DataBlock class. */

DataBlock::~DataBlock()
{
    if (m_data != nullptr) {
        delete[] m_data;
        m_data = nullptr;
    }
}

/* Decodes P25 PDU data block. */

bool DataBlock::decode(const uint8_t* data, const DataHeader& header, bool noTrellis, int16_t expectedSerialNo)
{
    assert(data != nullptr);
    assert(m_data != nullptr);

    uint8_t buffer[P25_PDU_CONFIRMED_LENGTH_BYTES];
    ::memset(buffer, 0x00U, P25_PDU_CONFIRMED_LENGTH_BYTES);

    m_fmt = header.getFormat();
    m_headerSap = header.getSAP();

    // set these to reasonable defaults
    m_serialNo = 0U;
    m_lastBlock = false;

    if (m_fmt == PDUFormatType::CONFIRMED) {
        // decode 3/4 rate Trellis
        try {
            if (expectedSerialNo < -1 || expectedSerialNo > 127)
                return false;

            // The first survivor has the same rank for any list size. Avoid the
            // large traceback and candidate buffers on the ordinary clean path.
            if (noTrellis) {
                ::memcpy(buffer, data, sizeof(buffer));
            } else if (!m_trellis.decode34(data, buffer)) {
                return false;
            }

            uint16_t crc = 0U;
            uint16_t calculated = 0U;
            const bool knownSerial = expectedSerialNo >= 0;
            const bool valid = checkConfirmedCRC9(buffer, crc, calculated);
            if (!valid || (knownSerial && (buffer[0U] >> 1) != expectedSerialNo)) {
                if (noTrellis)
                    return false;

                // Without a block index only ties are eligible. Searching
                // thousands of non-tied paths with CRC-9 alone admits noise.
                const uint32_t limit = knownSerial ? edac::TRELLIS_34_MAX_RANKED_PATHS : edac::TRELLIS_34_MAX_LIST_PATHS;
                std::vector<uint8_t> candidates(limit * P25_PDU_CONFIRMED_LENGTH_BYTES);
                bool truncated = false;
                const uint32_t count = knownSerial ?
                    m_trellis.decode34Ranked(data, candidates.data(), limit, truncated) :
                    m_trellis.decode34List(data, candidates.data(), limit, truncated);

                uint32_t selected = 1U;
                for (; selected < count; selected++) {
                    const uint8_t* candidate = candidates.data() + selected * P25_PDU_CONFIRMED_LENGTH_BYTES;
                    if (knownSerial && (candidate[0U] >> 1) != expectedSerialNo)
                        continue;
                    if (checkConfirmedCRC9(candidate, crc, calculated)) {
                        ::memcpy(buffer, candidate, sizeof(buffer));
                        break;
                    }
                }

                if (selected >= count) {
                    LogWarning(LOG_P25, "PDU, no matching confirmed block, serial = %d, candidates = %u, truncated = %u",
                        expectedSerialNo, count, truncated ? 1U : 0U);
                    return false;
                }
                LogDebug(LOG_P25, "PDU, confirmed block recovered, candidate %u of %u", selected + 1U, count);
            }

#if DEBUG_P25_PDU_DATA
            Utils::dump(1U, "P25, DataBlock::decode(), Confirmed PDU Data Block", buffer, P25_PDU_CONFIRMED_LENGTH_BYTES);
#endif

            m_serialNo = (buffer[0] & 0xFEU) >> 1;                                          // Confirmed Data Serial No.

            ::memset(m_data, 0x00U, P25_PDU_CONFIRMED_DATA_LENGTH_BYTES);
            ::memcpy(m_data, buffer + 2U, P25_PDU_CONFIRMED_DATA_LENGTH_BYTES);             // Payload Data

#if DEBUG_P25_PDU_DATA
            LogDebug(LOG_P25, "PDU, fmt = $%02X, crc = $%04X, calculated = $%04X", m_fmt, crc, calculated);
#endif
        }
        catch (...) {
            Utils::dump(2U, "P25, decoding excepted with input data", data, P25_PDU_CONFIRMED_DATA_LENGTH_BYTES);
            return false;
        }
    }
    else if ((m_fmt == PDUFormatType::UNCONFIRMED) || (m_fmt == PDUFormatType::RSP) || (m_fmt == PDUFormatType::AMBT)) {
        // decode 1/2 rate Trellis
        try {
            if (!noTrellis) {
                bool valid = m_trellis.decode12(data, buffer);
                if (!valid) {
                    LogError(LOG_P25, "DataBlock::decode(), failed to decode Trellis 1/2 rate coding");
                    return false;
                }
            } else {
                ::memcpy(buffer, data, P25_PDU_UNCONFIRMED_LENGTH_BYTES);
            }

            ::memset(m_data, 0x00U, P25_PDU_CONFIRMED_DATA_LENGTH_BYTES);

#if DEBUG_P25_PDU_DATA
            Utils::dump(1U, "P25, DataBlock::decode(), Unconfirmed PDU Data Block", buffer, P25_PDU_UNCONFIRMED_LENGTH_BYTES);
#endif

            ::memcpy(m_data, buffer, P25_PDU_UNCONFIRMED_LENGTH_BYTES);                     // Payload Data
        }
        catch (...) {
            Utils::dump(2U, "P25, DataBlock::decode(), decoding excepted with input data", data, P25_PDU_UNCONFIRMED_LENGTH_BYTES);
            return false;
        }
    }
    else {
        LogError(LOG_P25, "unknown FMT value in PDU, fmt = $%02X", m_fmt);
    }

    return true;
}

/* Encodes a P25 PDU data block. */

void DataBlock::encode(uint8_t* data, bool noTrellis)
{
    assert(data != nullptr);
    assert(m_data != nullptr);

    if (m_fmt == PDUFormatType::CONFIRMED) {
        uint8_t buffer[P25_PDU_CONFIRMED_LENGTH_BYTES];
        ::memset(buffer, 0x00U, P25_PDU_CONFIRMED_LENGTH_BYTES);

        buffer[0U] = ((m_serialNo << 1) & 0xFEU);                                           // Confirmed Data Serial No.

        ::memcpy(buffer + 2U, m_data, P25_PDU_CONFIRMED_DATA_LENGTH_BYTES);                 // Payload Data

        uint8_t crcBuffer[P25_PDU_CONFIRMED_LENGTH_BYTES];
        ::memset(crcBuffer, 0x00U, P25_PDU_CONFIRMED_LENGTH_BYTES);

        // generate CRC buffer
        for (uint32_t i = 0U; i < 144U; i++) {
            bool b = READ_BIT(buffer, i);
            if (i < 7U) {
                WRITE_BIT(crcBuffer, i, b);
            } else if (i > 15U) {
                WRITE_BIT(crcBuffer, i - 9U, b);
            }
        }

        uint16_t crc = edac::CRC::createCRC9(crcBuffer, 135U);
        buffer[0U] = buffer[0U] + ((crc >> 8) & 0x01U);                                     // CRC-9 Check Sum (b8)
        buffer[1U] = (crc & 0xFFU);                                                         // CRC-9 Check Sum (b0 - b7)

#if DEBUG_P25_PDU_DATA
        Utils::dump(1U, "P25, DataBlock::encode(), Confirmed PDU Data Block", buffer, P25_PDU_CONFIRMED_LENGTH_BYTES);
#endif

        if (!noTrellis) {
            m_trellis.encode34(buffer, data);
        } else {
            ::memcpy(data, buffer, P25_PDU_CONFIRMED_LENGTH_BYTES);
        }
    }
    else if (m_fmt == PDUFormatType::UNCONFIRMED || m_fmt == PDUFormatType::RSP || m_fmt == PDUFormatType::AMBT) {
        uint8_t buffer[P25_PDU_UNCONFIRMED_LENGTH_BYTES];
        ::memset(buffer, 0x00U, P25_PDU_UNCONFIRMED_LENGTH_BYTES);

        ::memcpy(buffer, m_data, P25_PDU_UNCONFIRMED_LENGTH_BYTES);

#if DEBUG_P25_PDU_DATA
        Utils::dump(1U, "P25, DataBlock::encode(), Unconfirmed PDU Data Block", buffer, P25_PDU_UNCONFIRMED_LENGTH_BYTES);
#endif

        if (!noTrellis) {
            m_trellis.encode12(buffer, data);
        } else {
            ::memcpy(data, buffer, P25_PDU_UNCONFIRMED_LENGTH_BYTES);
        }
    }
    else {
        LogError(LOG_P25, "unknown FMT value in PDU, fmt = $%02X", m_fmt);
        return;
    }
}

/* Sets the data format. */

void DataBlock::setFormat(const uint8_t fmt)
{
    m_fmt = fmt;
}

/* Sets the data format from the data header. */

void DataBlock::setFormat(const DataHeader& header)
{
    m_fmt = header.getFormat();
}

/* Gets the data format. */

uint8_t DataBlock::getFormat() const
{
    return m_fmt;
}

/* Sets the raw data stored in the data block. */

void DataBlock::setData(const uint8_t* buffer)
{
    assert(buffer != nullptr);
    assert(m_data != nullptr);

    if (m_fmt == PDUFormatType::CONFIRMED) {
        ::memcpy(m_data, buffer, P25_PDU_CONFIRMED_DATA_LENGTH_BYTES);
    }
    else if (m_fmt == PDUFormatType::UNCONFIRMED || m_fmt == PDUFormatType::RSP || m_fmt == PDUFormatType::AMBT) {
        ::memcpy(m_data, buffer, P25_PDU_UNCONFIRMED_LENGTH_BYTES);
    }
    else {
        LogError(LOG_P25, "unknown FMT value in PDU, fmt = $%02X", m_fmt);
    }
}

/* Gets the raw data stored in the data block. */

uint32_t DataBlock::getData(uint8_t* buffer) const
{
    assert(buffer != nullptr);
    assert(m_data != nullptr);

    if (m_fmt == PDUFormatType::CONFIRMED) {
        ::memcpy(buffer, m_data, P25_PDU_CONFIRMED_DATA_LENGTH_BYTES);
        return P25_PDU_CONFIRMED_DATA_LENGTH_BYTES;
    }
    else if (m_fmt == PDUFormatType::UNCONFIRMED || m_fmt == PDUFormatType::RSP || m_fmt == PDUFormatType::AMBT) {
        ::memcpy(buffer, m_data, P25_PDU_UNCONFIRMED_LENGTH_BYTES);
        return P25_PDU_UNCONFIRMED_LENGTH_BYTES;
    }
    else {
        LogError(LOG_P25, "unknown FMT value in PDU, fmt = $%02X", m_fmt);
        return 0U;
    }
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Internal helper to copy the the class. */

void DataBlock::copy(const DataBlock& data)
{
    m_serialNo = data.m_serialNo;
    m_lastBlock = data.m_lastBlock;

    m_fmt = data.m_fmt;
    m_headerSap = data.m_headerSap;

    if (m_data != nullptr && data.m_data != nullptr) {
        ::memcpy(m_data, data.m_data, P25_PDU_CONFIRMED_DATA_LENGTH_BYTES);
    }
}

/* Checks the CRC-9 of a decoded confirmed data block. */

bool DataBlock::checkConfirmedCRC9(const uint8_t* buffer, uint16_t& crc, uint16_t& calculated)
{
    assert(buffer != nullptr);

    crc = ((buffer[0] & 0x01U) << 8) + buffer[1];

    uint8_t crcBuffer[P25_PDU_CONFIRMED_LENGTH_BYTES];
    ::memset(crcBuffer, 0x00U, sizeof(crcBuffer));

    // append the seven CRC bits from the first byte to the CRC input
    for (uint32_t i = 0U; i < 144U; i++) {
        const bool bit = READ_BIT(buffer, i) != 0U;
        if (i < 7U)
            WRITE_BIT(crcBuffer, i, bit);
        else if (i > 15U)
            WRITE_BIT(crcBuffer, i - 9U, bit);
    }

    calculated = edac::CRC::createCRC9(crcBuffer, 135U);
    return crc == calculated;
}
