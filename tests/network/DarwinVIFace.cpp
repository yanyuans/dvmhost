// SPDX-License-Identifier: GPL-2.0-only
// macOS host tests link FNE call handlers but have no Linux TUN device.
// Fail a test if it unexpectedly tries to use the unsupported interface.
#if defined(__APPLE__)
#include "common/network/viface/VIFace.h"
#include <stdexcept>

bool network::viface::VIFace::write(const uint8_t*, uint32_t, ssize_t*)
{
    throw std::logic_error("TUN write is unavailable in macOS host tests");
}

std::string network::viface::VIFace::getIPv4() const
{
    throw std::logic_error("TUN lookup is unavailable in macOS host tests");
}
#endif
