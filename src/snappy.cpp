#include "snappy.hpp"

namespace snappy {

namespace {

bool read_varint(const uint8_t*& p, const uint8_t* end, uint32_t& v) {
    v = 0;
    int shift = 0;
    while (p < end && shift <= 28) {
        const uint8_t b = *p++;
        v |= static_cast<uint32_t>(b & 0x7F) << shift;
        if ((b & 0x80) == 0) return true;
        shift += 7;
    }
    return false;
}

} // namespace

bool decompress(const uint8_t* in, size_t n, std::string& out) {
    out.clear();
    if (!in || n == 0) return false;

    const uint8_t* p = in;
    const uint8_t* end = in + n;

    uint32_t expected = 0;
    if (!read_varint(p, end, expected)) return false;
    if (expected == 0 || expected > (64u << 20)) return false;

    std::string buf;
    buf.reserve(expected);

    while (p < end) {
        const uint8_t tag = *p++;
        const uint32_t kind = tag & 3;

        if (kind == 0) {
            uint32_t len = tag >> 2;
            if (len >= 60) {
                const uint32_t extra = len - 59;
                if (static_cast<size_t>(end - p) < extra) return false;
                len = 0;
                for (uint32_t i = 0; i < extra; ++i)
                    len |= static_cast<uint32_t>(p[i]) << (8 * i);
                p += extra;
                ++len;
            } else {
                ++len;
            }
            if (static_cast<size_t>(end - p) < len) return false;
            buf.append(reinterpret_cast<const char*>(p), len);
            p += len;
            continue;
        }

        uint32_t len = 0;
        uint32_t offset = 0;
        if (kind == 1) {
            if (end - p < 1) return false;
            len = ((tag >> 2) & 7) + 4;
            offset = (static_cast<uint32_t>(tag >> 5) << 8) | p[0];
            p += 1;
        } else if (kind == 2) {
            if (end - p < 2) return false;
            len = (tag >> 2) + 1;
            offset = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8);
            p += 2;
        } else {
            if (end - p < 4) return false;
            len = (tag >> 2) + 1;
            offset = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
                     (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
            p += 4;
        }

        if (offset == 0 || offset > buf.size()) return false;
        if (buf.size() + len > expected) return false;
        for (uint32_t i = 0; i < len; ++i) {
            const char c = buf[buf.size() - offset];
            buf.push_back(c);
        }
    }

    if (buf.size() != expected) return false;
    out = std::move(buf);
    return true;
}

} // namespace snappy