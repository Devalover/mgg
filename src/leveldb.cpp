#include "leveldb.hpp"

#include <cstring>
#include <unordered_map>
#include <utility>

#include "snappy.hpp"

namespace leveldb {

namespace {

constexpr unsigned char kMagic[8] = {0x57, 0xfb, 0x80, 0x8b, 0x24, 0x75, 0x47, 0xdb};
constexpr size_t kBlockSize = 32768;

bool read_varint(const std::string& b, size_t& pos, uint32_t& v) {
    v = 0;
    int shift = 0;
    while (pos < b.size() && shift <= 28) {
        const uint8_t byte = static_cast<uint8_t>(b[pos++]);
        v |= static_cast<uint32_t>(byte & 0x7F) << shift;
        if ((byte & 0x80) == 0) return true;
        shift += 7;
    }
    return false;
}

bool read_block(const std::string& file, uint64_t off, uint64_t size, std::string& out) {
    if (size == 0) return false;
    if (off + size + 5 > static_cast<uint64_t>(file.size())) return false;

    const size_t at = static_cast<size_t>(off);
    const uint8_t comp = static_cast<uint8_t>(file[at + static_cast<size_t>(size)]);

    if (comp == 0) {
        out.assign(file, at, static_cast<size_t>(size));
        return true;
    }
    if (comp == 1) {
        return snappy::decompress(reinterpret_cast<const uint8_t*>(file.data()) + at,
                                  static_cast<size_t>(size), out);
    }
    return false;
}

// block = [entry...][restart offsets][restart count]
bool parse_entries(const std::string& block, std::vector<Record>& out) {
    if (block.size() < 8) return false;

    const size_t tail = block.size();
    const uint32_t restarts = static_cast<uint32_t>(static_cast<uint8_t>(block[tail - 4])) |
                              (static_cast<uint32_t>(static_cast<uint8_t>(block[tail - 3])) << 8) |
                              (static_cast<uint32_t>(static_cast<uint8_t>(block[tail - 2])) << 16) |
                              (static_cast<uint32_t>(static_cast<uint8_t>(block[tail - 1])) << 24);
    if (restarts > block.size() / 4) return false;

    const size_t end = block.size() - 4 - static_cast<size_t>(restarts) * 4;
    size_t pos = 0;
    std::string key;

    while (pos < end) {
        uint32_t shared = 0, unshared = 0, vlen = 0;
        if (!read_varint(block, pos, shared) || !read_varint(block, pos, unshared) ||
            !read_varint(block, pos, vlen))
            return false;
        if (shared > key.size()) return false;
        if (pos + unshared + vlen > end) return false;

        key.resize(shared);
        key.append(block, pos, unshared);
        pos += unshared;

        Record r;
        r.key = key;
        r.value.assign(block, pos, vlen);
        pos += vlen;
        out.push_back(std::move(r));
    }
    return true;
}

void parse_batch(const std::string& b, std::vector<Record>& out) {
    if (b.size() < 12) return;

    uint64_t seq = 0;
    for (int i = 0; i < 8; ++i)
        seq |= static_cast<uint64_t>(static_cast<uint8_t>(b[static_cast<size_t>(i)])) << (8 * i);

    const uint32_t count = static_cast<uint32_t>(static_cast<uint8_t>(b[8])) |
                           (static_cast<uint32_t>(static_cast<uint8_t>(b[9])) << 8) |
                           (static_cast<uint32_t>(static_cast<uint8_t>(b[10])) << 16) |
                           (static_cast<uint32_t>(static_cast<uint8_t>(b[11])) << 24);

    size_t pos = 12;
    for (uint32_t i = 0; i < count && pos < b.size(); ++i) {
        const uint8_t tag = static_cast<uint8_t>(b[pos++]);
        uint32_t klen = 0;
        if (!read_varint(b, pos, klen) || pos + klen > b.size()) return;

        Record r;
        r.key.assign(b, pos, klen);
        pos += klen;

        if (tag == 1) {
            uint32_t vlen = 0;
            if (!read_varint(b, pos, vlen) || pos + vlen > b.size()) return;
            r.value.assign(b, pos, vlen);
            pos += vlen;
        } else {
            r.deleted = true;
        }

        r.sequence = seq + i;
        out.push_back(std::move(r));
    }
}

} // namespace

bool read_table(const std::string& bytes, std::vector<Record>& out) {
    if (bytes.size() < 48) return false;
    if (std::memcmp(bytes.data() + bytes.size() - 8, kMagic, 8) != 0) return false;

    size_t pos = bytes.size() - 48;
    uint32_t meta_off = 0, meta_size = 0, index_off = 0, index_size = 0;
    if (!read_varint(bytes, pos, meta_off) || !read_varint(bytes, pos, meta_size)) return false;
    if (!read_varint(bytes, pos, index_off) || !read_varint(bytes, pos, index_size)) return false;

    std::string index;
    if (!read_block(bytes, index_off, index_size, index)) return false;

    std::vector<Record> handles;
    if (!parse_entries(index, handles)) return false;

    for (const auto& h : handles) {
        size_t p = 0;
        uint32_t off = 0, size = 0;
        if (!read_varint(h.value, p, off) || !read_varint(h.value, p, size)) continue;

        std::string block;
        if (!read_block(bytes, off, size, block)) continue;

        std::vector<Record> entries;
        if (!parse_entries(block, entries)) continue;

        for (auto& e : entries) {
            if (e.key.size() < 8) continue;

            uint64_t trailer = 0;
            for (int i = 0; i < 8; ++i)
                trailer |= static_cast<uint64_t>(
                               static_cast<uint8_t>(e.key[e.key.size() - 8 + static_cast<size_t>(i)]))
                           << (8 * i);

            e.sequence = trailer >> 8;
            e.deleted = (trailer & 0xFF) == 0;
            e.key.resize(e.key.size() - 8);
            out.push_back(std::move(e));
        }
    }
    return true;
}

bool read_wal(const std::string& bytes, std::vector<Record>& out) {
    std::string pending;
    size_t pos = 0;

    while (pos + 7 <= bytes.size()) {
        const size_t inBlock = pos % kBlockSize;
        if (kBlockSize - inBlock < 7) {
            pos += kBlockSize - inBlock;
            continue;
        }

        const uint32_t len = static_cast<uint32_t>(static_cast<uint8_t>(bytes[pos + 4])) |
                             (static_cast<uint32_t>(static_cast<uint8_t>(bytes[pos + 5])) << 8);
        const uint8_t type = static_cast<uint8_t>(bytes[pos + 6]);
        pos += 7;

        if (len > kBlockSize || pos + len > bytes.size()) break;

        if (type == 1 || type == 2) pending.assign(bytes, pos, len);
        else if (type == 3 || type == 4) pending.append(bytes, pos, len);

        pos += len;

        if (type == 1 || type == 4) {
            parse_batch(pending, out);
            pending.clear();
        }
    }
    return true;
}

std::vector<Record> resolve_latest(std::vector<Record> records) {
    std::unordered_map<std::string, size_t> best;

    for (size_t i = 0; i < records.size(); ++i) {
        const auto it = best.find(records[i].key);
        if (it == best.end()) {
            best.emplace(records[i].key, i);
            continue;
        }
        if (records[it->second].sequence < records[i].sequence) it->second = i;
    }

    std::vector<Record> out;
    out.reserve(best.size());
    for (const auto& kv : best) out.push_back(std::move(records[kv.second]));
    return out;
}

} // namespace leveldb