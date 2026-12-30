#pragma once
#include <cstdint>
#include <string>

namespace snappy {

// Snappy 블록 포맷 해제. 실패하면 false 이고 out 은 비어 있다.
// leveldb 의 압축된 data block 에 필요하다. 겹치는 복사(offset < length)를 지원한다.
bool decompress(const uint8_t* in, size_t n, std::string& out);

} // namespace snappy