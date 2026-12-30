#pragma once
#include <cstdint>
#include <string>
#include <vector>

// 읽기 전용 leveldb 파서. Chromium Local Storage 를 훑는 용도로만 쓴다.
// .ldb 는 SSTable, .log 는 write-ahead log 다. 쓰기는 하지 않는다.
namespace leveldb {

struct Record {
    std::string key;
    std::string value;
    uint64_t sequence = 0;
    bool deleted = false;
};

// 파일 전체 바이트를 받아 레코드를 모은다. 손상된 꼬리는 무시하고 부분 결과를 남긴다.
bool read_table(const std::string& bytes, std::vector<Record>& out);
bool read_wal(const std::string& bytes, std::vector<Record>& out);

// 키별로 시퀀스가 가장 높은 레코드만 남기고, tombstone 은 deleted 로 표시해 둔다.
std::vector<Record> resolve_latest(std::vector<Record> records);

} // namespace leveldb