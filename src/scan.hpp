#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct Candidate {
    std::string token;     // MC 액세스 토큰(JWT). 리프레시만 있는 후보는 비어 있다.
    std::string refresh;   // MSA 리프레시 토큰.
    std::string name;
    std::string source;
    std::string clientId;  // 이 후보를 낸 클라이언트의 MSA 클라이언트 ID. 모르면 비어 있다.
    uint64_t mtime = 0;
};

namespace scan {

// 진단용: 스토어별로 몇 파일을 봤고 몇 건이 나왔는지.
struct StoreStat {
    std::wstring root;
    const char* label = "";
    size_t files = 0;
    size_t candidates = 0;
};

std::vector<Candidate> collect(std::vector<StoreStat>* stats = nullptr);

// 진단용: 탐지 대상 경로와 그 안의 의심 파일을 사람이 읽을 수 있게 나열한다.
std::wstring probe_report();

} // namespace scan