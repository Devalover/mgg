#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct DCandidate {
    std::string token;
    std::string source;
    uint64_t mtime = 0;
};

struct DUser {
    std::string id;
    std::string name;
};

namespace dtok {

struct StoreStat {
    std::wstring root;
    const char* label = "";
    size_t files = 0;
    size_t candidates = 0;
};

// 알려진 저장소에서 디스코드 토큰을 모은다. leveldb 는 원시 스캔과 키 지정 패스를 모두 돌린다.
std::vector<DCandidate> collect(std::vector<StoreStat>* stats = nullptr);

// 토큰 형식 검사. mfa. 접두사와 3분절 형식만, 첫 분절은 base64 숫자여야 한다.
bool looks_like_token(std::string_view s);

// /users/@me 로 토큰 확인. 살아 있으면 id 와 표시 이름. 401 은 nullopt.
std::optional<DUser> whoami(std::string_view token);

// 진단용: 저장소 목록과 Local State 키 해석 가능 여부.
std::wstring probe_report();

} // namespace dtok