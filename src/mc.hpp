#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace mc {

// JWT payload 의 exp (유닉스 초). 없으면 nullopt.
std::optional<int64_t> jwt_exp(std::string_view token);

// 토큰으로 프로필 이름 조회. 200 + name 일 때만 값.
std::optional<std::string> profile_name(std::string_view token);

struct Fresh {
    std::string token;
    std::string name;
};

// refreshToken 으로 MSA -> XBL -> XSTS -> login_with_xbox 전체 체인.
// clientId 는 토큰을 발급한 클라이언트여야 한다. 비어 있으면 기본 ID 를 쓴다.
std::optional<Fresh> refresh(std::string_view refreshToken, std::string_view clientId = {});

} // namespace mc