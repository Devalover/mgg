#pragma once
#include <optional>
#include <string>
#include <utility>
#include <vector>

struct HttpResult {
    int status = 0;
    std::string body;
};

namespace http {

// 헤더는 {name, value} 쌍. HTTPS 전용. 실패 시 nullopt.
std::optional<HttpResult> request(const std::wstring& method,
                                  const std::wstring& host,
                                  const std::wstring& path,
                                  const std::vector<std::pair<std::wstring, std::wstring>>& headers,
                                  const std::string& body);

} // namespace http