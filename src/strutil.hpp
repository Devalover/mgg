#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace su {

std::wstring widen(std::string_view s);
std::string  narrow(std::wstring_view s);
std::string  lower(std::string_view s);
std::wstring lower(std::wstring_view s);
std::string  trim(std::string_view s);
bool         iequals(std::string_view a, std::string_view b);
std::vector<uint8_t> b64url_decode(std::string_view s);
std::string  urlencode(std::string_view s);
int64_t      now_seconds();

} // namespace su