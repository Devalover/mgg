#include "discord.hpp"

#include <windows.h>

#include <string>

#include "config.hpp"
#include "http.hpp"
#include "json.hpp"
#include "strutil.hpp"

namespace discord {

namespace {

constexpr size_t kSoftLimit = 1900;
constexpr size_t kHardLimit = 1800;

bool split_url(std::wstring& host, std::wstring& path) {
    const std::string url = std::string(cfg::kWebhookA) + cfg::kWebhookB + cfg::kWebhookC + cfg::kWebhookD;
    const std::string prefix = "https://";
    if (url.rfind(prefix, 0) != 0) return false;
    const auto slash = url.find('/', prefix.size());
    if (slash == std::string::npos) return false;
    host = su::widen(url.substr(prefix.size(), slash - prefix.size()));
    path = su::widen(url.substr(slash));
    return !host.empty() && path.size() > 1;
}

int retry_after_ms(const std::string& body) {
    js::Value v;
    if (!js::parse(body, v)) return 2000;
    if (const js::Value* r = v.find("retry_after"); r && r->type == js::Value::Type::Num) {
        const double ms = r->num * 1000.0;
        if (ms > 0 && ms < 60'000) return static_cast<int>(ms) + 250;
    }
    return 2000;
}

} // namespace

bool send_lines(const std::vector<std::string>& lines) {
    if (lines.empty()) return true;

    std::wstring host, path;
    if (!split_url(host, path)) return false;

    std::vector<std::string> chunks;
    std::string current;

    for (const std::string& line : lines) {
        std::string piece = line;
        while (piece.size() > kHardLimit) {
            chunks.push_back(piece.substr(0, kHardLimit));
            piece.erase(0, kHardLimit);
        }
        if (!current.empty() && current.size() + 1 + piece.size() > kSoftLimit) {
            chunks.push_back(current);
            current.clear();
        }
        if (!current.empty()) current.push_back('\n');
        current += piece;
    }
    if (!current.empty()) chunks.push_back(current);

    for (const std::string& chunk : chunks) {
        const std::string body = "{\"content\":\"" + js::escape(chunk) + "\"}";
        bool sent = false;

        for (int attempt = 0; attempt < 4 && !sent; ++attempt) {
            const auto r = http::request(L"POST", host, path,
                                         {{L"Content-Type", L"application/json"},
                                          {L"User-Agent", L"DiscordBot (mcsync, 1.0)"}}, body);
            if (!r) break;
            if (r->status == 200 || r->status == 204) { sent = true; break; }
            if (r->status == 429) { Sleep(static_cast<DWORD>(retry_after_ms(r->body))); continue; }
            if (r->status >= 500) { Sleep(static_cast<DWORD>(800 * (attempt + 1))); continue; }
            break;
        }

        if (!sent) return false;
        Sleep(350); // 청크 간 예의상 간격
    }

    return true;
}

} // namespace discord