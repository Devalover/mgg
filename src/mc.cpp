#include "mc.hpp"

#include <windows.h>

#include <cctype>

#include "config.hpp"
#include "http.hpp"
#include "json.hpp"
#include "strutil.hpp"

namespace mc {

namespace {

std::optional<std::string> json_string(const std::string& body, std::string_view key) {
    js::Value v;
    if (!js::parse(body, v)) return std::nullopt;
    const js::Value* p = v.find(key);
    if (!p || p->type != js::Value::Type::Str) return std::nullopt;
    return p->str;
}

std::wstring bearer(std::string_view token) {
    return std::wstring(L"Bearer ") + su::widen(std::string(token));
}

} // namespace

std::optional<int64_t> jwt_exp(std::string_view token) {
    const auto d1 = token.find('.');
    if (d1 == std::string_view::npos) return std::nullopt;
    const auto d2 = token.find('.', d1 + 1);
    if (d2 == std::string_view::npos) return std::nullopt;

    const auto raw = su::b64url_decode(token.substr(d1 + 1, d2 - d1 - 1));
    const std::string payload(raw.begin(), raw.end());

    auto pos = payload.find("\"exp\"");
    if (pos == std::string::npos) return std::nullopt;
    pos += 5;
    while (pos < payload.size() && (payload[pos] == ':' || payload[pos] == ' ')) ++pos;

    int64_t value = 0;
    bool any = false;
    while (pos < payload.size() && std::isdigit(static_cast<unsigned char>(payload[pos]))) {
        value = value * 10 + (payload[pos] - '0');
        ++pos;
        any = true;
    }
    if (!any) return std::nullopt;
    return value;
}

std::optional<std::string> profile_name(std::string_view token) {
    const auto r = http::request(L"GET", L"api.minecraftservices.com", L"/minecraft/profile",
                                 {{L"Authorization", bearer(token)}, {L"Accept", L"application/json"}},
                                 {});
    if (!r || r->status != 200) return std::nullopt;
    auto name = json_string(r->body, "name");
    if (!name || name->empty()) return std::nullopt;
    return name;
}

std::optional<Fresh> refresh(std::string_view refreshToken, std::string_view clientId) {
    const std::string id = clientId.empty() ? std::string(cfg::kMsaClientId)
                                            : std::string(clientId);

    // 1) MSA refresh
    std::string msaBody = "client_id=";
    msaBody += su::urlencode(id);
    msaBody += "&grant_type=refresh_token&scope=";
    msaBody += su::urlencode(cfg::kMsaScope);
    msaBody += "&redirect_uri=";
    msaBody += su::urlencode(cfg::kMsaRedirect);
    msaBody += "&refresh_token=";
    msaBody += su::urlencode(std::string(refreshToken));

    const auto r1 = http::request(L"POST", L"login.live.com", L"/oauth20_token.srf",
                                  {{L"Content-Type", L"application/x-www-form-urlencoded"}}, msaBody);
    if (!r1 || r1->status != 200) return std::nullopt;
    const auto msaToken = json_string(r1->body, "access_token");
    if (!msaToken) return std::nullopt;

    // 2) XBL user authenticate
    std::string xblBody = R"({"Properties":{"AuthMethod":"RPS","SiteName":"user.auth.xboxlive.com","RpsTicket":"d=)";
    xblBody += *msaToken;
    xblBody += R"("},"RelyingParty":"http://auth.xboxlive.com","TokenType":"JWT"})";

    const auto r2 = http::request(L"POST", L"user.auth.xboxlive.com", L"/user/authenticate",
                                  {{L"Content-Type", L"application/json"},
                                   {L"Accept", L"application/json"},
                                   {L"x-xbl-contract-version", L"1"}}, xblBody);
    if (!r2 || r2->status != 200) return std::nullopt;

    std::string uhs;
    std::string xblToken;
    {
        js::Value v;
        if (!js::parse(r2->body, v)) return std::nullopt;
        const js::Value* t = v.find("Token");
        if (!t || t->type != js::Value::Type::Str) return std::nullopt;
        xblToken = t->str;
        const js::Value* dc = v.find("DisplayClaims");
        const js::Value* xui = dc ? dc->find("xui") : nullptr;
        if (!xui || xui->type != js::Value::Type::Arr || xui->arr.empty()) return std::nullopt;
        const js::Value* u = xui->arr.front().find("uhs");
        if (!u || u->type != js::Value::Type::Str) return std::nullopt;
        uhs = u->str;
    }

    // 3) XSTS
    std::string xstsBody = R"({"Properties":{"SandboxId":"RETAIL","UserTokens":[")";
    xstsBody += xblToken;
    xstsBody += R"("]},"RelyingParty":"rp://api.minecraftservices.com/","TokenType":"JWT"})";

    const auto r3 = http::request(L"POST", L"xsts.auth.xboxlive.com", L"/xsts/authorize",
                                  {{L"Content-Type", L"application/json"},
                                   {L"Accept", L"application/json"},
                                   {L"x-xbl-contract-version", L"1"}}, xstsBody);
    if (!r3 || r3->status != 200) return std::nullopt;

    std::string xstsToken;
    {
        js::Value v;
        if (!js::parse(r3->body, v)) return std::nullopt;
        const js::Value* t = v.find("Token");
        if (!t || t->type != js::Value::Type::Str) return std::nullopt;
        xstsToken = t->str;
        const js::Value* dc = v.find("DisplayClaims");
        const js::Value* xui = dc ? dc->find("xui") : nullptr;
        if (xui && xui->type == js::Value::Type::Arr && !xui->arr.empty()) {
            const js::Value* u = xui->arr.front().find("uhs");
            if (u && u->type == js::Value::Type::Str && !u->str.empty()) uhs = u->str;
        }
    }

    // 4) Minecraft login
    std::string mcBody = R"({"identityToken":"XBL3.0 x=)";
    mcBody += uhs;
    mcBody += ";";
    mcBody += xstsToken;
    mcBody += R"("})";

    const auto r4 = http::request(L"POST", L"api.minecraftservices.com", L"/authentication/login_with_xbox",
                                  {{L"Content-Type", L"application/json"},
                                   {L"Accept", L"application/json"}}, mcBody);
    if (!r4 || r4->status != 200) return std::nullopt;
    const auto newToken = json_string(r4->body, "access_token");
    if (!newToken || newToken->size() < cfg::kMinTokenLen) return std::nullopt;

    // 이름은 항상 API 에서 확보한다.
    auto name = profile_name(*newToken);
    if (!name) return std::nullopt;

    return Fresh{*newToken, *name};
}

} // namespace mc