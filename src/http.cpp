#include "http.hpp"

#include <windows.h>
#include <winhttp.h>

#include "config.hpp"

namespace http {

namespace {

struct SessionHandle {
    HINTERNET h = nullptr;
    ~SessionHandle() { if (h) WinHttpCloseHandle(h); }
};

struct RequestHandle {
    HINTERNET h = nullptr;
    ~RequestHandle() { if (h) WinHttpCloseHandle(h); }
};

} // namespace

std::optional<HttpResult> request(const std::wstring& method,
                                  const std::wstring& host,
                                  const std::wstring& path,
                                  const std::vector<std::pair<std::wstring, std::wstring>>& headers,
                                  const std::string& body) {
    SessionHandle ses;
    ses.h = WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!ses.h) return std::nullopt;

    WinHttpSetTimeouts(ses.h, cfg::kHttpTimeoutMs, cfg::kHttpTimeoutMs,
                       cfg::kHttpTimeoutMs, cfg::kHttpTimeoutMs);

    SessionHandle con;
    con.h = WinHttpConnect(ses.h, host.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!con.h) return std::nullopt;

    RequestHandle req;
    req.h = WinHttpOpenRequest(con.h, method.c_str(), path.c_str(), nullptr,
                               WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!req.h) return std::nullopt;

    for (const auto& [name, value] : headers) {
        std::wstring line = name + L": " + value;
        WinHttpAddRequestHeaders(req.h, line.c_str(), static_cast<DWORD>(line.size()),
                                 WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
    }

    void* bodyPtr = body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data());
    if (!WinHttpSendRequest(req.h, WINHTTP_NO_ADDITIONAL_HEADERS, 0, bodyPtr,
                            static_cast<DWORD>(body.size()), static_cast<DWORD>(body.size()), 0)) {
        return std::nullopt;
    }
    if (!WinHttpReceiveResponse(req.h, nullptr)) return std::nullopt;

    HttpResult res;
    DWORD status = 0;
    DWORD statusLen = sizeof(status);
    if (!WinHttpQueryHeaders(req.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusLen, WINHTTP_NO_HEADER_INDEX)) {
        return std::nullopt;
    }
    res.status = static_cast<int>(status);

    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(req.h, &avail) || avail == 0) break;
        std::string chunk(avail, '\0');
        DWORD got = 0;
        if (!WinHttpReadData(req.h, chunk.data(), avail, &got)) break;
        chunk.resize(got);
        res.body += chunk;
        if (res.body.size() > (1u << 20)) break;
    }

    return res;
}

} // namespace http