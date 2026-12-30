#include "os_crypt.hpp"

#include <windows.h>
#include <dpapi.h>
#include <bcrypt.h>

#include <string>
#include <vector>

#include "config.hpp"
#include "json.hpp"
#include "strutil.hpp"

namespace oscrypt {

namespace {

struct AlgGuard {
    BCRYPT_ALG_HANDLE h = nullptr;
    ~AlgGuard() { if (h) BCryptCloseAlgorithmProvider(h, 0); }
};

struct KeyGuard {
    BCRYPT_KEY_HANDLE h = nullptr;
    ~KeyGuard() { if (h) BCryptDestroyKey(h); }
};

bool read_all(const std::wstring& path, std::string& out, size_t cap) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0 ||
        static_cast<uint64_t>(size.QuadPart) > cap) {
        CloseHandle(h);
        return false;
    }

    out.assign(static_cast<size_t>(size.QuadPart), '\0');
    DWORD got = 0;
    const BOOL ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &got, nullptr);
    CloseHandle(h);
    if (!ok) return false;

    out.resize(got);
    return !out.empty();
}

} // namespace

std::optional<std::vector<uint8_t>> master_key(const std::wstring& local_state_path) {
    std::string text;
    if (!read_all(local_state_path, text, cfg::kMaxLocalStateBytes)) return std::nullopt;

    js::Value v;
    if (!js::parse(text, v)) return std::nullopt;

    const js::Value* oc = v.find("os_crypt");
    if (!oc || oc->type != js::Value::Type::Obj) return std::nullopt;

    const js::Value* ek = oc->find("encrypted_key");
    if (!ek || ek->type != js::Value::Type::Str || ek->str.empty()) return std::nullopt;

    const auto raw = su::b64url_decode(ek->str);
    if (raw.size() < 6) return std::nullopt;
    if (raw[0] != 'D' || raw[1] != 'P' || raw[2] != 'A' || raw[3] != 'P' || raw[4] != 'I')
        return std::nullopt;

    DATA_BLOB in{};
    in.pbData = const_cast<BYTE*>(raw.data() + 5);
    in.cbData = static_cast<DWORD>(raw.size() - 5);

    DATA_BLOB out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, 0, &out)) return std::nullopt;

    std::vector<uint8_t> key(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);

    if (key.size() != 32) return std::nullopt;
    return key;
}

std::optional<std::string> decrypt(const std::vector<uint8_t>& blob,
                                   const std::vector<uint8_t>& key) {
    constexpr size_t kNonce = 12;
    constexpr size_t kTag = 16;

    if (key.size() != 32) return std::nullopt;
    if (blob.size() < 3 + kNonce + kTag) return std::nullopt;
    if (blob[0] != 'v' || blob[1] != '1' || blob[2] != '0') return std::nullopt;

    const uint8_t* nonce = blob.data() + 3;
    const size_t ctLen = blob.size() - 3 - kNonce - kTag;
    const uint8_t* ct = blob.data() + 3 + kNonce;
    uint8_t* tag = const_cast<uint8_t*>(blob.data() + blob.size() - kTag);

    AlgGuard alg;
    if (BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_AES_ALGORITHM, nullptr, 0) < 0)
        return std::nullopt;
    if (BCryptSetProperty(alg.h, BCRYPT_CHAINING_MODE,
                          reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0) < 0)
        return std::nullopt;

    KeyGuard kh;
    if (BCryptGenerateSymmetricKey(alg.h, &kh.h, nullptr, 0,
                                   const_cast<PUCHAR>(key.data()),
                                   static_cast<ULONG>(key.size()), 0) < 0)
        return std::nullopt;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(nonce);
    info.cbNonce = static_cast<ULONG>(kNonce);
    info.pbTag = tag;
    info.cbTag = static_cast<ULONG>(kTag);

    std::string out(ctLen, '\0');
    ULONG done = 0;
    const NTSTATUS st = BCryptDecrypt(kh.h, const_cast<PUCHAR>(ct), static_cast<ULONG>(ctLen),
                                      &info, nullptr, 0, reinterpret_cast<PUCHAR>(out.data()),
                                      static_cast<ULONG>(out.size()), &done, 0);
    if (st < 0) return std::nullopt;

    out.resize(done);
    return out;
}

} // namespace oscrypt