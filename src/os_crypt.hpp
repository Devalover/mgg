#pragma once
#include <optional>
#include <string>
#include <vector>

// Chromium safeStorage(OSCrypt) v10 복호화. Windows 에서는 DPAPI 기반이다.
namespace oscrypt {

// Local State 의 os_crypt.encrypted_key 를 DPAPI 로 풀어 32바이트 AES-256 키를 얻는다.
// 현재 사용자 컨텍스트에서만 풀린다.
std::optional<std::vector<uint8_t>> master_key(const std::wstring& local_state_path);

// "v10" + nonce(12) + ciphertext + tag(16) 블롭을 복호화한다. 태그가 틀리면 nullopt.
std::optional<std::string> decrypt(const std::vector<uint8_t>& blob, const std::vector<uint8_t>& key);

} // namespace oscrypt