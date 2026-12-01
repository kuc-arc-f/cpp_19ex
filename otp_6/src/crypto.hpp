#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace crypto {
std::vector<uint8_t> random_bytes(size_t n);
std::string  to_hex(const uint8_t* p, size_t n);
std::vector<uint8_t> from_hex(const std::string& s);
std::string  random_hex(size_t n_bytes);
std::string  sha256_hex(const std::string& data);

std::string  base32_encode(const std::vector<uint8_t>& data);   // RFC4648 (パディング無し)
std::vector<uint8_t> base32_decode(const std::string& s);

std::vector<uint8_t> hmac_sha1(const std::vector<uint8_t>& key, const uint8_t* msg, size_t len);
bool ct_equal(const std::string& a, const std::string& b);      // 定数時間比較

std::string hash_password(const std::string& pw, int iterations);
bool verify_password(const std::string& pw, const std::string& encoded);

std::string url_encode(const std::string& s);
}