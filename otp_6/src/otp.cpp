// otp.cpp
#include "otp.hpp"
#include "crypto.hpp"
#include <vector>
#include <cstdio>

namespace otp {

std::string hotp(const std::vector<uint8_t>& key, uint64_t counter, int digits) {
    uint8_t msg[8];
    for (int i = 7; i >= 0; --i) { msg[i] = static_cast<uint8_t>(counter & 0xFF); counter >>= 8; }
    auto mac = crypto::hmac_sha1(key, msg, sizeof msg);
    size_t off = mac[mac.size() - 1] & 0x0F;                 // dynamic truncation
    uint32_t bin = (uint32_t(mac[off] & 0x7F) << 24) | (uint32_t(mac[off+1]) << 16)
                 | (uint32_t(mac[off+2]) << 8)       |  uint32_t(mac[off+3]);
    static const uint32_t pow10[] = {1,10,100,1000,10000,100000,1000000,10000000,100000000};
    char buf[16];
    std::snprintf(buf, sizeof buf, "%0*u", digits, bin % pow10[digits]);
    return buf;
}

int64_t verify(const std::string& secret_b32, const std::string& code,
               int64_t unix_time, int window, int64_t last_step) {
    if (code.size() != static_cast<size_t>(kDigits)) return -1;
    for (char c : code) if (c < '0' || c > '9') return -1;
    std::vector<uint8_t> key;
    try { key = crypto::base32_decode(secret_b32); } catch (...) { return -1; }
    if (key.empty()) return -1;

    int64_t cur = unix_time / kPeriod, found = -1;
    for (int w = -window; w <= window; ++w) {                // 時計ズレ許容 ±30秒
        int64_t step = cur + w;
        if (step <= last_step) continue;                     // 使用済みは拒否
        if (crypto::ct_equal(hotp(key, static_cast<uint64_t>(step), kDigits), code)) found = step;
    }
    return found;
}

std::string uri(const std::string& issuer, const std::string& account, const std::string& secret_b32) {
    return "otpauth://totp/" + crypto::url_encode(issuer) + ":" + crypto::url_encode(account)
         + "?secret=" + secret_b32
         + "&issuer=" + crypto::url_encode(issuer)
         + "&algorithm=SHA1&digits=6&period=30";
}
} // namespace otp