// otp.hpp
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace otp {
constexpr int kDigits = 6;
constexpr int kPeriod = 30;

// RFC4226 HOTP
std::string hotp(const std::vector<uint8_t>& key, uint64_t counter, int digits);
// RFC6238 TOTP 検証。成功したら「使用したタイムステップ」を返す(失敗=-1)
// last_step 以下のステップは拒否 = リプレイ攻撃防止
int64_t verify(const std::string& secret_b32, const std::string& code,
               int64_t unix_time, int window, int64_t last_step);
// スマホアプリ取り込み用 URI
std::string uri(const std::string& issuer, const std::string& account,
                const std::string& secret_b32);
}