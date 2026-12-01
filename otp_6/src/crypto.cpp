#include "crypto.hpp"
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <stdexcept>
#include <cstring>
#include <cctype>
#include <cstdio>

namespace crypto {
static const char* B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
static const char* HEX = "0123456789abcdef";

std::vector<uint8_t> random_bytes(size_t n) {
    std::vector<uint8_t> v(n);
    if (RAND_bytes(v.data(), static_cast<int>(n)) != 1)
        throw std::runtime_error("RAND_bytes failed");
    return v;
}

std::string to_hex(const uint8_t* p, size_t n) {
    std::string s(n * 2, '0');
    for (size_t i = 0; i < n; ++i) { s[2*i] = HEX[p[i] >> 4]; s[2*i+1] = HEX[p[i] & 15]; }
    return s;
}

std::vector<uint8_t> from_hex(const std::string& s) {
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    if (s.size() % 2) return {};
    std::vector<uint8_t> out;
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        int h = val(s[i]), l = val(s[i+1]);
        if (h < 0 || l < 0) return {};
        out.push_back(static_cast<uint8_t>((h << 4) | l));
    }
    return out;
}

std::string random_hex(size_t n_bytes) {
    auto v = random_bytes(n_bytes);
    return to_hex(v.data(), v.size());
}

std::string sha256_hex(const std::string& data) {
    unsigned char md[EVP_MAX_MD_SIZE]; unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), md, &len, EVP_sha256(), nullptr);
    return to_hex(md, len);
}

std::string base32_encode(const std::vector<uint8_t>& d) {
    std::string out; uint32_t buf = 0; int bits = 0;
    for (uint8_t b : d) {
        buf = (buf << 8) | b; bits += 8;
        while (bits >= 5) { out += B32[(buf >> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += B32[(buf << (5 - bits)) & 31];
    return out;
}

std::vector<uint8_t> base32_decode(const std::string& s) {
    std::vector<uint8_t> out; uint32_t buf = 0; int bits = 0;
    for (char c : s) {
        if (c == '=' || c == ' ' || c == '-') continue;
        char u = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        const char* p = std::strchr(B32, u);
        if (!p || u == '\0') throw std::runtime_error("invalid base32");
        buf = (buf << 5) | static_cast<uint32_t>(p - B32); bits += 5;
        if (bits >= 8) { out.push_back(static_cast<uint8_t>((buf >> (bits - 8)) & 0xFF)); bits -= 8; }
    }
    return out;
}

std::vector<uint8_t> hmac_sha1(const std::vector<uint8_t>& key, const uint8_t* msg, size_t len) {
    unsigned char out[EVP_MAX_MD_SIZE]; unsigned int outlen = 0;
    if (!HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), msg, len, out, &outlen))
        throw std::runtime_error("HMAC failed");
    return std::vector<uint8_t>(out, out + outlen);
}

bool ct_equal(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

// 形式: pbkdf2-sha256$<iter>$<salt hex>$<dk hex>
std::string hash_password(const std::string& pw, int iter) {
    auto salt = random_bytes(16);
    uint8_t dk[32];
    if (PKCS5_PBKDF2_HMAC(pw.data(), static_cast<int>(pw.size()),
                          salt.data(), static_cast<int>(salt.size()),
                          iter, EVP_sha256(), sizeof dk, dk) != 1)
        throw std::runtime_error("PBKDF2 failed");
    return "pbkdf2-sha256$" + std::to_string(iter) + "$"
         + to_hex(salt.data(), salt.size()) + "$" + to_hex(dk, sizeof dk);
}

bool verify_password(const std::string& pw, const std::string& enc) {
    size_t p1 = enc.find('$');            if (p1 == std::string::npos) return false;
    size_t p2 = enc.find('$', p1 + 1);    if (p2 == std::string::npos) return false;
    size_t p3 = enc.find('$', p2 + 1);    if (p3 == std::string::npos) return false;
    if (enc.substr(0, p1) != "pbkdf2-sha256") return false;
    int iter = std::atoi(enc.substr(p1 + 1, p2 - p1 - 1).c_str());
    auto salt = from_hex(enc.substr(p2 + 1, p3 - p2 - 1));
    auto want = from_hex(enc.substr(p3 + 1));
    if (iter < 1000 || iter > 10000000 || salt.empty() || want.size() != 32) return false;
    uint8_t dk[32];
    if (PKCS5_PBKDF2_HMAC(pw.data(), static_cast<int>(pw.size()),
                          salt.data(), static_cast<int>(salt.size()),
                          iter, EVP_sha256(), sizeof dk, dk) != 1) return false;
    return CRYPTO_memcmp(dk, want.data(), 32) == 0;
}

std::string url_encode(const std::string& s) {
    std::string o;
    for (unsigned char c : s) {
        if (std::isalnum(c) || c=='-' || c=='_' || c=='.' || c=='~') o += static_cast<char>(c);
        else { char b[4]; std::snprintf(b, sizeof b, "%%%02X", c); o += b; }
    }
    return o;
}
} // namespace crypto