#include "httplib.h"
#include <nlohmann/json.hpp>
#include "crypto.hpp"
#include "otp.hpp"
#include "qr.hpp"
#include "db.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <memory>
#include <regex>
#include <thread>

using json = nlohmann::json;
using httplib::Request;
using httplib::Response;

namespace {

struct Config {
    std::string db_path, web_dir, issuer, host, tls_cert, tls_key;
    int  port, session_ttl, pbkdf2_iter;
    bool cookie_secure, trust_proxy;
};

int64_t now() { return static_cast<int64_t>(std::time(nullptr)); }
std::string env(const char* k, const std::string& d) { const char* v = std::getenv(k); return v ? v : d; }
int  envi(const char* k, int d) { const char* v = std::getenv(k); return v ? std::atoi(v) : d; }

void send_json(Response& res, int st, const json& j) {
    res.status = st;
    res.set_content(j.dump(), "application/json; charset=utf-8");
    res.set_header("Cache-Control", "no-store");
}
void err(Response& res, int st, const std::string& msg) { send_json(res, st, json{{"error", msg}}); }

json body(const Request& req) {
    auto j = json::parse(req.body, nullptr, false);
    return (j.is_discarded() || !j.is_object()) ? json::object() : j;
}
std::string jstr(const json& j, const char* k) {
    auto it = j.find(k);
    return (it != j.end() && it->is_string()) ? it->get<std::string>() : std::string();
}
std::string cookie(const Request& req, const std::string& name) {
    const std::string h = req.get_header_value("Cookie");
    size_t pos = 0;
    auto trim = [](std::string s) {
        size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t");
        return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
    };
    while (pos < h.size()) {
        size_t e = h.find(';', pos); if (e == std::string::npos) e = h.size();
        std::string kv = h.substr(pos, e - pos);
        size_t eq = kv.find('=');
        if (eq != std::string::npos && trim(kv.substr(0, eq)) == name) return trim(kv.substr(eq + 1));
        pos = e + 1;
    }
    return "";
}
std::string client_ip(const Request& req, const Config& c) {
    if (c.trust_proxy) {
        auto x = req.get_header_value("X-Forwarded-For");
        if (!x.empty()) { auto p = x.find(','); return p == std::string::npos ? x : x.substr(0, p); }
    }
    return req.remote_addr;
}
// CSRF/ブラウザ経由チェック: JSON必須 + Origin 一致
bool guard(const Request& req) {
    if (req.get_header_value("Content-Type").find("application/json") == std::string::npos) return false;
    auto o = req.get_header_value("Origin");
    if (!o.empty()) {
        auto h = req.get_header_value("Host");
        if (o != "http://" + h && o != "https://" + h) return false;
    }
    return true;
}
bool valid_username(const std::string& s) {
    static const std::regex re("^[A-Za-z0-9_.-]{3,32}$");
    return std::regex_match(s, re);
}

struct Auth { int64_t uid; std::string sid_hash, csrf, username; };
std::optional<Auth> auth(Db& db, const Request& req) {
    auto t = cookie(req, "sid");
    if (t.size() != 64) return std::nullopt;
    auto h = crypto::sha256_hex(t);                 // DBにはトークンのハッシュのみ保存
    auto s = db.session(h, now()); if (!s) return std::nullopt;
    auto u = db.user_by_id(s->user_id); if (!u) return std::nullopt;
    return Auth{u->id, h, s->csrf, u->username};
}
void issue_session(Db& db, const Config& cfg, int64_t uid, Response& res, json& out) {
    auto token = crypto::random_hex(32);
    auto csrf  = crypto::random_hex(16);
    db.create_session({crypto::sha256_hex(token), uid, csrf, now() + cfg.session_ttl});
    std::string c = "sid=" + token + "; Path=/; HttpOnly; SameSite=Strict; Max-Age="
                  + std::to_string(cfg.session_ttl);
    if (cfg.cookie_secure) c += "; Secure";
    res.set_header("Set-Cookie", c);
    out["csrf"] = csrf;                              // 以後 X-CSRF-Token ヘッダで送る
}
std::string normalize_recovery(std::string s) {
    std::string o;
    for (char c : s) if (c != ' ') o += static_cast<char>(std::tolower((unsigned char)c));
    return o;
}

// ---------------- handlers ----------------

void api_register(Db& db, const Config& cfg, const Request& req, Response& res) {
    if (!guard(req)) return err(res, 403, "不正なリクエスト");
    if (!db.rate_allow("reg:" + client_ip(req, cfg), 10, 3600, now()))
        return err(res, 429, "試行回数が多すぎます");

    auto j = body(req);
    auto user = jstr(j, "username"), pass = jstr(j, "password");
    std::cout << "user=" << user << std::endl;
    //if (!valid_username(user)) return err(res, 400, "ユーザ名は3〜32文字の英数字 . _ - のみ");
    if (user.size() < 10 || user.size() > 32) return err(res, 400, "ユーザ名は3〜32文字");
    if (pass.size() < 10 || pass.size() > 256) return err(res, 400, "パスワードは10〜256文字");

    auto secret = crypto::base32_encode(crypto::random_bytes(20));   // 160bit (RFC4226推奨)
    auto ph = crypto::hash_password(pass, cfg.pbkdf2_iter);
    int64_t uid = 0;
    if (!db.create_user(user, ph, secret, now(), uid))
        return err(res, 409, "このユーザ名は使用できません");

    auto token = crypto::random_hex(32);
    db.create_challenge({crypto::sha256_hex(token), uid, "setup", now() + 600, 0});
    send_json(res, 200, json{
        {"setup_token", token},
        {"secret", secret},                                       // 手入力用(表示は1回きり)
        {"otpauth_uri", otp::uri(cfg.issuer, user, secret)},
        {"qr_url", "/api/2fa/qr.svg?t=" + token},
        {"expires_in", 600}});
}

void api_qr(Db& db, const Config& cfg, const Request& req, Response& res) {
    auto t = req.get_param_value("t");
    if (t.size() != 64) { res.status = 400; return; }
    auto ch = db.challenge(crypto::sha256_hex(t), "setup", now());
    if (!ch) { res.status = 404; return; }
    auto u = db.user_by_id(ch->user_id);
    if (!u) { res.status = 404; return; }
    res.set_content(qr::svg(otp::uri(cfg.issuer, u->username, u->totp_secret), 4, 6),
                    "image/svg+xml; charset=utf-8");
    res.set_header("Cache-Control", "no-store");
}

void api_enable(Db& db, const Config& cfg, const Request& req, Response& res) {
    if (!guard(req)) return err(res, 403, "不正なリクエスト");
    if (!db.rate_allow("otp:" + client_ip(req, cfg), 30, 600, now())) return err(res, 429, "試行過多");
    auto j = body(req);
    auto ch = db.challenge(crypto::sha256_hex(jstr(j, "setup_token")), "setup", now());
    if (!ch || ch->attempts >= 5) return err(res, 400, "セットアップ期限切れ。やり直してください");
    auto u = db.user_by_id(ch->user_id); if (!u) return err(res, 400, "invalid");
    std::cout << "user_id=" << ch->user_id << std::endl;
    int64_t step = otp::verify(u->totp_secret, jstr(j, "code"), now(), 1, u->totp_last_step);
    if (step < 0) { db.challenge_fail(ch->id_hash); return err(res, 401, "コードが正しくありません"); }

    db.enable_totp(u->id, step);
    db.delete_challenge(ch->id_hash);

    json codes = json::array();                       // 端末紛失用の使い捨てコード
    for (int i = 0; i < 10; ++i) {
        auto h = crypto::random_hex(5);
        auto c = h.substr(0, 5) + "-" + h.substr(5);
        db.add_recovery(u->id, crypto::sha256_hex(c));
        codes.push_back(c);
    }
    json out{{"ok", true}, {"recovery_codes", codes}, {"user", {{"username", u->username}}}};
    issue_session(db, cfg, u->id, res, out);
    send_json(res, 200, out);
}

void api_login(Db& db, const Config& cfg, const Request& req, Response& res) {
    if (!guard(req)) return err(res, 403, "不正なリクエスト");
    auto ip = client_ip(req, cfg);
    if (!db.rate_allow("login-ip:" + ip, 30, 600, now())) return err(res, 429, "試行過多");
    auto j = body(req);
    auto user = jstr(j, "username"), pass = jstr(j, "password");
    if (!db.rate_allow("login-u:" + user, 10, 600, now())) return err(res, 429, "試行過多");

    auto u = db.user_by_name(user);
    if (u && u->locked_until > now()) return err(res, 429, "アカウントは一時ロック中です");

    // ユーザ不在でも同じ計算コストにする(ユーザ存在有無のタイミング漏洩対策)
    const std::string dummy = "pbkdf2-sha256$" + std::to_string(cfg.pbkdf2_iter) + "$"
                            + std::string(32, '0') + "$" + std::string(64, '0');
    bool ok = crypto::verify_password(pass, u ? u->password_hash : dummy);
    if (!u || !ok) {
        if (u) db.add_failure(u->id, now(), 5, 900);
        return err(res, 401, "ユーザ名またはパスワードが違います");
    }
    db.reset_failure(u->id);

    auto token = crypto::random_hex(32);
    if (u->totp_enabled) {
        db.create_challenge({crypto::sha256_hex(token), u->id, "mfa", now() + 300, 0});
        return send_json(res, 200, json{{"mfa_required", true}, {"mfa_token", token}, {"expires_in", 300}});
    }
    // 2FA未設定 → 登録を必須にする
    db.create_challenge({crypto::sha256_hex(token), u->id, "setup", now() + 600, 0});
    send_json(res, 200, json{
        {"setup_required", true}, {"setup_token", token}, {"secret", u->totp_secret},
        {"otpauth_uri", otp::uri(cfg.issuer, u->username, u->totp_secret)},
        {"qr_url", "/api/2fa/qr.svg?t=" + token}, {"expires_in", 600}});
}

void api_login_otp(Db& db, const Config& cfg, const Request& req, Response& res) {
    if (!guard(req)) return err(res, 403, "不正なリクエスト");
    if (!db.rate_allow("otp:" + client_ip(req, cfg), 30, 600, now())) return err(res, 429, "試行過多");
    auto j = body(req);
    auto ch = db.challenge(crypto::sha256_hex(jstr(j, "mfa_token")), "mfa", now());
    if (!ch || ch->attempts >= 5) return err(res, 400, "期限切れ。ログインし直してください");
    auto u = db.user_by_id(ch->user_id); if (!u) return err(res, 400, "invalid");

    auto code = jstr(j, "code");
    bool ok = false;
    int64_t step = otp::verify(u->totp_secret, code, now(), 1, u->totp_last_step);
    if (step >= 0) { db.set_last_step(u->id, step); ok = true; }
    else if (db.use_recovery(u->id, crypto::sha256_hex(normalize_recovery(code)))) ok = true;

    if (!ok) { db.challenge_fail(ch->id_hash); return err(res, 401, "コードが正しくありません"); }
    db.delete_challenge(ch->id_hash);
    db.reset_failure(u->id);
    json out{{"ok", true}, {"user", {{"username", u->username}}}};
    issue_session(db, cfg, u->id, res, out);
    send_json(res, 200, out);
}

void api_me(Db& db, const Request& req, Response& res) {
    auto a = auth(db, req); if (!a) return err(res, 401, "未ログイン");
    send_json(res, 200, json{{"username", a->username}, {"csrf", a->csrf},
                             {"server_time", now()}, {"mfa", "TOTP"}});
}

void api_logout(Db& db, const Config& cfg, const Request& req, Response& res) {
    if (!guard(req)) return err(res, 403, "不正なリクエスト");
    auto a = auth(db, req); if (!a) return err(res, 401, "未ログイン");
    if (!crypto::ct_equal(req.get_header_value("X-CSRF-Token"), a->csrf))
        return err(res, 403, "CSRFトークン不一致");
    db.delete_session(a->sid_hash);
    std::string c = "sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0";
    if (cfg.cookie_secure) c += "; Secure";
    res.set_header("Set-Cookie", c);
    send_json(res, 200, json{{"ok", true}});
}

template <class F>
httplib::Server::Handler wrap(F f) {
    return [f](const Request& rq, Response& rs) {
        try { f(rq, rs); }
        catch (const std::exception& e) {
            std::cerr << "[error] " << e.what() << "\n";
            err(rs, 500, "内部エラー");
        }
    };
}

httplib::Server* g_svr = nullptr;
void on_sigint(int) { if (g_svr) g_svr->stop(); }

} // namespace

int main() {
    Config cfg;
    cfg.db_path      = env("DB_PATH", "auth.db");
    cfg.web_dir      = env("WEB_DIR", "./web");
    cfg.issuer       = env("OTP_ISSUER", "MyService");
    cfg.host         = env("HOST", "127.0.0.1");
    cfg.port         = envi("PORT", 8080);
    cfg.session_ttl  = envi("SESSION_TTL", 28800);
    cfg.pbkdf2_iter  = envi("PBKDF2_ITER", 600000);
    cfg.cookie_secure= envi("COOKIE_SECURE", 0) != 0;
    cfg.trust_proxy  = envi("TRUST_PROXY", 0) != 0;
    cfg.tls_cert     = env("TLS_CERT", "");
    cfg.tls_key      = env("TLS_KEY", "");

    Db db(cfg.db_path);

    std::unique_ptr<httplib::Server> svr;
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
    if (!cfg.tls_cert.empty())
        svr = std::make_unique<httplib::SSLServer>(cfg.tls_cert.c_str(), cfg.tls_key.c_str());
    else
#endif
        svr = std::make_unique<httplib::Server>();
    if (!svr || !svr->is_valid()) { std::cerr << "server init failed\n"; return 1; }

    svr->set_payload_max_length(16 * 1024);
    svr->set_read_timeout(10, 0);
    svr->set_write_timeout(10, 0);
    svr->set_post_routing_handler([](const Request&, Response& res) {
        res.set_header("X-Content-Type-Options", "nosniff");
        res.set_header("X-Frame-Options", "DENY");
        res.set_header("Referrer-Policy", "no-referrer");
        res.set_header("Content-Security-Policy",
                       "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                       "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'");
    });

#define H(f) wrap([&](const Request& rq, Response& rs){ f(db, cfg, rq, rs); })
    svr->Post("/api/register",   H(api_register));
    svr->Get ("/api/2fa/qr.svg", H(api_qr));
    svr->Post("/api/2fa/enable", H(api_enable));
    svr->Post("/api/login",      H(api_login));
    svr->Post("/api/login/otp",  H(api_login_otp));
    svr->Post("/api/logout",     H(api_logout));
#undef H
    svr->Get("/api/me", wrap([&](const Request& rq, Response& rs){ api_me(db, rq, rs); }));
    svr->Get("/api/health", [](const Request&, Response& rs){ rs.set_content("{\"ok\":true}", "application/json"); });

    if (!svr->set_mount_point("/", cfg.web_dir))
        std::cerr << "warn: web dir not found: " << cfg.web_dir << "\n";

    std::atomic<bool> run{true};
    std::thread cleaner([&]{
        while (run) {
            for (int i = 0; i < 60 && run; ++i) std::this_thread::sleep_for(std::chrono::seconds(1));
            if (run) { try { db.cleanup(now()); } catch (...) {} }
        }
    });

    g_svr = svr.get();
    std::signal(SIGINT, on_sigint);
    std::signal(SIGTERM, on_sigint);
    std::cout << "listening on " << cfg.host << ":" << cfg.port
              << (cfg.tls_cert.empty() ? " (http)" : " (https)") << "\n";
    svr->listen(cfg.host, cfg.port);

    run = false; cleaner.join();
    std::cout << "stopped\n";
}