// C++17 / cpp-httplib / libpq / OpenSSL
// パスワード + スマホ TOTP (RFC 6238) 2要素認証 API + QR コード (SVG) 生成
#include <httplib.h>
#include <json.hpp>
#include <libpq-fe.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/crypto.h>
#include <qrcodegen.hpp>

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

using json = nlohmann::json;

// ---------------------------------------------------------------- utilities
static std::string hex(const unsigned char* d, size_t n) {
  static const char* k = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; ++i) { s += k[d[i] >> 4]; s += k[d[i] & 15]; }
  return s;
}
static std::vector<unsigned char> unhex(const std::string& s) {
  std::vector<unsigned char> v;
  for (size_t i = 0; i + 1 < s.size(); i += 2)
    v.push_back(static_cast<unsigned char>(std::stoi(s.substr(i, 2), nullptr, 16)));
  return v;
}
static std::vector<unsigned char> random_bytes(size_t n) {
  std::vector<unsigned char> b(n);
  if (RAND_bytes(b.data(), static_cast<int>(n)) != 1) throw std::runtime_error("RAND_bytes");
  return b;
}
static std::string sha256_hex(const std::string& s) {
  unsigned char d[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), d);
  return hex(d, sizeof d);
}
static std::string base32_encode(const std::vector<unsigned char>& in) {
  static const char* A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  std::string out; unsigned buf = 0; int bits = 0;
  for (auto c : in) {
    buf = (buf << 8) | c; bits += 8;
    while (bits >= 5) { out += A[(buf >> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += A[(buf << (5 - bits)) & 31];
  return out;  // 20 byte -> 32 文字 (パディング不要)
}
static std::vector<unsigned char> base32_decode(const std::string& in) {
  std::vector<unsigned char> out; unsigned buf = 0; int bits = 0;
  for (char c : in) {
    int v;
    if (c >= 'A' && c <= 'Z') v = c - 'A';
    else if (c >= '2' && c <= '7') v = c - '2' + 26;
    else continue;
    buf = (buf << 5) | v; bits += 5;
    if (bits >= 8) { out.push_back((buf >> (bits - 8)) & 0xFF); bits -= 8; }
  }
  return out;
}
static std::string url_encode(const std::string& s) {
  std::ostringstream o;
  for (unsigned char c : s) {
    if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') o << c;
    else { o << '%' << std::uppercase << std::hex << (c >> 4) << (c & 15) << std::nouppercase; }
  }
  return o.str();
}

// ---------------------------------------------------------------- password
static const int PBKDF2_ITER = 210000;

static std::string hash_password(const std::string& pw) {
  auto salt = random_bytes(16);
  unsigned char out[32];
  PKCS5_PBKDF2_HMAC(pw.c_str(), static_cast<int>(pw.size()), salt.data(), 16,
                    PBKDF2_ITER, EVP_sha256(), 32, out);
  return "pbkdf2$" + std::to_string(PBKDF2_ITER) + "$" + hex(salt.data(), 16) + "$" + hex(out, 32);
}
static bool verify_password(const std::string& pw, const std::string& stored) {
  std::vector<std::string> p; std::stringstream ss(stored); std::string t;
  while (std::getline(ss, t, '$')) p.push_back(t);
  if (p.size() != 4 || p[0] != "pbkdf2") return false;
  auto salt = unhex(p[2]); auto want = unhex(p[3]);
  std::vector<unsigned char> got(want.size());
  PKCS5_PBKDF2_HMAC(pw.c_str(), static_cast<int>(pw.size()), salt.data(), static_cast<int>(salt.size()),
                    std::stoi(p[1]), EVP_sha256(), static_cast<int>(got.size()), got.data());
  return got.size() == want.size() && CRYPTO_memcmp(got.data(), want.data(), got.size()) == 0;
}

// ---------------------------------------------------------------- TOTP
static uint32_t hotp(const std::vector<unsigned char>& key, uint64_t counter) {
  unsigned char msg[8];
  for (int i = 7; i >= 0; --i) { msg[i] = counter & 0xFF; counter >>= 8; }
  unsigned char md[EVP_MAX_MD_SIZE]; unsigned len = 0;
  HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), msg, 8, md, &len);
  int off = md[len - 1] & 0x0F;
  uint32_t bin = ((md[off] & 0x7F) << 24) | (md[off + 1] << 16) | (md[off + 2] << 8) | md[off + 3];
  return bin % 1000000;  // 6 桁
}
static int64_t now_step() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch()).count() / 30;
}
// 前後 1 ステップ (±30 秒) を許容。一致した step を返す (不一致は -1)
static int64_t totp_match(const std::string& b32, const std::string& code) {
  if (code.size() != 6) return -1;
  for (char c : code) if (!isdigit(static_cast<unsigned char>(c))) return -1;
  auto key = base32_decode(b32);
  int64_t cur = now_step(), hit = -1;
  for (int64_t s = cur - 1; s <= cur + 1; ++s) {
    char buf[8]; snprintf(buf, sizeof buf, "%06u", hotp(key, static_cast<uint64_t>(s)));
    if (CRYPTO_memcmp(buf, code.data(), 6) == 0) hit = s;  // 全候補を比較 (タイミング対策)
  }
  return hit;
}

// ---------------------------------------------------------------- QR (SVG)
static std::string qr_svg(const std::string& text, int border = 4) {
  auto qr = qrcodegen::QrCode::encodeText(text.c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
  std::ostringstream o;
  int n = qr.getSize() + border * 2;
  o << "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 " << n << " " << n
    << "\" shape-rendering=\"crispEdges\"><rect width=\"100%\" height=\"100%\" fill=\"#fff\"/><path d=\"";
  for (int y = 0; y < qr.getSize(); ++y)
    for (int x = 0; x < qr.getSize(); ++x)
      if (qr.getModule(x, y)) o << "M" << (x + border) << "," << (y + border) << "h1v1h-1z";
  o << "\" fill=\"#000\"/></svg>";
  return o.str();
}

// ---------------------------------------------------------------- PostgreSQL
struct PgResult {
  PGresult* r = nullptr;
  explicit PgResult(PGresult* x) : r(x) {}
  ~PgResult() { if (r) PQclear(r); }
  PgResult(const PgResult&) = delete;
  bool ok() const { auto s = PQresultStatus(r); return s == PGRES_TUPLES_OK || s == PGRES_COMMAND_OK; }
  int rows() const { return PQntuples(r); }
  std::string str(int row, int col) const { return PQgetvalue(r, row, col); }
  std::string err() const { return PQresultErrorMessage(r); }
  std::string sqlstate() const { const char* s = PQresultErrorField(r, PG_DIAG_SQLSTATE); return s ? s : ""; }
};

static std::string g_conninfo;

// スレッドごとに 1 接続 (httplib のスレッドプールは長寿命)
static PGconn* db() {
  thread_local struct Holder {
    PGconn* c = nullptr;
    ~Holder() { if (c) PQfinish(c); }
  } h;
  if (!h.c || PQstatus(h.c) != CONNECTION_OK) {
    if (h.c) PQfinish(h.c);
    h.c = PQconnectdb(g_conninfo.c_str());
    if (PQstatus(h.c) != CONNECTION_OK) throw std::runtime_error(PQerrorMessage(h.c));
  }
  return h.c;
}
// 常にパラメータバインド (SQL インジェクション対策)
static PgResult q(const std::string& sql, const std::vector<std::string>& params = {}) {
  std::vector<const char*> v;
  for (auto& p : params) v.push_back(p.c_str());
  return PgResult(PQexecParams(db(), sql.c_str(), static_cast<int>(v.size()), nullptr,
                               v.data(), nullptr, nullptr, 0));
}

// ---------------------------------------------------------------- HTTP helpers
static void reply(httplib::Response& res, int status, const json& j) {
  res.status = status;
  res.set_content(j.dump(), "application/json; charset=utf-8");
}
static std::optional<json> body_json(const httplib::Request& req, httplib::Response& res) {
  auto j = json::parse(req.body, nullptr, false);
  if (j.is_discarded() || !j.is_object()) { reply(res, 400, {{"error", "invalid json"}}); return std::nullopt; }
  return j;
}
static std::string jstr(const json& j, const char* k) {
  return j.contains(k) && j[k].is_string() ? j[k].get<std::string>() : "";
}

struct User { std::string id, hash, secret; bool enabled; int64_t last_step; bool locked; };
struct DbUser { std::string id, username; };

static std::optional<User> find_user(const std::string& name) {
  auto r = q("SELECT id,password_hash,totp_secret,totp_enabled,last_totp_step,"
             "(locked_until IS NOT NULL AND locked_until > now()) FROM users WHERE username=$1", {name});
  if (!r.ok() || r.rows() == 0) return std::nullopt;
  return User{r.str(0, 0), r.str(0, 1), r.str(0, 2), r.str(0, 3) == "t", std::stoll(r.str(0, 4)), r.str(0, 5) == "t"};
}
static void record_failure(const std::string& uid) {  // 5 回失敗で 5 分ロック
  q("UPDATE users SET failed_count=failed_count+1,"
    " locked_until=CASE WHEN failed_count+1>=5 THEN now()+interval '5 minutes' ELSE locked_until END,"
    " failed_count=CASE WHEN failed_count+1>=5 THEN 0 ELSE failed_count+1 END WHERE id=$1", {uid});
}
static void record_success(const std::string& uid) {
  q("UPDATE users SET failed_count=0, locked_until=NULL WHERE id=$1", {uid});
}
static std::string new_session(const std::string& uid, const std::string& stage, int ttl_sec) {
  auto b = random_bytes(32);
  std::string token = hex(b.data(), b.size());
  q("INSERT INTO sessions(token_hash,user_id,stage,expires_at) VALUES($1,$2,$3,now()+($4||' seconds')::interval)",
    {sha256_hex(token), uid, stage, std::to_string(ttl_sec)});
  return token;
}
// stage に一致する有効なセッションの user_id を返す
static std::optional<std::string> session_user(const std::string& token, const std::string& stage) {
  auto r = q("SELECT user_id FROM sessions WHERE token_hash=$1 AND stage=$2 AND expires_at>now()",
             {sha256_hex(token), stage});
  if (!r.ok() || r.rows() == 0) return std::nullopt;
  return r.str(0, 0);
}
static std::string bearer(const httplib::Request& req) {
  auto h = req.get_header_value("Authorization");
  return h.rfind("Bearer ", 0) == 0 ? h.substr(7) : "";
}

// ---------------------------------------------------------------- main
int main() {
  const char* ci = std::getenv("DATABASE_URL");
  g_conninfo = ci ? ci : "host=127.0.0.1 dbname=otpapi user=otpapi password=otpapi";
  const char* issuer_env = std::getenv("TOTP_ISSUER");
  const std::string issuer = issuer_env ? issuer_env : "MyWebApp";
  const char* port_env = std::getenv("PORT");
  const int port = port_env ? std::atoi(port_env) : 8080;

  httplib::Server svr;
  svr.set_payload_max_length(16 * 1024);
  svr.set_exception_handler([](const httplib::Request&, httplib::Response& res, std::exception_ptr ep) {
    try { std::rethrow_exception(ep); } catch (const std::exception& e) { std::cerr << "error: " << e.what() << "\n"; }
    reply(res, 500, {{"error", "internal error"}});
  });
  svr.set_post_routing_handler([](const httplib::Request&, httplib::Response& res) {
    res.set_header("Cache-Control", "no-store");
    res.set_header("X-Content-Type-Options", "nosniff");
  });

  // 1) ユーザー登録: TOTP シークレット生成 + QR コード(otpauth://) 返却
  svr.Post("/api/register", [&](const httplib::Request& req, httplib::Response& res) {
    auto j = body_json(req, res); if (!j) return;
    std::string user = jstr(*j, "username"), pw = jstr(*j, "password");
    if (user.size() < 3 || user.size() > 64 || pw.size() < 10 || pw.size() > 256)
      return reply(res, 400, {{"error", "username 3-64 chars, password 10-256 chars"}});
    std::string secret = base32_encode(random_bytes(20));
    auto r = q("INSERT INTO users(username,password_hash,totp_secret) VALUES($1,$2,$3)",
               {user, hash_password(pw), secret});
    if (!r.ok()) return reply(res, r.sqlstate() == "23505" ? 409 : 500,
                              {{"error", r.sqlstate() == "23505" ? "username already exists" : "db error"}});
    // Google Authenticator / Microsoft Authenticator 等が読める Key URI 形式
    std::string uri = "otpauth://totp/" + url_encode(issuer) + ":" + url_encode(user) +
                      "?secret=" + secret + "&issuer=" + url_encode(issuer) +
                      "&algorithm=SHA1&digits=6&period=30";
    reply(res, 201, {{"otpauth_uri", uri}, {"qr_svg", qr_svg(uri)}, {"secret", secret},
                     {"next", "scan QR, then POST /api/totp/activate"}});
  });

  // 2) TOTP 有効化: パスワード + アプリが表示した 6 桁コードで確認
  svr.Post("/api/totp/activate", [&](const httplib::Request& req, httplib::Response& res) {
    auto j = body_json(req, res); if (!j) return;
    auto u = find_user(jstr(*j, "username"));
    if (!u || u->locked || !verify_password(jstr(*j, "password"), u->hash)) {
      if (u && !u->locked) record_failure(u->id);
      return reply(res, 401, {{"error", "invalid credentials"}});
    }
    int64_t step = totp_match(u->secret, jstr(*j, "code"));
    if (step < 0) { record_failure(u->id); return reply(res, 401, {{"error", "invalid code"}}); }
    q("UPDATE users SET totp_enabled=TRUE,last_totp_step=$2 WHERE id=$1", {u->id, std::to_string(step)});
    record_success(u->id);
    reply(res, 200, {{"ok", true}});
  });

  // 3) ログイン step1: パスワード確認 -> 5分有効の pending トークン
  svr.Post("/api/login", [&](const httplib::Request& req, httplib::Response& res) {
    auto j = body_json(req, res); if (!j) return;
    auto u = find_user(jstr(*j, "username"));
    std::cout << "username=" << jstr(*j, "username") << std::endl;
    std::cout << "db.u.id=" << u->id << std::endl;
    // ユーザー有無でタイミング差が出ないようダミー計算
    if (!u) {  
      verify_password(jstr(*j, "password"), "pbkdf2$210000$00$00");
      return reply(res, 401, {{"error", "invalid credentials"}});
    }
    if (u->locked) return reply(res, 429, {{"error", "account temporarily locked"}});
    std::cout << "password=" << jstr(*j, "password") << std::endl;;
    if (!verify_password(jstr(*j, "password"), u->hash)) {
      record_failure(u->id);
      return reply(res, 401, {{"error", "invalid credentials"}});
    }
    if (!u->enabled) return reply(res, 403, {{"error", "totp not activated"}});
    reply(res, 200, {{"otp_token", new_session(u->id, "pending_otp", 300)}, {"otp_required", true}});
  });

  // 4) ログイン step2: スマホの 6 桁コード -> 本セッショントークン (12時間)
  svr.Post("/api/login/otp", [&](const httplib::Request& req, httplib::Response& res) {
    auto j = body_json(req, res); if (!j) return;
    std::string tok = jstr(*j, "otp_token");
    auto uid = session_user(tok, "pending_otp");
    if (!uid) return reply(res, 401, {{"error", "invalid or expired otp_token"}});
    auto r = q("SELECT totp_secret,last_totp_step,(locked_until IS NOT NULL AND locked_until>now())"
               " FROM users WHERE id=$1", {*uid});
    if (!r.ok() || r.rows() == 0) return reply(res, 401, {{"error", "invalid"}});
    if (r.str(0, 2) == "t") return reply(res, 429, {{"error", "account temporarily locked"}});
    int64_t step = totp_match(r.str(0, 0), jstr(*j, "code"));
    if (step < 0 || step <= std::stoll(r.str(0, 1))) {  // 同じコードの再利用を拒否
      record_failure(*uid);
      return reply(res, 401, {{"error", "invalid code"}});
    }
    q("UPDATE users SET last_totp_step=$2 WHERE id=$1", {*uid, std::to_string(step)});
    record_success(*uid);
    q("DELETE FROM sessions WHERE token_hash=$1", {sha256_hex(tok)});
    reply(res, 200, {{"access_token", new_session(*uid, "active", 12 * 3600)}, {"token_type", "Bearer"}});
  });

  // 5) 認証必須 API の例
  svr.Get("/api/me", [&](const httplib::Request& req, httplib::Response& res) {
    auto uid = session_user(bearer(req), "active");
    if (!uid) return reply(res, 401, {{"error", "unauthorized"}});
    auto r = q("SELECT username FROM users WHERE id=$1", {*uid});
    reply(res, 200, {{"username", r.rows() ? r.str(0, 0) : ""}});
  });

  // 6) ログアウト
  svr.Post("/api/logout", [&](const httplib::Request& req, httplib::Response& res) {
    q("DELETE FROM sessions WHERE token_hash=$1", {sha256_hex(bearer(req))});
    reply(res, 200, {{"ok", true}});
  });

  // 7) 任意テキストの QR を SVG で返す (例: /api/qr.svg?data=https://example.com)
  //    ※ 公開運用では認証を付けること
  svr.Get("/api/qr.svg", [&](const httplib::Request& req, httplib::Response& res) {
    auto data = req.get_param_value("data");
    if (data.empty() || data.size() > 1000) return reply(res, 400, {{"error", "data required (<=1000 bytes)"}});
    res.set_content(qr_svg(data), "image/svg+xml");
  });

  svr.Post("/api/user_login", [&](const httplib::Request& req, httplib::Response& res) {
    auto j = body_json(req, res); if (!j) return;
    std::string username= jstr(*j, "username");
    auto r = q("SELECT id,password_hash,totp_secret,totp_enabled,last_totp_step "
              " FROM users WHERE username=$1", {username});
    if (!r.ok() || r.rows() == 0){
      return reply(res, 401, {{"error", "user none"}});
    }
    User user{ 
      r.str(0, 0), r.str(0, 1), r.str(0, 2), false , 0 , true
    };
    std::cout << "username=" << jstr(*j, "username") << std::endl;
    std::cout << "db.u.id=" << user.id << std::endl;
    std::cout << "db.u.hash=" << user.hash << std::endl;
    std::cout << "password=" << jstr(*j, "password") << std::endl;
    if (!verify_password(jstr(*j, "password"), user.hash)) {
      return reply(res, 401, {{"error", "invalid credentials"}});
    }
    //reply(res, 200, {{"otp_token", new_session(u->id, "pending_otp", 300)}, {"otp_required", true}});
    reply(res, 200, {{"otp_required", true }, {"uid" , user.id}});
  });
  svr.Post("/api/user_get_name", [&](const httplib::Request& req, httplib::Response& res) {
    auto j = body_json(req, res); if (!j) return;
    //std::string username= jstr(*j, "username");
    std::string user_id= jstr(*j, "user_id");
    std::cout << "user_id=" << jstr(*j, "user_id") << std::endl;
    auto r = q("SELECT id,username "
              " FROM users WHERE id=$1", {user_id});
    if (!r.ok() || r.rows() == 0){
      return reply(res, 401, {{"error", "user none"}});
    }
    DbUser user{ 
      r.str(0, 0), r.str(0, 1)
    };
    std::cout << "db.u.id=" << user.id << std::endl;
    std::cout << "db.u.username=" << user.username << std::endl;
    reply(res, 200, {{"otp_required", true }, {"username" , user.username}});
  });

  svr.Post("/api/user_activate", [&](const httplib::Request& req, httplib::Response& res) {
    auto j = body_json(req, res); if (!j) return;
    auto u = find_user(jstr(*j, "username"));
    int64_t step = totp_match(u->secret, jstr(*j, "code"));
    std::cout << "step:" << step << std::endl;
    if (step < 0) { record_failure(u->id); return reply(res, 401, {{"error", "invalid code"}}); }
    q("UPDATE users SET totp_enabled=TRUE,last_totp_step=$2 WHERE id=$1", {u->id, std::to_string(step)});
    record_success(u->id);
    reply(res, 200, {{"ok", true}});
  });

  // 定期的に期限切れセッション削除 (簡易)
  std::thread([] {
    for (;;) {
      std::this_thread::sleep_for(std::chrono::minutes(10));
      try { q("DELETE FROM sessions WHERE expires_at<now()"); } catch (...) {}
    }
  }).detach();

  std::cout << "listening on 0.0.0.0:" << port << std::endl;
  // 本番では nginx 等で TLS 終端 (HTTPS) すること
  svr.listen("0.0.0.0", port);
}
