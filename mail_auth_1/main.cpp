// Web ログイン + メール OTP 認証 API
// C++17 / cpp-httplib / SQLite3 / libcurl (Gmail SMTP) / libsodium
//
// フロー
//  登録:   POST /api/register      {email,password}  -> OTP をメール送信
//          POST /api/verify-email  {email,otp}       -> メール確認 + ログイン
//  ログイン: POST /api/login         {email,password}  -> OTP をメール送信
//          POST /api/login/verify  {email,otp}       -> セッション発行 (Cookie)
//  その他:  GET  /api/me , POST /api/logout

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <sqlite3.h>
#include <curl/curl.h>
#include <sodium.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <ctime>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <optional>
#include <string>
#include <variant>
#include <vector>

using json = nlohmann::json;

// ---------------------------------------------------------------- 設定
struct Config {
  std::string gmail_user, gmail_pass, otp_secret, db_path, host;
  int port = 8080;
  bool cookie_secure = false;
};

static std::string env(const char* k, const char* def = "") {
  const char* v = std::getenv(k);
  return v ? v : def;
}

static Config load_config() {
  Config c;
  c.gmail_user = env("GMAIL_USER");
  c.gmail_pass = env("GMAIL_APP_PASSWORD");  // Google の「アプリ パスワード」
  c.otp_secret = env("OTP_SECRET");          // 長いランダム文字列
  c.db_path = env("DB_PATH", "app.db");
  c.host = env("HOST", "127.0.0.1");
  c.port = std::stoi(env("PORT", "8080"));
  c.cookie_secure = env("COOKIE_SECURE") == "1";
  if (c.gmail_user.empty() || c.gmail_pass.empty() || c.otp_secret.size() < 16) {
    std::cerr << "環境変数 GMAIL_USER / GMAIL_APP_PASSWORD / OTP_SECRET(16文字以上) を設定してください\n";
    std::exit(1);
  }
  return c;
}

static Config cfg;

constexpr int64_t OTP_TTL = 10 * 60;           // OTP 有効期間 10分
constexpr int64_t OTP_RESEND_COOLDOWN = 60;    // 再送間隔 60秒
constexpr int OTP_MAX_ATTEMPTS = 5;            // OTP 入力失敗上限
constexpr int64_t SESSION_TTL = 7 * 24 * 3600; // セッション 7日

static int64_t now_sec() { return static_cast<int64_t>(std::time(nullptr)); }

// ---------------------------------------------------------------- SQLite
using Val = std::variant<std::nullptr_t, int64_t, std::string>;
using Row = std::vector<std::string>;

class Db {
 public:
  explicit Db(const std::string& path) {
    if (sqlite3_open_v2(path.c_str(), &db_,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                        nullptr) != SQLITE_OK)
      throw std::runtime_error("DB を開けません");
    query("PRAGMA journal_mode=WAL");
    query("PRAGMA foreign_keys=ON");
    query("PRAGMA busy_timeout=5000");
  }
  ~Db() { sqlite3_close(db_); }

  // 全列を文字列で返す簡易クエリ (NULL は空文字)
  std::vector<Row> query(const std::string& sql, const std::vector<Val>& params = {}) {
    std::lock_guard<std::mutex> lk(m_);
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK)
      throw std::runtime_error(sqlite3_errmsg(db_));
    for (size_t i = 0; i < params.size(); ++i) {
      int idx = static_cast<int>(i) + 1;
      if (std::holds_alternative<int64_t>(params[i]))
        sqlite3_bind_int64(st, idx, std::get<int64_t>(params[i]));
      else if (std::holds_alternative<std::string>(params[i])) {
        const auto& s = std::get<std::string>(params[i]);
        sqlite3_bind_text(st, idx, s.c_str(), static_cast<int>(s.size()), SQLITE_TRANSIENT);
      } else
        sqlite3_bind_null(st, idx);
    }
    std::vector<Row> rows;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
      Row r;
      for (int c = 0; c < sqlite3_column_count(st); ++c) {
        const unsigned char* t = sqlite3_column_text(st, c);
        r.emplace_back(t ? reinterpret_cast<const char*>(t) : "");
      }
      rows.push_back(std::move(r));
    }
    std::string err = sqlite3_errmsg(db_);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) throw std::runtime_error(err);
    return rows;
  }

  int64_t last_insert_id() {
    std::lock_guard<std::mutex> lk(m_);
    return sqlite3_last_insert_rowid(db_);
  }

 private:
  sqlite3* db_ = nullptr;
  std::mutex m_;
};

static void init_schema(Db& db) {
  db.query(R"(CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    pw_hash TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL))");
  db.query(R"(CREATE TABLE IF NOT EXISTS otps(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL,
    purpose TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL))");
  db.query("CREATE INDEX IF NOT EXISTS idx_otps ON otps(email, purpose)");
  db.query(R"(CREATE TABLE IF NOT EXISTS sessions(
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL))");
}

// ---------------------------------------------------------------- 暗号ユーティリティ
static std::string to_hex(const unsigned char* p, size_t n) {
  std::string out(n * 2 + 1, '\0');
  sodium_bin2hex(out.data(), out.size(), p, n);
  out.resize(n * 2);
  return out;
}

static std::string random_hex(size_t bytes) {
  std::vector<unsigned char> b(bytes);
  randombytes_buf(b.data(), b.size());
  return to_hex(b.data(), b.size());
}

static std::string sha256_hex(const std::string& s) {
  unsigned char out[crypto_hash_sha256_BYTES];
  crypto_hash_sha256(out, reinterpret_cast<const unsigned char*>(s.data()), s.size());
  return to_hex(out, sizeof out);
}

static unsigned char g_otp_key[32];

static std::string otp_hash(const std::string& email, const std::string& purpose,
                            const std::string& code) {
  std::string msg = email + "|" + purpose + "|" + code;
  unsigned char out[32];
  crypto_generichash(out, sizeof out, reinterpret_cast<const unsigned char*>(msg.data()),
                     msg.size(), g_otp_key, sizeof g_otp_key);
  return to_hex(out, sizeof out);
}

static bool const_time_eq(const std::string& a, const std::string& b) {
  return a.size() == b.size() && sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

static std::string hash_password(const std::string& pw) {
  char out[crypto_pwhash_STRBYTES];
  if (crypto_pwhash_str(out, pw.c_str(), pw.size(), crypto_pwhash_OPSLIMIT_INTERACTIVE,
                        crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0)
    throw std::runtime_error("password hash failed");
  return out;
}

static bool verify_password(const std::string& hash, const std::string& pw) {
  return crypto_pwhash_str_verify(hash.c_str(), pw.c_str(), pw.size()) == 0;
}

static std::string g_dummy_hash;  // ユーザー不在時のタイミング差対策

static std::string make_otp() {
  char buf[8];
  std::snprintf(buf, sizeof buf, "%06u", randombytes_uniform(1000000));
  return buf;
}

// ---------------------------------------------------------------- Gmail SMTP (libcurl)
struct Upload {
  std::string data;
  size_t pos = 0;
};

static size_t read_cb(char* ptr, size_t size, size_t nmemb, void* userp) {
  auto* up = static_cast<Upload*>(userp);
  size_t room = size * nmemb;
  size_t n = std::min(room, up->data.size() - up->pos);
  std::memcpy(ptr, up->data.data() + up->pos, n);
  up->pos += n;
  return n;
}

static bool send_mail(const std::string& to, const std::string& subject_ascii,
                      const std::string& body_utf8) {
  Upload up;
  up.data = "To: <" + to + ">\r\n" +
            "From: <" + cfg.gmail_user + ">\r\n" +
            "Subject: " + subject_ascii + "\r\n" +
            "MIME-Version: 1.0\r\n" +
            "Content-Type: text/plain; charset=UTF-8\r\n" +
            "Content-Transfer-Encoding: 8bit\r\n\r\n" + body_utf8 + "\r\n";

  CURL* curl = curl_easy_init();
  if (!curl) return false;
  curl_slist* rcpt = curl_slist_append(nullptr, ("<" + to + ">").c_str());

  curl_easy_setopt(curl, CURLOPT_URL, "smtps://smtp.gmail.com:465");
  curl_easy_setopt(curl, CURLOPT_USERNAME, cfg.gmail_user.c_str());
  curl_easy_setopt(curl, CURLOPT_PASSWORD, cfg.gmail_pass.c_str());
  curl_easy_setopt(curl, CURLOPT_MAIL_FROM, ("<" + cfg.gmail_user + ">").c_str());
  curl_easy_setopt(curl, CURLOPT_MAIL_RCPT, rcpt);
  curl_easy_setopt(curl, CURLOPT_READFUNCTION, read_cb);
  curl_easy_setopt(curl, CURLOPT_READDATA, &up);
  curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 20L);

  CURLcode rc = curl_easy_perform(curl);
  if (rc != CURLE_OK) std::cerr << "SMTP error: " << curl_easy_strerror(rc) << "\n";
  curl_slist_free_all(rcpt);
  curl_easy_cleanup(curl);
  return rc == CURLE_OK;
}

// ---------------------------------------------------------------- 入力検証
static bool valid_email(const std::string& e) {
  if (e.size() < 5 || e.size() > 254) return false;
  size_t at = e.find('@');
  if (at == std::string::npos || at == 0 || at != e.rfind('@')) return false;
  if (e.find('.', at) == std::string::npos || e.back() == '.') return false;
  for (unsigned char c : e)  // ヘッダインジェクション防止のため文字を限定
    if (!(std::isalnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-' || c == '@'))
      return false;
  return true;
}

static std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

// ---------------------------------------------------------------- OTP 発行 / 検証
static Db* g_db = nullptr;
static std::mutex g_auth_mx;  // OTP 検証の競合 (attempts 回避) 防止

enum class OtpIssue { Ok, Cooldown, MailFailed };

static OtpIssue issue_otp(const std::string& email, const std::string& purpose) {
  std::lock_guard<std::mutex> lk(g_auth_mx);
  auto last = g_db->query("SELECT created_at FROM otps WHERE email=? AND purpose=? ORDER BY id DESC LIMIT 1",
                          {email, purpose});
  if (!last.empty() && now_sec() - std::stoll(last[0][0]) < OTP_RESEND_COOLDOWN)
    return OtpIssue::Cooldown;

  std::string code = make_otp();
  g_db->query("DELETE FROM otps WHERE email=? AND purpose=?", {email, purpose});
  g_db->query("INSERT INTO otps(email,purpose,code_hash,expires_at,created_at) VALUES(?,?,?,?,?)",
              {email, purpose, otp_hash(email, purpose, code), now_sec() + OTP_TTL, now_sec()});

  std::string body = "認証コード / Verification code: " + code +
                     "\n\nこのコードは10分間有効です。心当たりがない場合は破棄してください。\n"
                     "This code is valid for 10 minutes. Ignore this email if you did not request it.";
  if (!send_mail(email, "Your verification code", body)) {
    g_db->query("DELETE FROM otps WHERE email=? AND purpose=?", {email, purpose});
    return OtpIssue::MailFailed;
  }
  return OtpIssue::Ok;
}

static bool check_otp(const std::string& email, const std::string& purpose, const std::string& code) {
  std::lock_guard<std::mutex> lk(g_auth_mx);
  auto rows = g_db->query("SELECT id,code_hash,expires_at,attempts FROM otps WHERE email=? AND purpose=?",
                          {email, purpose});
  if (rows.empty()) return false;
  const auto& r = rows[0];
  int64_t id = std::stoll(r[0]);
  if (std::stoll(r[2]) < now_sec() || std::stoi(r[3]) >= OTP_MAX_ATTEMPTS) {
    g_db->query("DELETE FROM otps WHERE id=?", {id});
    return false;
  }
  if (!const_time_eq(r[1], otp_hash(email, purpose, code))) {
    g_db->query("UPDATE otps SET attempts=attempts+1 WHERE id=?", {id});
    return false;
  }
  g_db->query("DELETE FROM otps WHERE id=?", {id});  // 使い捨て
  return true;
}

// ---------------------------------------------------------------- セッション
static void start_session(int64_t user_id, httplib::Response& res) {
  std::string token = random_hex(32);
  g_db->query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)",
              {sha256_hex(token), user_id, now_sec() + SESSION_TTL});
  std::string cookie = "sid=" + token + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=" +
                       std::to_string(SESSION_TTL) + (cfg.cookie_secure ? "; Secure" : "");
  res.set_header("Set-Cookie", cookie);
}

static std::string get_sid(const httplib::Request& req) {
  std::string c = req.get_header_value("Cookie");
  size_t p = 0;
  while (p < c.size()) {
    size_t end = c.find(';', p);
    if (end == std::string::npos) end = c.size();
    std::string kv = c.substr(p, end - p);
    size_t s = kv.find_first_not_of(' ');
    if (s != std::string::npos) kv = kv.substr(s);
    if (kv.rfind("sid=", 0) == 0) return kv.substr(4);
    p = end + 1;
  }
  return "";
}

static std::optional<Row> current_user(const httplib::Request& req) {
  std::string sid = get_sid(req);
  if (sid.empty()) return std::nullopt;
  auto rows = g_db->query(
      "SELECT u.id,u.email FROM sessions s JOIN users u ON u.id=s.user_id "
      "WHERE s.token_hash=? AND s.expires_at>?",
      {sha256_hex(sid), now_sec()});
  if (rows.empty()) return std::nullopt;
  return rows[0];
}

// ---------------------------------------------------------------- HTTP ヘルパ
static void reply(httplib::Response& res, int status, const json& j) {
  res.status = status;
  res.set_content(j.dump(), "application/json; charset=utf-8");
}

static std::optional<json> parse_body(const httplib::Request& req, httplib::Response& res) {
  json j = json::parse(req.body, nullptr, false);
  if (j.is_discarded() || !j.is_object()) {
    reply(res, 400, {{"error", "JSON が不正です"}});
    return std::nullopt;
  }
  return j;
}

static std::string str_field(const json& j, const char* k) {
  return j.contains(k) && j[k].is_string() ? j[k].get<std::string>() : "";
}

static void reply_issue(httplib::Response& res, OtpIssue r, const json& ok) {
  switch (r) {
    case OtpIssue::Ok: reply(res, 200, ok); break;
    case OtpIssue::Cooldown:
      reply(res, 429, {{"error", "コードの再送は60秒後に行ってください"}}); break;
    case OtpIssue::MailFailed:
      reply(res, 502, {{"error", "メール送信に失敗しました"}}); break;
  }
}

// ---------------------------------------------------------------- main
int main() {
  if (sodium_init() < 0) return 1;
  curl_global_init(CURL_GLOBAL_DEFAULT);
  cfg = load_config();

  crypto_generichash(g_otp_key, sizeof g_otp_key,
                     reinterpret_cast<const unsigned char*>(cfg.otp_secret.data()),
                     cfg.otp_secret.size(), nullptr, 0);
  g_dummy_hash = hash_password("dummy-password-for-timing");

  Db db(cfg.db_path);
  g_db = &db;
  init_schema(db);
  db.query("DELETE FROM otps WHERE expires_at<?", {now_sec()});
  db.query("DELETE FROM sessions WHERE expires_at<?", {now_sec()});

  httplib::Server svr;
  svr.set_payload_max_length(16 * 1024);
  svr.set_exception_handler([](const httplib::Request&, httplib::Response& res, std::exception_ptr ep) {
    try { if (ep) std::rethrow_exception(ep); }
    catch (const std::exception& e) { std::cerr << "error: " << e.what() << "\n"; }
    reply(res, 500, {{"error", "サーバーエラー"}});
  });
  svr.set_default_headers({{"X-Content-Type-Options", "nosniff"},
                           {"X-Frame-Options", "DENY"},
                           {"Cache-Control", "no-store"}});

  // --- 登録
  svr.Post("/api/register", [](const httplib::Request& req, httplib::Response& res) {
    auto j = parse_body(req, res); if (!j) return;
    std::string email = lower(str_field(*j, "email")), pw = str_field(*j, "password");
    if (!valid_email(email)) return reply(res, 400, {{"error", "メールアドレスが不正です"}});
    if (pw.size() < 10 || pw.size() > 128)
      return reply(res, 400, {{"error", "パスワードは10〜128文字にしてください"}});

    auto u = g_db->query("SELECT verified FROM users WHERE email=?", {email});
    if (!u.empty() && u[0][0] == "1")
      return reply(res, 409, {{"error", "このメールアドレスは登録済みです"}});
    if (u.empty())
      g_db->query("INSERT INTO users(email,pw_hash,created_at) VALUES(?,?,?)",
                  {email, hash_password(pw), now_sec()});
    else  // 未確認アカウントは上書き
      g_db->query("UPDATE users SET pw_hash=? WHERE email=?", {hash_password(pw), email});

    reply_issue(res, issue_otp(email, "register"), {{"step", "verify_email"}});
  });

  // --- メール確認
  svr.Post("/api/verify-email", [](const httplib::Request& req, httplib::Response& res) {
    auto j = parse_body(req, res); if (!j) return;
    std::string email = lower(str_field(*j, "email")), otp = str_field(*j, "otp");
    if (!check_otp(email, "register", otp))
      return reply(res, 401, {{"error", "コードが違うか期限切れです"}});
    g_db->query("UPDATE users SET verified=1 WHERE email=?", {email});
    auto u = g_db->query("SELECT id FROM users WHERE email=?", {email});
    if (u.empty()) return reply(res, 401, {{"error", "ユーザーが見つかりません"}});
    start_session(std::stoll(u[0][0]), res);
    reply(res, 200, {{"ok", true}});
  });

  // --- ログイン (1段階目: パスワード → OTP 送信)
  svr.Post("/api/login", [](const httplib::Request& req, httplib::Response& res) {
    auto j = parse_body(req, res); if (!j) return;
    std::string email = lower(str_field(*j, "email")), pw = str_field(*j, "password");
    if (!valid_email(email) || pw.empty() || pw.size() > 128)
      return reply(res, 401, {{"error", "メールアドレスまたはパスワードが違います"}});

    auto u = g_db->query("SELECT pw_hash,verified FROM users WHERE email=?", {email});
    bool exists = !u.empty();
    bool ok = verify_password(exists ? u[0][0] : g_dummy_hash, pw) && exists;
    if (!ok) return reply(res, 401, {{"error", "メールアドレスまたはパスワードが違います"}});

    if (u[0][1] != "1")
      return reply_issue(res, issue_otp(email, "register"), {{"step", "verify_email"}});
    reply_issue(res, issue_otp(email, "login"), {{"step", "otp"}});
  });

  // --- ログイン (2段階目: OTP 検証 → セッション)
  svr.Post("/api/login/verify", [](const httplib::Request& req, httplib::Response& res) {
    auto j = parse_body(req, res); if (!j) return;
    std::string email = lower(str_field(*j, "email")), otp = str_field(*j, "otp");
    if (!check_otp(email, "login", otp))
      return reply(res, 401, {{"error", "コードが違うか期限切れです"}});
    auto u = g_db->query("SELECT id FROM users WHERE email=? AND verified=1", {email});
    if (u.empty()) return reply(res, 401, {{"error", "ユーザーが見つかりません"}});
    start_session(std::stoll(u[0][0]), res);
    reply(res, 200, {{"ok", true}});
  });

  // --- 認証必須 API の例
  svr.Get("/api/me", [](const httplib::Request& req, httplib::Response& res) {
    auto u = current_user(req);
    if (!u) return reply(res, 401, {{"error", "未ログイン"}});
    reply(res, 200, {{"id", std::stoll((*u)[0])}, {"email", (*u)[1]}});
  });

  svr.Post("/api/logout", [](const httplib::Request& req, httplib::Response& res) {
    std::string sid = get_sid(req);
    if (!sid.empty()) g_db->query("DELETE FROM sessions WHERE token_hash=?", {sha256_hex(sid)});
    res.set_header("Set-Cookie", "sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    reply(res, 200, {{"ok", true}});
  });

  svr.set_mount_point("/", "./public");

  std::cout << "listening on http://" << cfg.host << ":" << cfg.port << "\n";
  svr.listen(cfg.host, cfg.port);
  curl_global_cleanup();
}
