#include "db.hpp"
#include <sqlite3.h>
#include <stdexcept>

namespace {
struct Stmt {
    sqlite3* db; sqlite3_stmt* st = nullptr;
    Stmt(sqlite3* d, const char* sql) : db(d) {
        if (sqlite3_prepare_v2(d, sql, -1, &st, nullptr) != SQLITE_OK)
            throw std::runtime_error(std::string("prepare: ") + sqlite3_errmsg(d));
    }
    ~Stmt() { sqlite3_finalize(st); }
    Stmt(const Stmt&) = delete;
    Stmt& b(int i, int64_t v)            { sqlite3_bind_int64(st, i, v); return *this; }
    Stmt& b(int i, int v)                { sqlite3_bind_int(st, i, v);   return *this; }
    Stmt& b(int i, const std::string& v) { sqlite3_bind_text(st, i, v.c_str(), (int)v.size(), SQLITE_TRANSIENT); return *this; }
    bool row() {
        int r = sqlite3_step(st);
        if (r == SQLITE_ROW)  return true;
        if (r == SQLITE_DONE) return false;
        throw std::runtime_error(std::string("step: ") + sqlite3_errmsg(db));
    }
    void exec() { row(); }
    int64_t i64(int c) { return sqlite3_column_int64(st, c); }
    int     i32(int c) { return sqlite3_column_int(st, c); }
    std::string text(int c) {
        const unsigned char* p = sqlite3_column_text(st, c);
        int n = sqlite3_column_bytes(st, c);
        return p ? std::string(reinterpret_cast<const char*>(p), n) : std::string();
    }
};

const char* SCHEMA = R"SQL(
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
  totp_secret TEXT NOT NULL, totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_last_step INTEGER NOT NULL DEFAULT -1,
  failed_count INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  id_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS challenges(
  id_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS recovery_codes(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_codes(user_id);
CREATE TABLE IF NOT EXISTS rate(
  key TEXT PRIMARY KEY, cnt INTEGER NOT NULL, reset_at INTEGER NOT NULL);
)SQL";

const char* COLS = "id,username,password_hash,totp_secret,totp_enabled,totp_last_step,failed_count,locked_until";

User read_user(Stmt& s) {
    User u;
    u.id = s.i64(0); u.username = s.text(1); u.password_hash = s.text(2);
    u.totp_secret = s.text(3); u.totp_enabled = s.i32(4); u.totp_last_step = s.i64(5);
    u.failed_count = s.i32(6); u.locked_until = s.i64(7);
    return u;
}
} // namespace

Db::Db(const std::string& path) {
    if (sqlite3_open_v2(path.c_str(), &db_,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK)
        throw std::runtime_error("sqlite open failed");
    char* e = nullptr;
    if (sqlite3_exec(db_,
            "PRAGMA journal_mode=WAL;PRAGMA synchronous=NORMAL;"
            "PRAGMA foreign_keys=ON;PRAGMA busy_timeout=5000;", nullptr, nullptr, &e) != SQLITE_OK) {
        std::string m = e ? e : "pragma"; sqlite3_free(e);
        throw std::runtime_error(m);
    }
    if (sqlite3_exec(db_, SCHEMA, nullptr, nullptr, &e) != SQLITE_OK) {
        std::string m = e ? e : "schema"; sqlite3_free(e);
        throw std::runtime_error(m);
    }
}
Db::~Db() { if (db_) sqlite3_close(db_); }

bool Db::create_user(const std::string& name, const std::string& ph,
                     const std::string& secret, int64_t now, int64_t& out_id) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "INSERT INTO users(username,password_hash,totp_secret,created_at) VALUES(?,?,?,?)");
    s.b(1, name).b(2, ph).b(3, secret).b(4, now);
    if (sqlite3_step(s.st) != SQLITE_DONE) return false;   // UNIQUE 違反など
    out_id = sqlite3_last_insert_rowid(db_);
    return true;
}
std::optional<User> Db::user_by_name(const std::string& name) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, (std::string("SELECT ") + COLS + " FROM users WHERE username=?").c_str());
    s.b(1, name);
    if (!s.row()) return std::nullopt;
    return read_user(s);
}
std::optional<User> Db::user_by_id(int64_t id) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, (std::string("SELECT ") + COLS + " FROM users WHERE id=?").c_str());
    s.b(1, id);
    if (!s.row()) return std::nullopt;
    return read_user(s);
}
void Db::enable_totp(int64_t id, int64_t step) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "UPDATE users SET totp_enabled=1, totp_last_step=? WHERE id=?");
    s.b(1, step).b(2, id).exec();
}
void Db::set_last_step(int64_t id, int64_t step) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "UPDATE users SET totp_last_step=? WHERE id=?");
    s.b(1, step).b(2, id).exec();
}
void Db::add_failure(int64_t id, int64_t now, int max_fail, int lock_sec) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "UPDATE users SET failed_count=failed_count+1,"
                " locked_until=CASE WHEN failed_count+1>=? THEN ? ELSE locked_until END WHERE id=?");
    s.b(1, max_fail).b(2, now + lock_sec).b(3, id).exec();
}
void Db::reset_failure(int64_t id) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "UPDATE users SET failed_count=0, locked_until=0 WHERE id=?");
    s.b(1, id).exec();
}
void Db::create_session(const Session& v) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "INSERT INTO sessions(id_hash,user_id,csrf,created_at,expires_at) VALUES(?,?,?,?,?)");
    s.b(1, v.id_hash).b(2, v.user_id).b(3, v.csrf)
     .b(4, v.expires_at - 1).b(5, v.expires_at).exec();
}
std::optional<Session> Db::session(const std::string& h, int64_t now) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "SELECT user_id,csrf,expires_at FROM sessions WHERE id_hash=? AND expires_at>?");
    s.b(1, h).b(2, now);
    if (!s.row()) return std::nullopt;
    return Session{h, s.i64(0), s.text(1), s.i64(2)};
}
void Db::delete_session(const std::string& h) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "DELETE FROM sessions WHERE id_hash=?"); s.b(1, h).exec();
}
void Db::create_challenge(const Challenge& c) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "INSERT INTO challenges(id_hash,user_id,purpose,expires_at,attempts) VALUES(?,?,?,?,0)");
    s.b(1, c.id_hash).b(2, c.user_id).b(3, c.purpose).b(4, c.expires_at).exec();
}
std::optional<Challenge> Db::challenge(const std::string& h, const std::string& purpose, int64_t now) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "SELECT user_id,expires_at,attempts FROM challenges WHERE id_hash=? AND purpose=? AND expires_at>?");
    s.b(1, h).b(2, purpose).b(3, now);
    if (!s.row()) return std::nullopt;
    return Challenge{h, s.i64(0), purpose, s.i64(1), s.i32(2)};
}
void Db::challenge_fail(const std::string& h) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "UPDATE challenges SET attempts=attempts+1 WHERE id_hash=?"); s.b(1, h).exec();
}
void Db::delete_challenge(const std::string& h) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "DELETE FROM challenges WHERE id_hash=?"); s.b(1, h).exec();
}
void Db::add_recovery(int64_t uid, const std::string& h) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)");
    s.b(1, uid).b(2, h).exec();
}
bool Db::use_recovery(int64_t uid, const std::string& h) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt s(db_, "UPDATE recovery_codes SET used=1 WHERE user_id=? AND code_hash=? AND used=0");
    s.b(1, uid).b(2, h).exec();
    return sqlite3_changes(db_) > 0;
}
bool Db::rate_allow(const std::string& key, int limit, int window, int64_t now) {
    std::lock_guard<std::mutex> lk(mu_);
    int cnt = 0; int64_t reset = 0;
    {
        Stmt s(db_, "SELECT cnt,reset_at FROM rate WHERE key=?"); s.b(1, key);
        if (s.row()) { cnt = s.i32(0); reset = s.i64(1); }
    }
    if (reset <= now) { cnt = 0; reset = now + window; }
    ++cnt;
    Stmt u(db_, "INSERT INTO rate(key,cnt,reset_at) VALUES(?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET cnt=excluded.cnt, reset_at=excluded.reset_at");
    u.b(1, key).b(2, cnt).b(3, reset).exec();
    return cnt <= limit;
}
void Db::cleanup(int64_t now) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt a(db_, "DELETE FROM sessions   WHERE expires_at<=?"); a.b(1, now).exec();
    Stmt b(db_, "DELETE FROM challenges WHERE expires_at<=?"); b.b(1, now).exec();
    Stmt c(db_, "DELETE FROM rate       WHERE reset_at <=?"); c.b(1, now).exec();
}