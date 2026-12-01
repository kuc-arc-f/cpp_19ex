#pragma once
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
struct sqlite3;

struct User {
    int64_t id = 0;
    std::string username, password_hash, totp_secret;   // totp_secret は Base32
    int      totp_enabled = 0;
    int64_t  totp_last_step = -1;
    int      failed_count = 0;
    int64_t  locked_until = 0;
};
struct Session   { std::string id_hash; int64_t user_id; std::string csrf; int64_t expires_at; };
struct Challenge { std::string id_hash; int64_t user_id; std::string purpose; int64_t expires_at; int attempts; };

class Db {
public:
    explicit Db(const std::string& path);
    ~Db();
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;

    bool create_user(const std::string& name, const std::string& pwhash,
                     const std::string& secret, int64_t now, int64_t& out_id);
    std::optional<User> user_by_name(const std::string& name);
    std::optional<User> user_by_id(int64_t id);
    void enable_totp(int64_t id, int64_t step);
    void set_last_step(int64_t id, int64_t step);
    void add_failure(int64_t id, int64_t now, int max_fail, int lock_sec);
    void reset_failure(int64_t id);

    void create_session(const Session& s);
    std::optional<Session> session(const std::string& id_hash, int64_t now);
    void delete_session(const std::string& id_hash);

    void create_challenge(const Challenge& c);
    std::optional<Challenge> challenge(const std::string& id_hash, const std::string& purpose, int64_t now);
    void challenge_fail(const std::string& id_hash);
    void delete_challenge(const std::string& id_hash);

    void add_recovery(int64_t uid, const std::string& code_hash);
    bool use_recovery(int64_t uid, const std::string& code_hash);

    bool rate_allow(const std::string& key, int limit, int window_sec, int64_t now);
    void cleanup(int64_t now);

private:
    sqlite3* db_ = nullptr;
    std::mutex mu_;      // 単一接続を直列化(小〜中規模向け)
};