#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <libpq-fe.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

using json = nlohmann::json;

namespace {
const std::vector<std::string> modules = {
    "articles", "b2bCases", "disputes", "refunds", "partners",
    "yachts", "tasks", "notifications", "auditLogs"
};
const std::map<std::string, std::vector<std::string>> permissions = {
    {"admin", {"state:read", "state:write", "admin:access"}},
    {"editor", {"state:read", "state:write"}},
    {"viewer", {"state:read"}}
};
std::mutex attempts_mutex;
struct Attempt { std::chrono::steady_clock::time_point started; int count; };
std::map<std::string, Attempt> attempts;

class Db {
public:
    Db() {
        const char* url = std::getenv("DATABASE_URL");
        if (url && *url) {
            // Match the Node.js pool's bounded connection wait instead of hanging
            // indefinitely when the database is unreachable.
            const char* keywords[] = {"dbname", "connect_timeout", nullptr};
            const char* values[] = {url, "10", nullptr};
            connection_ = PQconnectdbParams(keywords, values, 1);
        }
    }
    ~Db() { if (connection_) PQfinish(connection_); }
    bool ok() const { return connection_ && PQstatus(connection_) == CONNECTION_OK; }
    PGconn* get() const { return connection_; }
    std::string error() const { return connection_ ? PQerrorMessage(connection_) : "DATABASE_URL is missing"; }
private:
    PGconn* connection_ = nullptr;
};

struct Result {
    PGresult* value = nullptr;
    Result(PGconn* db, const std::string& sql, const std::vector<std::string>& params = {}) {
        std::vector<const char*> values;
        for (const auto& p : params) values.push_back(p.c_str());
        value = PQexecParams(db, sql.c_str(), static_cast<int>(values.size()), nullptr,
                             values.empty() ? nullptr : values.data(), nullptr, nullptr, 0);
    }
    ~Result() { if (value) PQclear(value); }
    bool good() const {
        if (!value) return false;
        auto s = PQresultStatus(value);
        return s == PGRES_TUPLES_OK || s == PGRES_COMMAND_OK;
    }
};

std::string hex(const unsigned char* data, size_t size) {
    static const char* digits = "0123456789abcdef";
    std::string out(size * 2, '0');
    for (size_t i = 0; i < size; ++i) {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 15];
    }
    return out;
}
std::string random_token() {
    unsigned char bytes[32];
    if (RAND_bytes(bytes, sizeof(bytes)) != 1) throw std::runtime_error("Secure random generation failed");
    std::string raw(reinterpret_cast<char*>(bytes), sizeof(bytes));
    std::string encoded(4 * ((raw.size() + 2) / 3), '\0');
    int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(encoded.data()),
                            reinterpret_cast<const unsigned char*>(raw.data()), static_cast<int>(raw.size()));
    encoded.resize(n);
    while (!encoded.empty() && encoded.back() == '=') encoded.pop_back();
    std::replace(encoded.begin(), encoded.end(), '+', '-');
    std::replace(encoded.begin(), encoded.end(), '/', '_');
    return encoded;
}
std::string sha256(const std::string& input) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(), digest);
    return hex(digest, sizeof(digest));
}
std::string trim_lower(std::string s) {
    auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    auto last = s.find_last_not_of(" \t\r\n");
    s = s.substr(first, last - first + 1);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return static_cast<char>(std::tolower(c)); });
    return s;
}
bool valid_password(const std::string& p) { return p.size() >= 12 && p.size() <= 1024; }
std::string password_hash(const std::string& password) {
    unsigned char random_salt[16], derived[64];
    if (RAND_bytes(random_salt, sizeof(random_salt)) != 1) throw std::runtime_error("Secure random generation failed");
    const std::string salt_hex = hex(random_salt, sizeof(random_salt));
    // Node.js stores the salt as hex text and passes that 32-byte text to scryptSync.
    if (EVP_PBE_scrypt(password.c_str(), password.size(),
                       reinterpret_cast<const unsigned char*>(salt_hex.data()), salt_hex.size(),
                       16384, 8, 1, 64 * 1024 * 1024, derived, sizeof(derived)) != 1)
        throw std::runtime_error("Password hashing failed");
    return salt_hex + ":" + hex(derived, sizeof(derived));
}
bool verify_password(const std::string& password, const std::string& stored) {
    if (password.size() > 1024) return false;
    auto split = stored.find(':');
    if (split != 32 || stored.size() != 161) return false;
    auto from_hex = [](const std::string& s, unsigned char* out, size_t n) {
        if (s.size() != n * 2) return false;
        for (size_t i=0; i<n; ++i) {
            try { out[i] = static_cast<unsigned char>(std::stoul(s.substr(i*2,2), nullptr, 16)); }
            catch (...) { return false; }
        }
        return true;
    };
    unsigned char want[64], got[64];
    const std::string salt_hex = stored.substr(0,32);
    if (!from_hex(stored.substr(33), want, sizeof(want))) return false;
    // Match the exact salt bytes used by the existing Node.js backend.
    if (EVP_PBE_scrypt(password.c_str(), password.size(),
                       reinterpret_cast<const unsigned char*>(salt_hex.data()), salt_hex.size(),
                       16384, 8, 1, 64 * 1024 * 1024, got, sizeof(got)) != 1) return false;
    return CRYPTO_memcmp(want, got, sizeof(want)) == 0;
}
std::map<std::string,std::string> parse_cookies(const std::string& raw) {
    std::map<std::string,std::string> out;
    std::stringstream stream(raw); std::string part;
    while (std::getline(stream, part, ';')) {
        auto pos = part.find('=');
        if (pos != std::string::npos) {
            auto key = part.substr(0,pos), value = part.substr(pos+1);
            key.erase(0,key.find_first_not_of(" \t"));
            while (!key.empty() && std::isspace(static_cast<unsigned char>(key.back()))) key.pop_back();
            out[key] = value;
        }
    }
    return out;
}
void set_cookie(httplib::Response& res, const std::string& name, const std::string& value,
                bool http_only, int max_age, bool secure) {
    std::string v = name + "=" + value + "; Path=/; SameSite=Lax";
    if (http_only) v += "; HttpOnly";
    if (secure) v += "; Secure";
    if (max_age != 0) v += "; Max-Age=" + std::to_string(max_age);
    res.set_header("Set-Cookie", v);
}
json public_user(PGresult* row, int index = 0) {
    std::string role = PQgetvalue(row,index,3);
    json perms = permissions.count(role) ? permissions.at(role) : std::vector<std::string>{};
    return {{"id", std::stoll(PQgetvalue(row,index,0))},
            {"email",PQgetvalue(row,index,1)}, {"name",PQgetvalue(row,index,2)},
            {"role",role},{"permissions",perms}};
}
struct Auth {
    bool valid = false;
    std::string token_hash, csrf;
    json user;
};
Auth authenticate(PGconn* db, const httplib::Request& req) {
    Auth a;
    auto cookies = parse_cookies(req.get_header_value("Cookie"));
    auto it = cookies.find("waves_session");
    if (it == cookies.end() || it->second.empty()) return a;
    a.token_hash = sha256(it->second);
    Result q(db, "SELECT u.id,u.email,u.name,u.role,u.is_active,s.csrf_token "
                 "FROM user_sessions s JOIN app_users u ON u.id=s.user_id "
                 "WHERE s.token_hash=$1 AND s.expires_at>NOW()", {a.token_hash});
    if (!q.good() || PQntuples(q.value) == 0 || std::string(PQgetvalue(q.value,0,4)) != "t") return a;
    a.user = public_user(q.value);
    a.csrf = PQgetvalue(q.value,0,5);
    a.valid = true;
    return a;
}
bool has_permission(const Auth& a, const std::string& permission) {
    if (!a.valid || !a.user.contains("permissions")) return false;
    for (const auto& p : a.user["permissions"]) if (p == permission) return true;
    return false;
}
bool require_auth(httplib::Response& res, const Auth& a, const std::string& permission = "") {
    if (!a.valid) {
        res.status = 401; res.set_content(R"({"error":"يجب تسجيل الدخول أولاً"})","application/json; charset=utf-8"); return false;
    }
    if (!permission.empty() && !has_permission(a, permission)) {
        res.status = 403; res.set_content(R"({"error":"لا تملك الصلاحية المطلوبة"})","application/json; charset=utf-8"); return false;
    }
    return true;
}
bool require_csrf(const httplib::Request& req, httplib::Response& res, const Auth& a) {
    if (req.get_header_value("X-CSRF-Token") != a.csrf) {
        res.status=403; res.set_content(R"({"error":"طلب الحماية غير صالح؛ أعد تسجيل الدخول"})","application/json; charset=utf-8"); return false;
    }
    return true;
}
void audit(PGconn* db, const std::string& action, const std::string& actor,
           const std::string& target, const std::string& detail, const std::string& ip) {
    const char* values[5] = {action.c_str(), actor.empty() ? nullptr : actor.c_str(),
                             target.empty() ? nullptr : target.c_str(),
                             detail.empty() ? nullptr : detail.c_str(),
                             ip.empty() ? nullptr : ip.c_str()};
    PGresult* raw = PQexecParams(db,
        "INSERT INTO security_audit(action,actor_user_id,target_email,detail,ip_address) VALUES($1,$2,$3,$4,$5)",
        5, nullptr, values, nullptr, nullptr, 0);
    if (raw) PQclear(raw);
}
std::string actor_id(const Auth& a) { return a.user["id"].dump(); }
bool login_blocked(const std::string& key) {
    std::lock_guard<std::mutex> lock(attempts_mutex);
    auto it=attempts.find(key);
    if(it==attempts.end()) return false;
    if(std::chrono::steady_clock::now()-it->second.started > std::chrono::minutes(15)) {
        attempts.erase(it); return false;
    }
    return it->second.count >= 5;
}
void failed_login(const std::string& key) {
    std::lock_guard<std::mutex> lock(attempts_mutex);
    auto now=std::chrono::steady_clock::now(); auto it=attempts.find(key);
    if(it==attempts.end() || now-it->second.started>std::chrono::minutes(15)) attempts[key]={now,1};
    else ++it->second.count;
    // Bound memory use under distributed login attempts, and discard expired keys.
    if (attempts.size() > 10000) {
        for (auto item = attempts.begin(); item != attempts.end();) {
            if (now - item->second.started > std::chrono::minutes(15)) item = attempts.erase(item);
            else ++item;
        }
        while (attempts.size() > 10000) attempts.erase(attempts.begin());
    }
}
int port_value() {
    const char* p=std::getenv("PORT"); if(!p||!*p) return 8080;
    try { int n=std::stoi(p); return n>0&&n<=65535?n:8080; } catch(...) { return 8080; }
}
void json_error(httplib::Response& res,int status,const std::string& message) {
    res.status=status; res.set_content(json{{"error",message}}.dump(),"application/json; charset=utf-8");
}
std::string json_string(const json& body,const char* key) {
    if(!body.contains(key)||body[key].is_null()) return {};
    if(body[key].is_string()) return body[key].get<std::string>();
    return {};
}
} // namespace

int main() {
    httplib::Server server;
    const bool secure = (std::getenv("COOKIE_SECURE") && std::string(std::getenv("COOKIE_SECURE"))=="true") ||
                        (std::getenv("NODE_ENV") && std::string(std::getenv("NODE_ENV"))=="production");
    server.set_payload_max_length(10 * 1024 * 1024);
    server.set_error_handler([](const httplib::Request&, httplib::Response& res) {
        if (res.body.empty()) json_error(res,404,"Not found");
    });
    server.set_pre_routing_handler([](const httplib::Request&, httplib::Response& res) {
        res.set_header("Cache-Control","no-store");
        res.set_header("X-Content-Type-Options","nosniff");
        res.set_header("X-Frame-Options","DENY");
        res.set_header("Referrer-Policy","no-referrer");
        res.set_header("Permissions-Policy","camera=(), microphone=(), geolocation=()");
        return httplib::Server::HandlerResponse::Unhandled;
    });

    server.Get("/api/health", [](const httplib::Request&, httplib::Response& res) {
        Db db;
        if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        Result q(db.get(),"SELECT 1");
        if(!q.good()) { json_error(res,503,"Database unavailable"); return; }
        res.set_content(R"({"ok":true,"database":"postgresql"})","application/json; charset=utf-8");
    });

    server.Post("/api/auth/login", [secure](const httplib::Request& req, httplib::Response& res) {
        json body;
        try { body=json::parse(req.body); } catch(...) { json_error(res,400,"تحقق من البريد وكلمة المرور"); return; }
        std::string email=trim_lower(json_string(body,"email")), password=json_string(body,"password");
        if(email.empty()||email.size()>254||password.empty()||password.size()>1024) { json_error(res,400,"تحقق من البريد وكلمة المرور"); return; }
        std::string ip=req.remote_addr, key=ip+":"+email;
        if(login_blocked(key)) { json_error(res,429,"تم إيقاف المحاولات مؤقتًا. أعد المحاولة بعد 15 دقيقة"); return; }
        Db db; if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        Result q(db.get(),"SELECT id,email,name,role,is_active,password_hash FROM app_users WHERE email=$1",{email});
        if(!q.good()) { json_error(res,500,"حدث خطأ غير متوقع في الخادم"); return; }
        if(PQntuples(q.value)==0 || std::string(PQgetvalue(q.value,0,4))!="t" ||
           !verify_password(password,PQgetvalue(q.value,0,5))) {
            failed_login(key); audit(db.get(),"LOGIN_FAILED","","", "Invalid credentials",ip);
            json_error(res,401,"البريد أو كلمة المرور غير صحيحين"); return;
        }
        std::string id=PQgetvalue(q.value,0,0), token=random_token(), csrf=random_token();
        Result upd(db.get(),"UPDATE app_users SET last_login_at=NOW() WHERE id=$1",{id});
        Result ins(db.get(),"INSERT INTO user_sessions(token_hash,csrf_token,user_id,expires_at) "
                            "VALUES($1,$2,$3,NOW()+INTERVAL '7 days')",{sha256(token),csrf,id});
        if(!upd.good()||!ins.good()) { json_error(res,500,"حدث خطأ غير متوقع في الخادم"); return; }
        audit(db.get(),"LOGIN",id,email,"Session created",ip);
        { std::lock_guard<std::mutex> lock(attempts_mutex); attempts.erase(key); }
        set_cookie(res,"waves_session",token,true,604800,secure);
        set_cookie(res,"waves_csrf",csrf,false,604800,secure);
        res.set_content(json{{"user",{{"id",std::stoll(id)},{"email",email},{"name",PQgetvalue(q.value,0,2)},
                                      {"role",PQgetvalue(q.value,0,3)},
                                      {"permissions",permissions.at(PQgetvalue(q.value,0,3))}}}}.dump(),
                         "application/json; charset=utf-8");
    });

    server.Get("/api/auth/me", [](const httplib::Request& req, httplib::Response& res) {
        Db db; if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        auto a=authenticate(db.get(),req); if(!require_auth(res,a)) return;
        res.set_content(json{{"user",a.user}}.dump(),"application/json; charset=utf-8");
    });

    server.Post("/api/auth/logout", [secure](const httplib::Request& req, httplib::Response& res) {
        Db db; if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        auto a=authenticate(db.get(),req); if(!require_auth(res,a)||!require_csrf(req,res,a)) return;
        Result del(db.get(),"DELETE FROM user_sessions WHERE token_hash=$1",{a.token_hash});
        if(!del.good()) { json_error(res,500,"حدث خطأ غير متوقع في الخادم"); return; }
        audit(db.get(),"LOGOUT",actor_id(a),a.user["email"],"Session ended",req.remote_addr);
        set_cookie(res,"waves_session","",true,-1,secure);
        set_cookie(res,"waves_csrf","",false,-1,secure);
        res.status=204;
    });

    server.Post("/api/auth/change-password", [](const httplib::Request& req, httplib::Response& res) {
        Db db; if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        auto a=authenticate(db.get(),req); if(!require_auth(res,a)||!require_csrf(req,res,a)) return;
        json body; try { body=json::parse(req.body); } catch(...) { json_error(res,400,"تحقق من البيانات"); return; }
        std::string current=json_string(body,"currentPassword"), next=json_string(body,"newPassword");
        if(!valid_password(next)) { json_error(res,400,"كلمة المرور يجب أن تكون 12 حرفًا على الأقل"); return; }
        Result q(db.get(),"SELECT password_hash FROM app_users WHERE id=$1",{actor_id(a)});
        if(!q.good()||PQntuples(q.value)==0) { json_error(res,500,"حدث خطأ غير متوقع في الخادم"); return; }
        if(!verify_password(current,PQgetvalue(q.value,0,0))) { json_error(res,400,"كلمة المرور الحالية غير صحيحة"); return; }
        Result upd(db.get(),"UPDATE app_users SET password_hash=$1,updated_at=NOW() WHERE id=$2",
                   {password_hash(next),actor_id(a)});
        Result del(db.get(),"DELETE FROM user_sessions WHERE user_id=$1 AND token_hash<>$2",{actor_id(a),a.token_hash});
        if(!upd.good()||!del.good()) { json_error(res,500,"حدث خطأ غير متوقع في الخادم"); return; }
        audit(db.get(),"PASSWORD_CHANGED",actor_id(a),a.user["email"],"Own password changed",req.remote_addr);
        res.status=204;
    });

    server.Get("/api/users", [](const httplib::Request& req, httplib::Response& res) {
        Db db; if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        auto a=authenticate(db.get(),req); if(!require_auth(res,a,"admin:access")) return;
        Result q(db.get(),"SELECT id,email,name,role,is_active,created_at,last_login_at FROM app_users ORDER BY created_at");
        if(!q.good()) { json_error(res,500,"حدث خطأ غير متوقع في الخادم"); return; }
        json users=json::array();
        for(int i=0;i<PQntuples(q.value);++i) {
            auto u=public_user(q.value,i);
            u["isActive"]=std::string(PQgetvalue(q.value,i,4))=="t";
            u["createdAt"]=PQgetvalue(q.value,i,5);
            u["lastLoginAt"]=PQgetisnull(q.value,i,6)?json(nullptr):json(PQgetvalue(q.value,i,6));
            users.push_back(u);
        }
        res.set_content(json{{"users",users}}.dump(),"application/json; charset=utf-8");
    });

    server.Post("/api/users", [](const httplib::Request& req, httplib::Response& res) {
        Db db; if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        auto a=authenticate(db.get(),req); if(!require_auth(res,a,"admin:access")||!require_csrf(req,res,a)) return;
        json body; try { body=json::parse(req.body); } catch(...) { json_error(res,400,"تحقق من البيانات"); return; }
        std::string email=trim_lower(json_string(body,"email"));
        std::string name=json_string(body,"name"), role=json_string(body,"role"), password=json_string(body,"password");
        if(email.empty()||email.size()>254||!permissions.count(role)||!valid_password(password)) {
            json_error(res,400,"تحقق من البريد والدور وكلمة المرور (12 حرفًا على الأقل)"); return;
        }
        if(name.empty()) name=email;
        Result q(db.get(),"INSERT INTO app_users(email,name,role,password_hash) VALUES($1,$2,$3,$4) RETURNING id,email,name,role",
                 {email,name,role,password_hash(password)});
        if(!q.good()) {
            if(PQresultErrorField(q.value,PG_DIAG_SQLSTATE) && std::string(PQresultErrorField(q.value,PG_DIAG_SQLSTATE))=="23505")
                json_error(res,409,"هذا البريد مسجل بالفعل");
            else json_error(res,500,"حدث خطأ غير متوقع في الخادم");
            return;
        }
        audit(db.get(),"USER_CREATED",actor_id(a),email,"Role: "+role,req.remote_addr);
        res.status=201;
        res.set_content(json{{"user",public_user(q.value)}}.dump(),"application/json; charset=utf-8");
    });

    server.Patch(R"(/api/users/([0-9]+))", [](const httplib::Request& req, httplib::Response& res) {
        Db db; if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        auto a=authenticate(db.get(),req); if(!require_auth(res,a,"admin:access")||!require_csrf(req,res,a)) return;
        json body; try { body=json::parse(req.body); } catch(...) { json_error(res,400,"تحقق من البيانات"); return; }
        std::string id=req.matches[1], role=json_string(body,"role"), active="";
        bool has_active=body.contains("isActive")&&body["isActive"].is_boolean();
        if(has_active) active=body["isActive"].get<bool>()?"true":"false";
        if(id==actor_id(a)&&active=="false") { json_error(res,400,"لا يمكنك تعطيل حسابك الحالي"); return; }
        if(!role.empty()&&!permissions.count(role)) { json_error(res,400,"الدور غير صالح"); return; }
        Result q(db.get(),"UPDATE app_users SET role=COALESCE(NULLIF($1,''),role), "
                          "is_active=CASE WHEN $2='' THEN is_active ELSE $2::boolean END, "
                          "updated_at=NOW() WHERE id=$3 RETURNING id,email,name,role",
                 {role,active,id});
        if(!q.good()) { json_error(res,500,"حدث خطأ غير متوقع في الخادم"); return; }
        if(PQntuples(q.value)==0) { json_error(res,404,"المستخدم غير موجود"); return; }
        if(active=="false") { Result del(db.get(),"DELETE FROM user_sessions WHERE user_id=$1",{id}); }
        std::string email=PQgetvalue(q.value,0,1), updated_role=PQgetvalue(q.value,0,3);
        audit(db.get(),"USER_UPDATED",actor_id(a),email,"Role: "+updated_role,req.remote_addr);
        res.set_content(json{{"user",public_user(q.value)}}.dump(),"application/json; charset=utf-8");
    });

    server.Post(R"(/api/users/([0-9]+)/reset-password)", [](const httplib::Request& req, httplib::Response& res) {
        Db db; if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        auto a=authenticate(db.get(),req); if(!require_auth(res,a,"admin:access")||!require_csrf(req,res,a)) return;
        json body; try { body=json::parse(req.body); } catch(...) { json_error(res,400,"تحقق من البيانات"); return; }
        std::string password=json_string(body,"password"), id=req.matches[1];
        if(!valid_password(password)) { json_error(res,400,"كلمة المرور يجب أن تكون 12 حرفًا على الأقل"); return; }
        Result q(db.get(),"UPDATE app_users SET password_hash=$1,updated_at=NOW() WHERE id=$2 RETURNING email",
                 {password_hash(password),id});
        if(!q.good()) { json_error(res,500,"حدث خطأ غير متوقع في الخادم"); return; }
        if(PQntuples(q.value)==0) { json_error(res,404,"المستخدم غير موجود"); return; }
        Result del(db.get(),"DELETE FROM user_sessions WHERE user_id=$1",{id});
        audit(db.get(),"PASSWORD_RESET",actor_id(a),PQgetvalue(q.value,0,0),"Reset by administrator",req.remote_addr);
        res.status=204;
    });

    server.Get("/api/security-audit", [](const httplib::Request& req, httplib::Response& res) {
        Db db; if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        auto a=authenticate(db.get(),req); if(!require_auth(res,a,"admin:access")) return;
        Result q(db.get(),"SELECT s.id,s.action,s.actor_user_id,s.target_email,s.detail,s.ip_address,s.created_at,u.email "
                          "FROM security_audit s LEFT JOIN app_users u ON u.id=s.actor_user_id "
                          "ORDER BY s.created_at DESC LIMIT 100");
        if(!q.good()) { json_error(res,500,"حدث خطأ غير متوقع في الخادم"); return; }
        json events=json::array();
        for(int i=0;i<PQntuples(q.value);++i) {
            events.push_back({
                {"id",std::stoll(PQgetvalue(q.value,i,0))},
                {"action",PQgetvalue(q.value,i,1)},
                {"actor_user_id",PQgetisnull(q.value,i,2)?json(nullptr):json(std::stoll(PQgetvalue(q.value,i,2)))},
                {"target_email",PQgetisnull(q.value,i,3)?json(nullptr):json(PQgetvalue(q.value,i,3))},
                {"detail",PQgetisnull(q.value,i,4)?json(nullptr):json(PQgetvalue(q.value,i,4))},
                {"ip_address",PQgetisnull(q.value,i,5)?json(nullptr):json(PQgetvalue(q.value,i,5))},
                {"created_at",PQgetvalue(q.value,i,6)},
                {"actor_email",PQgetisnull(q.value,i,7)?json(nullptr):json(PQgetvalue(q.value,i,7))}
            });
        }
        res.set_content(json{{"events",events}}.dump(),"application/json; charset=utf-8");
    });

    server.Get("/api/state", [](const httplib::Request& req, httplib::Response& res) {
        Db db; if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        auto a=authenticate(db.get(),req); if(!require_auth(res,a,"state:read")) return;
        Result q(db.get(),"SELECT module,payload FROM app_records ORDER BY updated_at DESC");
        if(!q.good()) { json_error(res,500,"حدث خطأ غير متوقع في الخادم"); return; }
        json state={{"theme","light"}}; for(const auto& m:modules) state[m]=json::array();
        for(int i=0;i<PQntuples(q.value);++i) {
            std::string module=PQgetvalue(q.value,i,0);
            if(!state.contains(module)) state[module]=json::array();
            try { state[module].push_back(json::parse(PQgetvalue(q.value,i,1))); } catch(...) {}
        }
        res.set_content(json{{"hasData",PQntuples(q.value)>0},{"state",state}}.dump(),"application/json; charset=utf-8");
    });

    server.Post("/api/state", [](const httplib::Request& req, httplib::Response& res) {
        Db db; if(!db.ok()) { json_error(res,503,"Database unavailable"); return; }
        auto a=authenticate(db.get(),req); if(!require_auth(res,a,"state:write")||!require_csrf(req,res,a)) return;
        json input; try { input=json::parse(req.body); } catch(...) { json_error(res,400,"Invalid JSON"); return; }
        Result begin(db.get(),"BEGIN"); if(!begin.good()) { json_error(res,500,"تعذر حفظ البيانات"); return; }
        bool ok=true;
        for(const auto& module:modules) {
            if(!input.contains(module)||!input[module].is_array()) continue;
            Result del(db.get(),"DELETE FROM app_records WHERE module=$1",{module});
            if(!del.good()) { ok=false; break; }
            for(const auto& record:input[module]) {
                std::string id;
                if(record.is_object() && record.contains("id") && !record["id"].is_null()) {
                    const auto& raw_id = record["id"];
                    if(raw_id.is_string()) id = raw_id.get<std::string>();
                    else if(raw_id.is_number_integer() || raw_id.is_number_unsigned()) id = raw_id.dump();
                }
                if(id.empty() || id=="0") id=module+"-"+random_token();
                Result ins(db.get(),"INSERT INTO app_records(module,record_id,payload) VALUES($1,$2,$3::jsonb)",
                           {module,id,record.dump()});
                if(!ins.good()) { ok=false; break; }
            }
            if(!ok) break;
        }
        if(ok) { Result commit(db.get(),"COMMIT"); ok=commit.good(); }
        if(!ok) { Result rollback(db.get(),"ROLLBACK"); json_error(res,500,"تعذر حفظ البيانات"); return; }
        audit(db.get(),"STATE_SAVED",actor_id(a),a.user["email"],"Operational records updated",req.remote_addr);
        auto now=std::time(nullptr); std::tm tm{}; gmtime_r(&now,&tm);
        char timestamp[32]; std::strftime(timestamp,sizeof(timestamp),"%Y-%m-%dT%H:%M:%SZ",&tm);
        res.set_content(json{{"ok",true},{"savedAt",timestamp}}.dump(),"application/json; charset=utf-8");
    });

    const char* frontend_env = std::getenv("FRONTEND_DIR");
    const std::string frontend_dir = (frontend_env && *frontend_env) ? frontend_env : "frontend";
    if (!server.set_mount_point("/", frontend_dir)) {
        std::cerr << "Warning: frontend directory not mounted: " << frontend_dir << std::endl;
    }

    std::cout << "Waves Knowledge Hub C++ API listening on 0.0.0.0:" << port_value() << std::endl;
    if(!server.listen("0.0.0.0",port_value())) { std::cerr<<"Could not start HTTP server"<<std::endl; return 1; }
    return 0;
}
