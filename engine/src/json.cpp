#include "sentinel/json.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>

namespace sentinel {

static const Json kNull;

bool Json::asBool() const {
    if (type_ != Type::Bool) throw JsonError("expected boolean");
    return bool_;
}
double Json::asNumber() const {
    if (type_ != Type::Number) throw JsonError("expected number");
    return num_;
}
const std::string& Json::asString() const {
    if (type_ != Type::String) throw JsonError("expected string");
    return str_;
}

void Json::push(Json v) {
    if (type_ == Type::Null) type_ = Type::Array;
    if (type_ != Type::Array) throw JsonError("push on non-array");
    arr_.push_back(std::move(v));
}
std::size_t Json::size() const {
    if (type_ == Type::Array) return arr_.size();
    if (type_ == Type::Object) return obj_.size();
    return 0;
}
const Json& Json::at(std::size_t i) const {
    if (type_ != Type::Array || i >= arr_.size()) throw JsonError("array index out of range");
    return arr_[i];
}
Json& Json::operator[](const std::string& key) {
    if (type_ == Type::Null) type_ = Type::Object;
    if (type_ != Type::Object) throw JsonError("key access on non-object");
    return obj_[key];
}
bool Json::has(const std::string& key) const {
    return type_ == Type::Object && obj_.count(key) > 0;
}
const Json& Json::get(const std::string& key) const {
    if (type_ != Type::Object) return kNull;
    auto it = obj_.find(key);
    return it == obj_.end() ? kNull : it->second;
}
std::string Json::str(const std::string& key, const std::string& def) const {
    const Json& v = get(key);
    if (v.isString()) return v.str_;
    if (v.isNumber()) {
        char buf[64];
        std::snprintf(buf, sizeof buf, "%g", v.num_);
        return buf;
    }
    return def;
}
double Json::num(const std::string& key, double def) const {
    const Json& v = get(key);
    if (v.isNumber()) return v.num_;
    if (v.isString()) {
        char* end = nullptr;
        double d = std::strtod(v.str_.c_str(), &end);
        if (end && *end == '\0' && !v.str_.empty()) return d;
    }
    return def;
}
int Json::integer(const std::string& key, int def) const {
    return static_cast<int>(num(key, def));
}
bool Json::boolean(const std::string& key, bool def) const {
    const Json& v = get(key);
    return v.isBool() ? v.bool_ : def;
}

// ---------------------------------------------------------------- serializer
static void escapeString(const std::string& s, std::string& out) {
    out += '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    out += '"';
}

void Json::dumpTo(std::string& out) const {
    switch (type_) {
        case Type::Null: out += "null"; break;
        case Type::Bool: out += bool_ ? "true" : "false"; break;
        case Type::Number: {
            if (!std::isfinite(num_)) { out += "null"; break; }
            double r = std::round(num_);
            char buf[64];
            if (std::fabs(num_ - r) < 1e-9 && std::fabs(num_) < 9e15)
                std::snprintf(buf, sizeof buf, "%lld", static_cast<long long>(r));
            else
                std::snprintf(buf, sizeof buf, "%.6g", num_);
            out += buf;
            break;
        }
        case Type::String: escapeString(str_, out); break;
        case Type::Array: {
            out += '[';
            for (std::size_t i = 0; i < arr_.size(); ++i) {
                if (i) out += ',';
                arr_[i].dumpTo(out);
            }
            out += ']';
            break;
        }
        case Type::Object: {
            out += '{';
            bool first = true;
            for (const auto& kv : obj_) {
                if (!first) out += ',';
                first = false;
                escapeString(kv.first, out);
                out += ':';
                kv.second.dumpTo(out);
            }
            out += '}';
            break;
        }
    }
}

std::string Json::dump() const {
    std::string out;
    dumpTo(out);
    return out;
}

// -------------------------------------------------------------------- parser
namespace {
class Parser {
public:
    explicit Parser(const std::string& s) : s_(s) {}

    Json parseDocument() {
        Json v = value();
        ws();
        if (p_ != s_.size()) fail("trailing characters");
        return v;
    }

private:
    [[noreturn]] void fail(const char* msg) {
        throw JsonError(std::string("JSON parse error at ") + std::to_string(p_) + ": " + msg);
    }
    void ws() {
        while (p_ < s_.size() && (s_[p_] == ' ' || s_[p_] == '\t' || s_[p_] == '\n' || s_[p_] == '\r')) ++p_;
    }
    bool match(const char* lit) {
        std::size_t n = 0;
        while (lit[n]) ++n;
        if (s_.compare(p_, n, lit) == 0) { p_ += n; return true; }
        return false;
    }
    Json value() {
        ws();
        if (p_ >= s_.size()) fail("unexpected end");
        char c = s_[p_];
        if (c == '{') return object();
        if (c == '[') return array();
        if (c == '"') return Json(string());
        if (match("true")) return Json(true);
        if (match("false")) return Json(false);
        if (match("null")) return Json();
        if (c == '-' || (c >= '0' && c <= '9')) return number();
        fail("unexpected character");
    }
    Json number() {
        std::size_t start = p_;
        if (s_[p_] == '-') ++p_;
        while (p_ < s_.size() && ((s_[p_] >= '0' && s_[p_] <= '9') || s_[p_] == '.' || s_[p_] == 'e' ||
                                  s_[p_] == 'E' || s_[p_] == '+' || s_[p_] == '-'))
            ++p_;
        return Json(std::strtod(s_.substr(start, p_ - start).c_str(), nullptr));
    }
    static void appendUtf8(std::string& out, unsigned cp) {
        if (cp < 0x80) out += static_cast<char>(cp);
        else if (cp < 0x800) { out += static_cast<char>(0xC0 | (cp >> 6)); out += static_cast<char>(0x80 | (cp & 0x3F)); }
        else { out += static_cast<char>(0xE0 | (cp >> 12)); out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F)); out += static_cast<char>(0x80 | (cp & 0x3F)); }
    }
    std::string string() {
        ++p_; // opening quote
        std::string out;
        while (true) {
            if (p_ >= s_.size()) fail("unterminated string");
            char c = s_[p_++];
            if (c == '"') break;
            if (c == '\\') {
                if (p_ >= s_.size()) fail("bad escape");
                char e = s_[p_++];
                switch (e) {
                    case '"': out += '"'; break;
                    case '\\': out += '\\'; break;
                    case '/': out += '/'; break;
                    case 'b': out += '\b'; break;
                    case 'f': out += '\f'; break;
                    case 'n': out += '\n'; break;
                    case 'r': out += '\r'; break;
                    case 't': out += '\t'; break;
                    case 'u': {
                        if (p_ + 4 > s_.size()) fail("bad unicode escape");
                        unsigned cp = static_cast<unsigned>(std::strtoul(s_.substr(p_, 4).c_str(), nullptr, 16));
                        p_ += 4;
                        appendUtf8(out, cp);
                        break;
                    }
                    default: fail("bad escape");
                }
            } else {
                out += c;
            }
        }
        return out;
    }
    Json array() {
        ++p_;
        Json a = Json::array();
        ws();
        if (p_ < s_.size() && s_[p_] == ']') { ++p_; return a; }
        while (true) {
            a.push(value());
            ws();
            if (p_ >= s_.size()) fail("unterminated array");
            if (s_[p_] == ',') { ++p_; continue; }
            if (s_[p_] == ']') { ++p_; break; }
            fail("expected , or ]");
        }
        return a;
    }
    Json object() {
        ++p_;
        Json o = Json::object();
        ws();
        if (p_ < s_.size() && s_[p_] == '}') { ++p_; return o; }
        while (true) {
            ws();
            if (p_ >= s_.size() || s_[p_] != '"') fail("expected key");
            std::string key = string();
            ws();
            if (p_ >= s_.size() || s_[p_] != ':') fail("expected :");
            ++p_;
            o[key] = value();
            ws();
            if (p_ >= s_.size()) fail("unterminated object");
            if (s_[p_] == ',') { ++p_; continue; }
            if (s_[p_] == '}') { ++p_; break; }
            fail("expected , or }");
        }
        return o;
    }

    const std::string& s_;
    std::size_t p_ = 0;
};
} // namespace

Json Json::parse(const std::string& text) {
    Parser p(text);
    return p.parseDocument();
}

} // namespace sentinel
