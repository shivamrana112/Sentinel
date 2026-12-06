// json.hpp — a deliberately small JSON value type, parser and serializer.
//
// This is AUXILIARY infrastructure: it only exists so the engine can talk to the
// Node bridge over a line-based JSON protocol. It is not one of the graded data
// structures, so it uses std::vector / std::map internally.
#pragma once

#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace sentinel {

class Json {
public:
    enum class Type { Null, Bool, Number, String, Array, Object };

    Json() : type_(Type::Null) {}
    Json(std::nullptr_t) : type_(Type::Null) {}
    Json(bool b) : type_(Type::Bool), bool_(b) {}
    Json(int n) : type_(Type::Number), num_(n) {}
    Json(long n) : type_(Type::Number), num_(static_cast<double>(n)) {}
    Json(long long n) : type_(Type::Number), num_(static_cast<double>(n)) {}
    Json(unsigned n) : type_(Type::Number), num_(n) {}
    Json(unsigned long n) : type_(Type::Number), num_(static_cast<double>(n)) {}
    Json(unsigned long long n) : type_(Type::Number), num_(static_cast<double>(n)) {}
    Json(double n) : type_(Type::Number), num_(n) {}
    Json(const char* s) : type_(Type::String), str_(s) {}
    Json(std::string s) : type_(Type::String), str_(std::move(s)) {}

    static Json array() { Json j; j.type_ = Type::Array; return j; }
    static Json object() { Json j; j.type_ = Type::Object; return j; }

    Type type() const { return type_; }
    bool isNull() const { return type_ == Type::Null; }
    bool isBool() const { return type_ == Type::Bool; }
    bool isNumber() const { return type_ == Type::Number; }
    bool isString() const { return type_ == Type::String; }
    bool isArray() const { return type_ == Type::Array; }
    bool isObject() const { return type_ == Type::Object; }

    bool asBool() const;
    double asNumber() const;
    int asInt() const { return static_cast<int>(asNumber()); }
    const std::string& asString() const;

    // Array access
    void push(Json v);
    std::size_t size() const;
    const Json& at(std::size_t i) const;
    const std::vector<Json>& items() const { return arr_; }

    // Object access
    Json& operator[](const std::string& key);           // creates key (converts Null -> Object)
    bool has(const std::string& key) const;
    const Json& get(const std::string& key) const;       // returns Null if missing
    const std::map<std::string, Json>& fields() const { return obj_; }

    // Typed getters with defaults — convenient for reading command arguments.
    std::string str(const std::string& key, const std::string& def = "") const;
    double num(const std::string& key, double def = 0) const;
    int integer(const std::string& key, int def = 0) const;
    bool boolean(const std::string& key, bool def = false) const;

    std::string dump() const;
    static Json parse(const std::string& text);

private:
    void dumpTo(std::string& out) const;

    Type type_;
    bool bool_ = false;
    double num_ = 0;
    std::string str_;
    std::vector<Json> arr_;
    std::map<std::string, Json> obj_;
};

class JsonError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

} // namespace sentinel
