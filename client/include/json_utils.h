#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace sls {

struct JsonValue {
    enum class Type {
        Null,
        Bool,
        Int,
        Double,
        String,
        Array,
        Object
    };

    Type type = Type::Null;
    bool boolVal = false;
    int64_t intVal = 0;
    double doubleVal = 0.0;
    std::string stringVal;
    std::vector<JsonValue> arrayVal;
    std::map<std::string, JsonValue> objectVal;

    static JsonValue makeNull();
    static JsonValue makeBool(bool v);
    static JsonValue makeInt(int64_t v);
    static JsonValue makeDouble(double v);
    static JsonValue makeString(std::string v);
    static JsonValue makeArray(std::vector<JsonValue> v = {});
    static JsonValue makeObject(std::map<std::string, JsonValue> v = {});

    bool isNull() const noexcept { return type == Type::Null; }
    bool isBool() const noexcept { return type == Type::Bool; }
    bool isInt() const noexcept { return type == Type::Int; }
    bool isDouble() const noexcept { return type == Type::Double; }
    bool isNumber() const noexcept { return type == Type::Int || type == Type::Double; }
    bool isString() const noexcept { return type == Type::String; }
    bool isArray() const noexcept { return type == Type::Array; }
    bool isObject() const noexcept { return type == Type::Object; }

    std::optional<int64_t> asInt64() const noexcept;
    std::optional<double> asDouble() const noexcept;

    const JsonValue* get(const std::string& key) const noexcept;
    std::optional<std::string> getString(const std::string& key) const;
    std::optional<bool> getBool(const std::string& key) const;
    std::optional<int64_t> getInt64(const std::string& key) const;
    std::optional<double> getDouble(const std::string& key) const;

    void set(const std::string& key, JsonValue val);
};

struct JsonParseOptions {
    size_t maxBytes = 524288; // 512 KiB
    size_t maxDepth = 64;
    bool rejectDuplicateKeys = true;
};

struct JsonParseResult {
    bool ok = false;
    JsonValue value;
    std::string error;
};

// Strict bounded RFC 8259 JSON parser (validates UTF-8, surrogate pairs, nesting depth, max bytes)
JsonParseResult parseJsonStrict(const std::string& input, const JsonParseOptions& opts = {});

// RFC 8785 JSON Canonicalization Scheme (JCS) serializer:
// - UTF-16 code-unit key ordering
// - -0 -> 0, ES6 shortest round-trip number formatting
// - Minimal string escaping (never escapes '/' or valid non-ASCII UTF-8)
std::optional<std::string> serializeCanonicalJson(const JsonValue& value, std::string* errorOut = nullptr);

// Convenience alias (always emits RFC 8785 canonical JSON)
std::string stringifyJson(const JsonValue& value);

// Compares two UTF-8 strings by UTF-16 code units per RFC 8785 section 3.2.3
int compareUtf16CodeUnits(const std::string& a, const std::string& b);

// Validates that a byte sequence is well-formed UTF-8 (no overlongs, surrogates, > U+10FFFF)
bool isValidUtf8(const std::string& s);

} // namespace sls
