#include "json_utils.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <sstream>

namespace sls {

namespace {

bool decodeNextUtf8CodePoint(const std::string& s, size_t& pos, uint32_t& cpOut) {
    if (pos >= s.size()) return false;
    const unsigned char b0 = static_cast<unsigned char>(s[pos]);
    if (b0 < 0x80) {
        cpOut = b0;
        pos += 1;
        return true;
    }
    if ((b0 & 0xE0) == 0xC0) {
        if (pos + 1 >= s.size()) return false;
        const unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
        if ((b1 & 0xC0) != 0x80) return false;
        uint32_t cp = ((b0 & 0x1Fu) << 6) | (b1 & 0x3Fu);
        if (cp < 0x80u) return false; // overlong
        cpOut = cp;
        pos += 2;
        return true;
    }
    if ((b0 & 0xF0) == 0xE0) {
        if (pos + 2 >= s.size()) return false;
        const unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
        const unsigned char b2 = static_cast<unsigned char>(s[pos + 2]);
        if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80) return false;
        uint32_t cp = ((b0 & 0x0Fu) << 12) | ((b1 & 0x3Fu) << 6) | (b2 & 0x3Fu);
        if (cp < 0x800u) return false; // overlong
        if (cp >= 0xD800u && cp <= 0xDFFFu) return false; // UTF-16 surrogate invalid in UTF-8
        cpOut = cp;
        pos += 3;
        return true;
    }
    if ((b0 & 0xF8) == 0xF0) {
        if (pos + 3 >= s.size()) return false;
        const unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
        const unsigned char b2 = static_cast<unsigned char>(s[pos + 2]);
        const unsigned char b3 = static_cast<unsigned char>(s[pos + 3]);
        if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) return false;
        uint32_t cp = ((b0 & 0x07u) << 18) | ((b1 & 0x3Fu) << 12) | ((b2 & 0x3Fu) << 6) | (b3 & 0x3Fu);
        if (cp < 0x10000u || cp > 0x10FFFFu) return false;
        cpOut = cp;
        pos += 4;
        return true;
    }
    return false;
}

void appendUtf8CodePoint(std::string& out, uint32_t cp) {
    if (cp < 0x80u) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

std::vector<uint16_t> toUtf16Units(const std::string& s) {
    std::vector<uint16_t> units;
    units.reserve(s.size());
    size_t pos = 0;
    while (pos < s.size()) {
        uint32_t cp = 0;
        if (!decodeNextUtf8CodePoint(s, pos, cp)) {
            units.push_back(static_cast<unsigned char>(s[pos]));
            pos += 1;
            continue;
        }
        if (cp <= 0xFFFFu) {
            units.push_back(static_cast<uint16_t>(cp));
        } else {
            uint32_t v = cp - 0x10000u;
            units.push_back(static_cast<uint16_t>(0xD800u + (v >> 10)));
            units.push_back(static_cast<uint16_t>(0xDC00u + (v & 0x3FFu)));
        }
    }
    return units;
}

class StrictJsonParser {
public:
    StrictJsonParser(const std::string& input, const JsonParseOptions& opts)
        : input_(input), opts_(opts) {}

    JsonParseResult parse() {
        JsonParseResult res;
        if (input_.size() > opts_.maxBytes) {
            res.error = "JSON input exceeds max allowed byte length";
            return res;
        }
        if (!isValidUtf8(input_)) {
            res.error = "JSON input contains invalid UTF-8 byte sequence";
            return res;
        }

        skipWs();
        if (pos_ >= input_.size()) {
            res.error = "Empty JSON input";
            return res;
        }

        JsonValue root;
        if (!parseValue(root, 0, res.error)) {
            return res;
        }

        skipWs();
        if (pos_ != input_.size()) {
            res.error = "Unexpected trailing characters after JSON root value";
            return res;
        }

        res.ok = true;
        res.value = std::move(root);
        return res;
    }

private:
    const std::string& input_;
    JsonParseOptions opts_;
    size_t pos_ = 0;

    void skipWs() {
        while (pos_ < input_.size()) {
            char c = input_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                pos_++;
            } else {
                break;
            }
        }
    }

    bool parseValue(JsonValue& out, size_t depth, std::string& err) {
        if (depth > opts_.maxDepth) {
            err = "JSON nesting depth exceeds limit";
            return false;
        }
        skipWs();
        if (pos_ >= input_.size()) {
            err = "Unexpected end of JSON input";
            return false;
        }
        char c = input_[pos_];
        switch (c) {
            case 'n': return parseNull(out, err);
            case 't': return parseTrue(out, err);
            case 'f': return parseFalse(out, err);
            case '"': {
                std::string s;
                if (!parseString(s, err)) return false;
                out = JsonValue::makeString(std::move(s));
                return true;
            }
            case '[': return parseArray(out, depth + 1, err);
            case '{': return parseObject(out, depth + 1, err);
            default:
                if (c == '-' || (c >= '0' && c <= '9')) {
                    return parseNumber(out, err);
                }
                err = "Unexpected token in JSON";
                return false;
        }
    }

    bool parseNull(JsonValue& out, std::string& err) {
        if (input_.compare(pos_, 4, "null") != 0) {
            err = "Invalid literal (expected null)";
            return false;
        }
        pos_ += 4;
        out = JsonValue::makeNull();
        return true;
    }

    bool parseTrue(JsonValue& out, std::string& err) {
        if (input_.compare(pos_, 4, "true") != 0) {
            err = "Invalid literal (expected true)";
            return false;
        }
        pos_ += 4;
        out = JsonValue::makeBool(true);
        return true;
    }

    bool parseFalse(JsonValue& out, std::string& err) {
        if (input_.compare(pos_, 5, "false") != 0) {
            err = "Invalid literal (expected false)";
            return false;
        }
        pos_ += 5;
        out = JsonValue::makeBool(false);
        return true;
    }

    bool parseHex4(uint32_t& out, std::string& err) {
        if (pos_ + 4 > input_.size()) {
            err = "Truncated \\uXXXX escape sequence";
            return false;
        }
        uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = input_[pos_++];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val |= static_cast<uint32_t>(c - 'A' + 10);
            else {
                err = "Invalid hex digit in \\uXXXX escape";
                return false;
            }
        }
        out = val;
        return true;
    }

    bool parseString(std::string& out, std::string& err) {
        if (pos_ >= input_.size() || input_[pos_] != '"') {
            err = "Expected '\"' to start JSON string";
            return false;
        }
        pos_++;
        out.clear();

        while (pos_ < input_.size()) {
            unsigned char ch = static_cast<unsigned char>(input_[pos_]);
            if (ch == '"') {
                pos_++;
                return true;
            }
            if (ch < 0x20) {
                err = "Unescaped control character in JSON string";
                return false;
            }
            if (ch == '\\') {
                pos_++;
                if (pos_ >= input_.size()) {
                    err = "Unterminated escape sequence in JSON string";
                    return false;
                }
                char esc = input_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t u1 = 0;
                        if (!parseHex4(u1, err)) return false;
                        if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                            if (pos_ + 2 > input_.size() || input_[pos_] != '\\' || input_[pos_ + 1] != 'u') {
                                err = "Lone high UTF-16 surrogate in JSON string";
                                return false;
                            }
                            pos_ += 2;
                            uint32_t u2 = 0;
                            if (!parseHex4(u2, err)) return false;
                            if (u2 < 0xDC00u || u2 > 0xDFFFu) {
                                err = "Invalid low UTF-16 surrogate pair in JSON string";
                                return false;
                            }
                            uint32_t cp = 0x10000u + (((u1 - 0xD800u) << 10) | (u2 - 0xDC00u));
                            appendUtf8CodePoint(out, cp);
                        } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                            err = "Unexpected lone low UTF-16 surrogate in JSON string";
                            return false;
                        } else {
                            appendUtf8CodePoint(out, u1);
                        }
                        break;
                    }
                    default:
                        err = "Invalid escape sequence in JSON string";
                        return false;
                }
            } else {
                out.push_back(static_cast<char>(ch));
                pos_++;
            }
        }
        err = "Unterminated JSON string";
        return false;
    }

    bool parseNumber(JsonValue& out, std::string& err) {
        const size_t start = pos_;
        bool negative = false;
        if (input_[pos_] == '-') {
            negative = true;
            pos_++;
            if (pos_ >= input_.size()) {
                err = "Invalid JSON number after '-'";
                return false;
            }
        }

        if (input_[pos_] == '0') {
            pos_++;
            if (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                err = "Leading zeros are not permitted in JSON numbers";
                return false;
            }
        } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                pos_++;
            }
        } else {
            err = "Expected digit in JSON number";
            return false;
        }

        bool isFloat = false;
        if (pos_ < input_.size() && input_[pos_] == '.') {
            isFloat = true;
            pos_++;
            if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
                err = "Expected digit after decimal point in JSON number";
                return false;
            }
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                pos_++;
            }
        }

        if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
            isFloat = true;
            pos_++;
            if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) {
                pos_++;
            }
            if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
                err = "Expected digit in JSON number exponent";
                return false;
            }
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                pos_++;
            }
        }

        const std::string token = input_.substr(start, pos_ - start);
        if (!isFloat && !(negative && token == "-0")) {
            int64_t ival = 0;
            const auto fc = std::from_chars(token.data(), token.data() + token.size(), ival);
            if (fc.ec == std::errc() && fc.ptr == token.data() + token.size()) {
                out = JsonValue::makeInt(ival);
                return true;
            }
        }

        double dval = 0.0;
        const auto fc = std::from_chars(token.data(), token.data() + token.size(), dval);
        if (fc.ec != std::errc() || fc.ptr != token.data() + token.size() || !std::isfinite(dval)) {
            err = "Out-of-range or non-finite JSON number";
            return false;
        }
        if (dval == 0.0) {
            // RFC 8785 normalizes -0 to 0
            out = JsonValue::makeInt(0);
            return true;
        }
        out = JsonValue::makeDouble(dval);
        return true;
    }

    bool parseArray(JsonValue& out, size_t depth, std::string& err) {
        if (depth > opts_.maxDepth) {
            err = "JSON nesting depth exceeds limit";
            return false;
        }
        pos_++; // skip '['
        std::vector<JsonValue> arr;
        skipWs();
        if (pos_ < input_.size() && input_[pos_] == ']') {
            pos_++;
            out = JsonValue::makeArray(std::move(arr));
            return true;
        }
        while (true) {
            JsonValue elem;
            if (!parseValue(elem, depth, err)) return false;
            arr.push_back(std::move(elem));
            skipWs();
            if (pos_ >= input_.size()) {
                err = "Unterminated JSON array";
                return false;
            }
            if (input_[pos_] == ']') {
                pos_++;
                out = JsonValue::makeArray(std::move(arr));
                return true;
            }
            if (input_[pos_] != ',') {
                err = "Expected ',' or ']' in JSON array";
                return false;
            }
            pos_++;
        }
    }

    bool parseObject(JsonValue& out, size_t depth, std::string& err) {
        if (depth > opts_.maxDepth) {
            err = "JSON nesting depth exceeds limit";
            return false;
        }
        pos_++; // skip '{'
        std::map<std::string, JsonValue> obj;
        skipWs();
        if (pos_ < input_.size() && input_[pos_] == '}') {
            pos_++;
            out = JsonValue::makeObject(std::move(obj));
            return true;
        }
        while (true) {
            skipWs();
            if (pos_ >= input_.size() || input_[pos_] != '"') {
                err = "Expected string key in JSON object";
                return false;
            }
            std::string key;
            if (!parseString(key, err)) return false;
            skipWs();
            if (pos_ >= input_.size() || input_[pos_] != ':') {
                err = "Expected ':' after JSON object key";
                return false;
            }
            pos_++;
            JsonValue val;
            if (!parseValue(val, depth, err)) return false;
            if (opts_.rejectDuplicateKeys && obj.find(key) != obj.end()) {
                err = "Duplicate key in JSON object: " + key;
                return false;
            }
            obj[std::move(key)] = std::move(val);
            skipWs();
            if (pos_ >= input_.size()) {
                err = "Unterminated JSON object";
                return false;
            }
            if (input_[pos_] == '}') {
                pos_++;
                out = JsonValue::makeObject(std::move(obj));
                return true;
            }
            if (input_[pos_] != ',') {
                err = "Expected ',' or '}' in JSON object";
                return false;
            }
            pos_++;
        }
    }
};

// ES6 Number::toString / RFC 8785 section 3.2.2.3 formatter using shortest round-trip Ryu digits
std::string formatEs6Double(double d) {
    if (d == 0.0) return "0";

    bool negative = std::signbit(d);
    double absVal = std::fabs(d);

    // Exact safe integers fit cleanly without decimal point
    constexpr double kMaxSafeInt = 9007199254740991.0; // 2^53 - 1
    if (absVal <= kMaxSafeInt && std::floor(absVal) == absVal) {
        int64_t iv = static_cast<int64_t>(d);
        return std::to_string(iv);
    }

    // Obtain shortest round-trip scientific digits via C++17 std::to_chars (Ryu)
    char buf[64];
    auto tc = std::to_chars(buf, buf + sizeof(buf), absVal, std::chars_format::scientific);
    std::string sci(buf, tc.ptr);

    // Parse mantissa digits and exponent from sci (e.g., "1.234e+05" or "5e-07")
    size_t ePos = sci.find('e');
    std::string mantissa = sci.substr(0, ePos);
    int exp = std::stoi(sci.substr(ePos + 1));

    // Remove '.' to get pure significant digits string
    std::string digits;
    digits.reserve(mantissa.size());
    for (char c : mantissa) {
        if (c != '.') digits.push_back(c);
    }
    // Strip trailing zeros from digits
    while (digits.size() > 1 && digits.back() == '0') {
        digits.pop_back();
    }

    const int k = static_cast<int>(digits.size());
    const int n = exp + 1; // ES6 notation: value = 0.<digits> * 10^n

    std::string out;
    if (negative) out.push_back('-');

    if (k <= n && n <= 21) {
        out += digits;
        out.append(static_cast<size_t>(n - k), '0');
    } else if (0 < n && n <= 21) {
        out += digits.substr(0, static_cast<size_t>(n));
        out.push_back('.');
        out += digits.substr(static_cast<size_t>(n));
    } else if (-6 < n && n <= 0) {
        out += "0.";
        out.append(static_cast<size_t>(-n), '0');
        out += digits;
    } else {
        out.push_back(digits[0]);
        if (k > 1) {
            out.push_back('.');
            out += digits.substr(1);
        }
        out.push_back('e');
        int eVal = n - 1;
        if (eVal >= 0) {
            out.push_back('+');
            out += std::to_string(eVal);
        } else {
            out += std::to_string(eVal);
        }
    }
    return out;
}

bool appendEscapedJcsString(const std::string& s, std::string& out, std::string* errOut) {
    if (!isValidUtf8(s)) {
        if (errOut) *errOut = "RFC 8785 JCS rejects invalid UTF-8 string";
        return false;
    }
    out.push_back('"');
    for (unsigned char ch : s) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (ch < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(ch >> 4) & 0x0F]);
                    out.push_back(kHex[ch & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    out.push_back('"');
    return true;
}

bool serializeJcsInternal(const JsonValue& val, std::string& out, std::string* errOut) {
    switch (val.type) {
        case JsonValue::Type::Null:
            out += "null";
            return true;
        case JsonValue::Type::Bool:
            out += (val.boolVal ? "true" : "false");
            return true;
        case JsonValue::Type::Int: {
            constexpr int64_t kMaxSafeInt = 9007199254740991LL;
            if (val.intVal >= -kMaxSafeInt && val.intVal <= kMaxSafeInt) {
                out += std::to_string(val.intVal);
            } else {
                out += formatEs6Double(static_cast<double>(val.intVal));
            }
            return true;
        }
        case JsonValue::Type::Double:
            if (!std::isfinite(val.doubleVal)) {
                if (errOut) *errOut = "RFC 8785 JCS rejects non-finite number";
                return false;
            }
            out += formatEs6Double(val.doubleVal);
            return true;
        case JsonValue::Type::String:
            return appendEscapedJcsString(val.stringVal, out, errOut);
        case JsonValue::Type::Array: {
            out.push_back('[');
            for (size_t i = 0; i < val.arrayVal.size(); ++i) {
                if (i > 0) out.push_back(',');
                if (!serializeJcsInternal(val.arrayVal[i], out, errOut)) return false;
            }
            out.push_back(']');
            return true;
        }
        case JsonValue::Type::Object: {
            std::vector<const std::string*> keys;
            keys.reserve(val.objectVal.size());
            for (const auto& kv : val.objectVal) {
                keys.push_back(&kv.first);
            }
            std::sort(keys.begin(), keys.end(), [](const std::string* a, const std::string* b) {
                return compareUtf16CodeUnits(*a, *b) < 0;
            });
            out.push_back('{');
            for (size_t i = 0; i < keys.size(); ++i) {
                if (i > 0) out.push_back(',');
                if (!appendEscapedJcsString(*keys[i], out, errOut)) return false;
                out.push_back(':');
                const auto it = val.objectVal.find(*keys[i]);
                if (!serializeJcsInternal(it->second, out, errOut)) return false;
            }
            out.push_back('}');
            return true;
        }
    }
    return false;
}

} // namespace

JsonValue JsonValue::makeNull() {
    JsonValue v;
    v.type = Type::Null;
    return v;
}

JsonValue JsonValue::makeBool(bool b) {
    JsonValue v;
    v.type = Type::Bool;
    v.boolVal = b;
    return v;
}

JsonValue JsonValue::makeInt(int64_t n) {
    JsonValue v;
    v.type = Type::Int;
    v.intVal = n;
    return v;
}

JsonValue JsonValue::makeDouble(double d) {
    JsonValue v;
    v.type = Type::Double;
    v.doubleVal = d;
    return v;
}

JsonValue JsonValue::makeString(std::string s) {
    JsonValue v;
    v.type = Type::String;
    v.stringVal = std::move(s);
    return v;
}

JsonValue JsonValue::makeArray(std::vector<JsonValue> arr) {
    JsonValue v;
    v.type = Type::Array;
    v.arrayVal = std::move(arr);
    return v;
}

JsonValue JsonValue::makeObject(std::map<std::string, JsonValue> obj) {
    JsonValue v;
    v.type = Type::Object;
    v.objectVal = std::move(obj);
    return v;
}

std::optional<int64_t> JsonValue::asInt64() const noexcept {
    if (type == Type::Int) return intVal;
    if (type == Type::Double && std::isfinite(doubleVal)) {
        if (std::floor(doubleVal) == doubleVal &&
            doubleVal >= static_cast<double>(std::numeric_limits<int64_t>::min()) &&
            doubleVal <= 9007199254740991.0) {
            return static_cast<int64_t>(doubleVal);
        }
    }
    return std::nullopt;
}

std::optional<double> JsonValue::asDouble() const noexcept {
    if (type == Type::Double) return doubleVal;
    if (type == Type::Int) return static_cast<double>(intVal);
    return std::nullopt;
}

const JsonValue* JsonValue::get(const std::string& key) const noexcept {
    if (type != Type::Object) return nullptr;
    auto it = objectVal.find(key);
    if (it == objectVal.end()) return nullptr;
    return &it->second;
}

std::optional<std::string> JsonValue::getString(const std::string& key) const {
    const JsonValue* v = get(key);
    if (!v || !v->isString()) return std::nullopt;
    return v->stringVal;
}

std::optional<bool> JsonValue::getBool(const std::string& key) const {
    const JsonValue* v = get(key);
    if (!v || !v->isBool()) return std::nullopt;
    return v->boolVal;
}

std::optional<int64_t> JsonValue::getInt64(const std::string& key) const {
    const JsonValue* v = get(key);
    if (!v) return std::nullopt;
    return v->asInt64();
}

std::optional<double> JsonValue::getDouble(const std::string& key) const {
    const JsonValue* v = get(key);
    if (!v) return std::nullopt;
    return v->asDouble();
}

void JsonValue::set(const std::string& key, JsonValue val) {
    if (type != Type::Object) {
        type = Type::Object;
        objectVal.clear();
    }
    objectVal[key] = std::move(val);
}

bool isValidUtf8(const std::string& s) {
    size_t pos = 0;
    while (pos < s.size()) {
        uint32_t cp = 0;
        if (!decodeNextUtf8CodePoint(s, pos, cp)) return false;
    }
    return true;
}

int compareUtf16CodeUnits(const std::string& a, const std::string& b) {
    const auto ua = toUtf16Units(a);
    const auto ub = toUtf16Units(b);
    const size_t n = std::min(ua.size(), ub.size());
    for (size_t i = 0; i < n; ++i) {
        if (ua[i] < ub[i]) return -1;
        if (ua[i] > ub[i]) return 1;
    }
    if (ua.size() < ub.size()) return -1;
    if (ua.size() > ub.size()) return 1;
    return 0;
}

JsonParseResult parseJsonStrict(const std::string& input, const JsonParseOptions& opts) {
    StrictJsonParser parser(input, opts);
    return parser.parse();
}

std::optional<std::string> serializeCanonicalJson(const JsonValue& value, std::string* errorOut) {
    std::string out;
    if (!serializeJcsInternal(value, out, errorOut)) {
        return std::nullopt;
    }
    return out;
}

std::string stringifyJson(const JsonValue& value) {
    auto res = serializeCanonicalJson(value);
    return res.value_or("{}");
}

} // namespace sls
