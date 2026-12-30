#include "json.hpp"

#include <cctype>
#include <cstdio>
#include <cstdlib>

namespace js {

const Value* Value::find(std::string_view key) const {
    if (type != Type::Obj) return nullptr;
    for (const auto& [k, v] : obj) {
        if (k.size() != key.size()) continue;
        bool same = true;
        for (size_t i = 0; i < k.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(k[i])) !=
                std::tolower(static_cast<unsigned char>(key[i]))) { same = false; break; }
        }
        if (same) return &v;
    }
    return nullptr;
}

namespace {

struct Parser {
    std::string_view s;
    size_t i = 0;
    int depth = 0;

    void ws() {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) ++i;
    }

    bool lit(std::string_view t) {
        if (s.compare(i, t.size(), t) != 0) return false;
        i += t.size();
        return true;
    }

    bool str(std::string& out) {
        if (i >= s.size() || s[i] != '"') return false;
        ++i;
        while (i < s.size()) {
            const char c = s[i++];
            if (c == '"') return true;
            if (c != '\\') { out.push_back(c); continue; }
            if (i >= s.size()) return false;
            const char e = s[i++];
            switch (e) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                if (i + 4 > s.size()) return false;
                unsigned cp = 0;
                for (int k = 0; k < 4; ++k) {
                    const char h = s[i + k];
                    unsigned d;
                    if (h >= '0' && h <= '9') d = static_cast<unsigned>(h - '0');
                    else if (h >= 'a' && h <= 'f') d = static_cast<unsigned>(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') d = static_cast<unsigned>(h - 'A' + 10);
                    else return false;
                    cp = cp * 16 + d;
                }
                i += 4;
                if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 <= s.size() && s[i] == '\\' && s[i + 1] == 'u') {
                    unsigned lo = 0;
                    bool good = true;
                    for (int k = 0; k < 4; ++k) {
                        const char h = s[i + 2 + k];
                        unsigned d;
                        if (h >= '0' && h <= '9') d = static_cast<unsigned>(h - '0');
                        else if (h >= 'a' && h <= 'f') d = static_cast<unsigned>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') d = static_cast<unsigned>(h - 'A' + 10);
                        else { good = false; break; }
                        lo = lo * 16 + d;
                    }
                    if (good && lo >= 0xDC00 && lo <= 0xDFFF) {
                        i += 6;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    }
                }
                if (cp < 0x80) {
                    out.push_back(static_cast<char>(cp));
                } else if (cp < 0x800) {
                    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                } else if (cp < 0x10000) {
                    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                } else {
                    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
                    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                }
                break;
            }
            default: return false;
            }
        }
        return false;
    }

    bool value(Value& v) {
        ws();
        if (i >= s.size()) return false;
        if (++depth > 64) return false;
        const char c = s[i];
        bool r = false;

        if (c == '{') {
            ++i;
            v.type = Value::Type::Obj;
            ws();
            if (i < s.size() && s[i] == '}') { ++i; r = true; }
            else {
                for (;;) {
                    ws();
                    std::string k;
                    if (!str(k)) break;
                    ws();
                    if (i >= s.size() || s[i] != ':') break;
                    ++i;
                    Value child;
                    if (!value(child)) break;
                    v.obj.emplace_back(std::move(k), std::move(child));
                    ws();
                    if (i < s.size() && s[i] == ',') { ++i; continue; }
                    if (i < s.size() && s[i] == '}') { ++i; r = true; }
                    break;
                }
            }
        } else if (c == '[') {
            ++i;
            v.type = Value::Type::Arr;
            ws();
            if (i < s.size() && s[i] == ']') { ++i; r = true; }
            else {
                for (;;) {
                    Value child;
                    if (!value(child)) break;
                    v.arr.push_back(std::move(child));
                    ws();
                    if (i < s.size() && s[i] == ',') { ++i; continue; }
                    if (i < s.size() && s[i] == ']') { ++i; r = true; }
                    break;
                }
            }
        } else if (c == '"') {
            v.type = Value::Type::Str;
            r = str(v.str);
        } else if (lit("true")) {
            v.type = Value::Type::Bool; v.b = true; r = true;
        } else if (lit("false")) {
            v.type = Value::Type::Bool; v.b = false; r = true;
        } else if (lit("null")) {
            v.type = Value::Type::Null; r = true;
        } else {
            const size_t start = i;
            if (s[i] == '-' || s[i] == '+') ++i;
            while (i < s.size()) {
                const char d = s[i];
                if (std::isdigit(static_cast<unsigned char>(d)) || d == '.' || d == 'e' || d == 'E' ||
                    d == '-' || d == '+') { ++i; continue; }
                break;
            }
            if (i == start) return false;
            v.type = Value::Type::Num;
            v.num = std::strtod(std::string(s.substr(start, i - start)).c_str(), nullptr);
            r = true;
        }

        --depth;
        return r;
    }
};

} // namespace

bool parse(std::string_view text, Value& out) {
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        text.remove_prefix(3);
    }
    Parser p{text};
    out = Value{};
    if (!p.value(out)) return false;
    p.ws();
    return true;
}

std::string escape(std::string_view s) {
    std::string o;
    o.reserve(s.size() + 16);
    for (char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        switch (c) {
        case '"': o += "\\\""; break;
        case '\\': o += "\\\\"; break;
        case '\n': o += "\\n"; break;
        case '\r': o += "\\r"; break;
        case '\t': o += "\\t"; break;
        default:
            if (c < 0x20) {
                char b[8];
                std::snprintf(b, sizeof b, "\\u%04x", c);
                o += b;
            } else {
                o.push_back(ch);
            }
        }
    }
    return o;
}

} // namespace js