#pragma once
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace js {

struct Value {
    enum class Type { Null, Bool, Num, Str, Arr, Obj };

    Type type = Type::Null;
    bool b = false;
    double num = 0.0;
    std::string str;
    std::vector<Value> arr;
    std::vector<std::pair<std::string, Value>> obj;

    const Value* find(std::string_view key) const;
};

bool parse(std::string_view text, Value& out);
std::string escape(std::string_view s);

} // namespace js