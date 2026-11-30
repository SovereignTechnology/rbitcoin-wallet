// Differential driver: runs Bitcoin Core's own helper sources (compiled from a Core checkout by run.sh) over
// the corpus on stdin and prints one result line per case. rust/src/main.rs computes the same line with
// rbw-coreutil and compares.
#include <common/url.h>
#include <crypto/hex_base.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <optional>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

// The symbols of util/check.cpp that the copied sources reference.
std::atomic<bool> g_enable_dynamic_fuzz_determinism{false};
bool g_detail_test_only_CheckFailuresAreExceptionsNotAborts{false};
NonFatalCheckError::NonFatalCheckError(std::string_view msg, const std::source_location&) : std::runtime_error{std::string{msg}} {}
void assertion_fail(const std::source_location&, std::string_view assertion)
{
    std::fprintf(stderr, "assertion_fail: %s\n", std::string{assertion}.c_str());
    std::abort();
}

static std::string Unhex(std::string_view h)
{
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2) {
        out.push_back(static_cast<char>((HexDigit(h[i]) << 4) | HexDigit(h[i + 1])));
    }
    return out;
}

static std::string Hex(std::string_view s) { return HexStr(MakeUCharSpan(s)); }

static std::string OptBytes(const std::optional<std::vector<unsigned char>>& v)
{
    if (!v) return "N";
    return "S" + HexStr(*v);
}

static std::string List(const std::vector<std::string>& v)
{
    std::string out{std::to_string(v.size())};
    for (const auto& s : v) out += "," + Hex(s);
    return out;
}

template <typename T>
static std::string Num(T v)
{
    if (std::numeric_limits<T>::is_signed) return std::to_string(static_cast<long long>(v));
    return std::to_string(static_cast<unsigned long long>(v));
}

template <typename T>
static std::string ToInt(std::string_view s, size_t base)
{
    const auto v{ToIntegral<T>(s, base)};
    return v ? Num<T>(*v) : "N";
}

template <typename T>
static std::string Atoi(std::string_view s) { return Num<T>(LocaleIndependentAtoi<T>(s)); }

static std::string ToIntDispatch(const std::string& ty, std::string_view s, size_t base)
{
#define CALL_TOINT(T) ToInt<T>(s, base)
    if (ty == "i8") return CALL_TOINT(int8_t);
    if (ty == "i16") return CALL_TOINT(int16_t);
    if (ty == "i32") return CALL_TOINT(int32_t);
    if (ty == "i64") return CALL_TOINT(int64_t);
    if (ty == "u8") return CALL_TOINT(uint8_t);
    if (ty == "u16") return CALL_TOINT(uint16_t);
    if (ty == "u32") return CALL_TOINT(uint32_t);
    if (ty == "u64") return CALL_TOINT(uint64_t);
    return "?type";
}

static std::string AtoiDispatch(const std::string& ty, std::string_view s)
{
    if (ty == "i8") return Atoi<int8_t>(s);
    if (ty == "i16") return Atoi<int16_t>(s);
    if (ty == "i32") return Atoi<int32_t>(s);
    if (ty == "i64") return Atoi<int64_t>(s);
    if (ty == "u8") return Atoi<uint8_t>(s);
    if (ty == "u16") return Atoi<uint16_t>(s);
    if (ty == "u32") return Atoi<uint32_t>(s);
    if (ty == "u64") return Atoi<uint64_t>(s);
    return "?type";
}

static std::string Lines(size_t max, const std::string& buf, const std::string& script)
{
    util::LineReader reader{buf, max};
    std::string out;
    for (const std::string& op : util::SplitString(script, ',')) {
        std::string tok;
        try {
            if (op == "L") {
                const auto line{reader.ReadLine()};
                tok = line ? "S" + Hex(*line) : "N";
            } else {
                const size_t len{static_cast<size_t>(std::stoull(op.substr(1)))};
                tok = "S" + Hex(reader.ReadLength(len));
            }
        } catch (const std::runtime_error& e) {
            tok = std::string{"E:"} + e.what();
        }
        if (!out.empty()) out += ";";
        out += tok + "/" + std::to_string(reader.Consumed()) + "/" + std::to_string(reader.Remaining());
    }
    return out;
}

static std::string Run(const std::vector<std::string>& f)
{
    const std::string& op{f.at(0)};
    if (op == "is_hex") return IsHex(Unhex(f.at(1))) ? "1" : "0";
    if (op == "parse_hex") return OptBytes(TryParseHex<uint8_t>(Unhex(f.at(1))));
    if (op == "hex_str") return HexStr(MakeUCharSpan(Unhex(f.at(1))));
    if (op == "enc64") return EncodeBase64(Unhex(f.at(1)));
    if (op == "dec64") return OptBytes(DecodeBase64(Unhex(f.at(1))));
    if (op == "lower") return Hex(ToLower(Unhex(f.at(1))));
    if (op == "upper") return Hex(ToUpper(Unhex(f.at(1))));
    if (op == "cap") return Hex(Capitalize(Unhex(f.at(1))));
    if (op == "trim") return Hex(util::TrimString(Unhex(f.at(1))));
    if (op == "trimw") return Hex(util::TrimString(Unhex(f.at(1)), Unhex(f.at(2))));
    if (op == "split") return List(util::SplitString(Unhex(f.at(1)), Unhex(f.at(2)).at(0)));
    if (op == "splitany") return List(util::SplitString(Unhex(f.at(1)), Unhex(f.at(2))));
    if (op == "replace") {
        std::string s{Unhex(f.at(1))};
        util::ReplaceAll(s, Unhex(f.at(2)), Unhex(f.at(3)));
        return Hex(s);
    }
    if (op == "san") return Hex(SanitizeString(Unhex(f.at(1)), std::stoi(f.at(2))));
    if (op == "toint") return ToIntDispatch(f.at(1), Unhex(f.at(3)), static_cast<size_t>(std::stoul(f.at(2))));
    if (op == "atoi") return AtoiDispatch(f.at(1), Unhex(f.at(2)));
    if (op == "fixed") {
        int64_t amount{0};
        return ParseFixedPoint(Unhex(f.at(1)), std::stoi(f.at(2)), &amount) ? std::to_string(amount) : "N";
    }
    if (op == "iso" || op == "iso_ub") return FormatISO8601DateTime(std::stoll(f.at(1)));
    if (op == "rfc") return FormatRFC1123DateTime(std::stoll(f.at(1)));
    if (op == "tre") return TimingResistantEqual(Unhex(f.at(1)), Unhex(f.at(2))) ? "1" : "0";
    if (op == "url") return Hex(UrlDecode(Unhex(f.at(1))));
    if (op == "hostport") {
        // Two calls with different initial ports tell an assigned port from an untouched one.
        const std::string in{Unhex(f.at(1))};
        uint16_t p0{0}, p1{1};
        std::string h0, h1;
        const bool v0{SplitHostPort(in, p0, h0)};
        const bool v1{SplitHostPort(in, p1, h1)};
        if (v0 != v1 || h0 != h1) return "?unstable";
        return std::string{v0 ? "1" : "0"} + "," + Hex(h0) + "," + (p0 == p1 ? std::to_string(p0) : "-");
    }
    if (op == "lines") return Lines(static_cast<size_t>(std::stoull(f.at(1))), Unhex(f.at(2)), f.at(3));
    return "?op";
}

int main()
{
    std::ios::sync_with_stdio(false);
    std::string line;
    while (std::getline(std::cin, line)) {
        std::vector<std::string> fields;
        size_t start{0};
        while (true) {
            const size_t tab{line.find('\t', start)};
            if (tab == std::string::npos) {
                fields.push_back(line.substr(start));
                break;
            }
            fields.push_back(line.substr(start, tab - start));
            start = tab + 1;
        }
        std::cout << Run(fields) << '\n';
    }
    return 0;
}
