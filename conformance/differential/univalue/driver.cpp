// UniValue differential, C++ side: Core v32.1's univalue, record by record. Not part of the repository.
#include <univalue.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>

static int nib(char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }
static std::string unhex(const std::string& h)
{
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2) out.push_back((char)(nib(h[i]) * 16 + nib(h[i + 1])));
    return out;
}
static std::string hex(const std::string& s)
{
    static const char* d = "0123456789abcdef";
    std::string out;
    for (unsigned char c : s) { out.push_back(d[c >> 4]); out.push_back(d[c & 15]); }
    return out;
}
template <typename T>
static std::string get_int(const UniValue& v)
{
    try { return std::to_string(v.getInt<T>()); } catch (const std::exception&) { return "E"; }
}
static std::string get_real(const UniValue& v)
{
    try {
        double d = v.get_real();
        uint64_t b;
        memcpy(&b, &d, 8);
        char buf[32];
        snprintf(buf, sizeof buf, "%016llx", (unsigned long long)b);
        return buf;
    } catch (const std::exception&) { return "E"; }
}

int main(int argc, char** argv)
{
    std::ifstream in(argv[1]);
    std::string line;
    while (std::getline(in, line)) {
        char kind = line[0];
        std::string arg = line.size() > 2 ? line.substr(2) : "";
        std::string out = line;
        if (kind == 'D') {
            std::string doc = unhex(arg);
            UniValue v;
            if (!v.read(doc)) {
                out += " F";
            } else {
                out += " P " + hex(v.write()) + " " + hex(v.write(2)) + " " + hex(v.write(4, 1)) + " " + hex(v.write(1, 4));
            }
        } else if (kind == 'N') {
            UniValue v;
            bool ok = true;
            try { v.setNumStr(unhex(arg)); } catch (const std::exception&) { ok = false; }
            if (!ok) {
                out += " X";
            } else {
                out += " V " + hex(v.getValStr()) + " I " + get_int<int8_t>(v) + " " + get_int<int16_t>(v) + " " + get_int<int32_t>(v) + " " +
                       get_int<int64_t>(v) + " " + get_int<uint8_t>(v) + " " + get_int<uint16_t>(v) + " " + get_int<uint32_t>(v) + " " +
                       get_int<uint64_t>(v) + " R " + get_real(v);
            }
        } else if (kind == 'F') {
            uint64_t bits = std::stoull(arg, nullptr, 16);
            double d;
            memcpy(&d, &bits, 8);
            try {
                UniValue v(d);
                out += " " + v.getValStr();
            } catch (const std::exception&) { out += " X"; }
        } else if (kind == 'S') {
            UniValue v(unhex(arg));
            out += " " + hex(v.write());
        }
        std::cout << out << "\n";
    }
    return 0;
}
