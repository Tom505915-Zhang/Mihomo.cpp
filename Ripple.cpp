// Ripple - standalone C++17 proxy. See README.md for the supported config subset.
#ifdef _WIN32
#define NOMINMAX
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
using FD = SOCKET;
using Event = WSAPOLLFD;
#define poll WSAPoll
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
using FD = int;
using Event = pollfd;
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstring>
#include <deque>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <vector>
using namespace std;
using Clock = chrono::steady_clock;
using Bytes = string;
constexpr FD invalid = FD(-1);
atomic<bool> stopping{false};
static_assert(atomic<bool>::is_always_lock_free);
void check(bool ok, string msg = "protocol error") {
    if (!ok)
        throw runtime_error(msg);
}
string lower(string s) {
    for (auto &c : s)
        if (c >= 'A' && c <= 'Z')
            c += 32;
    return s;
}
string trim(string s) {
    auto a = s.find_first_not_of(" \t\r\n");
    return a == string::npos ? "" : s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
}
vector<string> split(string s, char c) {
    vector<string> v;
    size_t i = 0;
    for (;;) {
        auto j = s.find(c, i);
        v.push_back(trim(s.substr(i, j - i)));
        if (j == s.npos)
            return v;
        i = j + 1;
    }
}
int num(string s, int hi = 65535, int lo = 1) {
    int n = 0;
    check(!s.empty(), "missing number");
    for (char c : s) {
        check(c >= '0' && c <= '9', "invalid number");
        n = n * 10 + c - '0';
        check(n <= hi, "out of range");
    }
    check(n >= lo, "out of range");
    return n;
}
Bytes octets(initializer_list<int> b) {
    Bytes s;
    for (int x : b)
        s += char(x);
    return s;
}
int u16(const char *p) { return (uint8_t(p[0]) << 8) | uint8_t(p[1]); }
Bytes be(int n) { return octets({n >> 8, n}); }
Bytes uuid(string s) {
    s.erase(remove(s.begin(), s.end(), '-'), s.end());
    check(s.size() == 32, "invalid UUID");
    Bytes b;
    string hex = "0123456789abcdef";
    s = lower(s);
    for (int i = 0; i < 32; i += 2) {
        auto x = hex.find(s[i]), y = hex.find(s[i + 1]);
        check(x < 16 && y < 16, "invalid UUID");
        b += char(x * 16 + y);
    }
    return b;
}
string b64(string s, bool decode = false) {
    const string abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    unsigned x = 0;
    int bits = 0;
    string out;
    for (unsigned char c : s) {
        if (decode) {
            if (c == '=')
                break;
            if (isspace(c))
                continue;
            auto i = abc.find(c == '-' ? '+' : c == '_' ? '/' : c);
            check(i < 64, "invalid base64");
            x = x * 64 + i;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out += char(x >> bits);
            }
        } else {
            x = x * 256 + c;
            bits += 8;
            while (bits >= 6) {
                bits -= 6;
                out += abc[(x >> bits) & 63];
            }
        }
    }
    if (!decode) {
        if (bits)
            out += abc[(x << (6 - bits)) & 63];
        while (out.size() % 4)
            out += '=';
    }
    return out;
}
int family(const string &h, void *buf) {
    if (inet_pton(AF_INET, h.c_str(), buf) == 1)
        return AF_INET;
    if (inet_pton(AF_INET6, h.c_str(), buf) == 1)
        return AF_INET6;
    return 0;
}
struct Target {
    string host;
    int port;
    string authority() const {
        return (host.find(':') == host.npos ? host : "[" + host + "]") + ":" + to_string(port);
    }
    Bytes addr(bool vl = false) const {
        char b[16];
        int f = family(host, b);
        if (f)
            return octets({f == AF_INET ? 1 : vl ? 3 : 4}) + Bytes(b, f == AF_INET ? 4 : 16);
        return octets({vl ? 2 : 3, int(host.size())}) + host;
    }
};
string validHost(string h) {
    check(!h.empty() && h.size() <= 253, "invalid host");
    char buf[16];
    if (family(h, buf))
        return h;
    for (unsigned char c : h)
        check(isalnum(c) || c == '.' || c == '-' || c == '_', "invalid hostname");
    if (h.back() == '.')
        h.pop_back();
    check(!h.empty());
    return lower(h);
}
Target parseTarget(string s, int def = 0) {
    if (s.empty())
        throw runtime_error("missing target");
    auto p = s.rfind(':');
    if (s.front() == '[') {
        auto e = s.find(']');
        check(e != s.npos);
        if (e + 1 < s.size()) {
            check(p == e + 1);
            def = num(s.substr(p + 1));
        }
        s = s.substr(1, e - 1);
    } else if (p != s.npos) {
        check(p == s.find(':'));
        def = num(s.substr(p + 1));
        s.resize(p);
    }
    check(def > 0);
    return {validHost(s), def};
}
struct Net {
    array<unsigned char, 16> ip{};
    int f, bits;
    Net(string s) {
        auto a = split(s, '/');
        check(a.size() == 2 && (f = family(a[0], ip.data())), "invalid network");
        bits = num(a[1], f == AF_INET ? 32 : 128, 0);
    }
    bool matches(string s) const {
        unsigned char b[16];
        if (family(s, b) != f)
            return false;
        for (int i = 0; i < bits; i++)
            if ((b[i / 8] ^ ip[i / 8]) & (128 >> (i % 8)))
                return false;
        return true;
    }
};
#ifdef _WIN32
#include <bcrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "bcrypt.lib")
#endif
#elif defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#include <dlfcn.h>
#endif
namespace ss {
#ifdef _WIN32
void good(NTSTATUS n) { check(n >= 0, "system crypto failure"); }
PUCHAR raw(const Bytes &s) { return (PUCHAR)s.data(); }
struct Algorithm {
    BCRYPT_ALG_HANDLE a = nullptr;
    Algorithm(LPCWSTR name, int flags = 0) {
        good(BCryptOpenAlgorithmProvider(&a, name, nullptr, flags));
    }
    ~Algorithm() { BCryptCloseAlgorithmProvider(a, 0); }
};
Bytes digest(const Bytes &s, const Bytes &key = {}) {
    Algorithm a(key.empty() ? BCRYPT_MD5_ALGORITHM : BCRYPT_SHA1_ALGORITHM,
                key.empty() ? 0 : BCRYPT_ALG_HANDLE_HMAC_FLAG);
    Bytes out(key.empty() ? 16 : 20, 0);
    good(BCryptHash(a.a, key.empty() ? nullptr : raw(key), ULONG(key.size()), raw(s),
                    ULONG(s.size()), raw(out), ULONG(out.size())));
    return out;
}
Bytes salt(int n) {
    Bytes b(n, 0);
    good(BCryptGenRandom(nullptr, raw(b), n, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    return b;
}
Bytes cryptBlock(bool enc, const Bytes &key, const Bytes &iv, Bytes in) {
    static Algorithm alg(BCRYPT_AES_ALGORITHM);
    static bool init = []() {
        good(BCryptSetProperty(alg.a, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                               sizeof(BCRYPT_CHAIN_MODE_GCM), 0));
        return true;
    }();
    (void)init;
    int n = int(in.size()) - (enc ? 0 : 16);
    check(n > 0);
    Bytes out(n + (enc ? 16 : 0), 0);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = raw(iv);
    info.cbNonce = 12;
    info.pbTag = enc ? raw(out) + n : raw(in) + n;
    info.cbTag = 16;
    BCRYPT_KEY_HANDLE k = nullptr;
    good(BCryptGenerateSymmetricKey(alg.a, &k, nullptr, 0, raw(key), ULONG(key.size()), 0));
    ULONG written = 0;
    auto status = (enc ? BCryptEncrypt : BCryptDecrypt)(k, raw(in), n, &info, nullptr, 0, raw(out),
                                                        n, &written, 0);
    BCryptDestroyKey(k);
    good(status);
    check(written == ULONG(n));
    return out;
}
bool available() { return true; }
#elif defined(__APPLE__)
using GCM = int (*)(uint32_t, const void *, size_t, const void *, size_t, const void *, size_t,
                    const void *, size_t, void *, void *, size_t);
using Hmac = void (*)(uint32_t, const void *, size_t, const void *, size_t, void *);
GCM encryptBlock = (GCM)dlsym(RTLD_DEFAULT, "CCCryptorGCMOneshotEncrypt");
GCM decryptBlock = (GCM)dlsym(RTLD_DEFAULT, "CCCryptorGCMOneshotDecrypt");
Hmac hmac = (Hmac)dlsym(RTLD_DEFAULT, "CCHmac");
bool available() { return encryptBlock && decryptBlock && hmac; }
Bytes digest(const Bytes &s, const Bytes &key = {}) {
    Bytes out(key.empty() ? 16 : 20, 0);
    if (key.empty())
        CC_MD5(s.data(), CC_LONG(s.size()), (unsigned char *)out.data());
    else
        hmac(0, key.data(), key.size(), s.data(), s.size(), out.data());
    return out;
}
Bytes salt(int n) {
    Bytes b(n, 0);
    arc4random_buf(b.data(), n);
    return b;
}
Bytes cryptBlock(bool enc, const Bytes &key, const Bytes &iv, Bytes in) {
    int n = int(in.size()) - (enc ? 0 : 16);
    check(n > 0);
    Bytes out(n + (enc ? 16 : 0), 0);
    check((enc ? encryptBlock : decryptBlock)(0, key.data(), key.size(), iv.data(), 12, nullptr, 0,
                                              in.data(), n, out.data(),
                                              enc ? out.data() + n : in.data() + n, 16) == 0,
          "GCM failure");
    return out;
}
#elif defined(RIPPLE_TEST_CRYPTO)
#include "test_crypto.inc"
#else
bool available() { return false; }
Bytes digest(const Bytes &, const Bytes & = {}) { throw runtime_error("unavailable"); }
Bytes salt(int) { throw runtime_error("unavailable"); }
Bytes cryptBlock(bool, const Bytes &, const Bytes &, Bytes) { throw runtime_error("unavailable"); }
#endif
// Legacy Shadowsocks AEAD framing, separate directional keys and counters.
struct Cipher {
    Bytes key, iv = Bytes(12, 0);
    void init(const Bytes &master, const Bytes &s) {
        Bytes prk = digest(master, s), t;
        for (int i = 1; key.size() < master.size(); i++) {
            t = digest(t + "ss-subkey" + octets({i}), prk);
            key += t;
        }
        key.resize(master.size());
    }
    Bytes apply(bool enc, Bytes s) {
        auto out = cryptBlock(enc, key, iv, std::move(s));
        for (char &c : iv) {
            c = char(uint8_t(c) + 1);
            if (c)
                break;
        }
        return out;
    }
};
struct Codec {
    Bytes master, txsalt, partial;
    Cipher tx, rx;
    int want = 0;
    Codec(string password, int n) {
        Bytes prev;
        while (int(master.size()) < n) {
            prev = digest(prev + password);
            master += prev;
        }
        master.resize(n);
        txsalt = salt(n);
        tx.init(master, txsalt);
    }
    Bytes encode(const Bytes &s) {
        Bytes out;
        for (size_t i = 0; i < s.size(); i += 16383) {
            auto part = s.substr(i, 16383);
            out += tx.apply(true, be(int(part.size())));
            out += tx.apply(true, std::move(part));
        }
        return out;
    }
    Bytes decode(const Bytes &s) {
        partial += s;
        Bytes out;
        if (rx.key.empty()) {
            if (partial.size() < master.size())
                return {};
            auto a = partial.substr(0, master.size());
            check(a != txsalt);
            rx.init(master, a);
            partial.erase(0, a.size());
        }
        while (true) {
            if (!want) {
                if (partial.size() < 18)
                    break;
                want = u16(rx.apply(false, partial.substr(0, 18)).data());
                check(want > 0 && want <= 16383);
                partial.erase(0, 18);
            }
            if (partial.size() < size_t(want + 16))
                break;
            out += rx.apply(false, partial.substr(0, want + 16));
            partial.erase(0, want + 16);
            want = 0;
        }
        return out;
    }
};
} // namespace ss

#ifdef RIPPLE_QUIC
extern "C" void RippleCloseQUIC(void*);
extern "C" int RippleQUIC(const char*,const char*,const char*,const char*,const char*,
                          const char*,const char*,const char*,void*);
#endif

struct Node {
    string type;
    Target server;
    string user, pass, id, sni, path, wsHost;
    string obfs{}, congestion{};
};
struct Group {
    string type;
    vector<string> names;
    Target target{"", 0};
    string resource{};
    int interval = 300;
};
struct Rule {
    string type, arg, out;
    shared_ptr<Net> net;
};
struct Config {
    int port = 7890, workers = 6, limit = 1500, api = 0;
    bool tun = false;
    int refresh = 0;
    string mode = "rule", global, secret;
    map<string, Node> nodes;
    map<string, Group> groups;
    vector<Rule> rules;
    bool known(string n) const {
        return n == "DIRECT" || n == "REJECT" || nodes.count(n) || groups.count(n);
    }
    string route(const Target &t) const {
        if (mode == "direct")
            return "DIRECT";
        if (mode == "global")
            return global;
        for (auto &r : rules) {
            auto &a = r.arg;
            auto &h = t.host;
            if (r.type == "MATCH" || (r.type == "DOMAIN" && h == a) ||
                (r.type == "DOMAIN-SUFFIX" &&
                 (h == a || (h.size() > a.size() &&
                             h.compare(h.size() - a.size() - 1, a.size() + 1, "." + a) == 0))) ||
                (r.type == "DOMAIN-KEYWORD" && h.find(a) != h.npos) ||
                (r.type == "DST-PORT" && a == to_string(t.port)) || (r.net && r.net->matches(h)))
                return r.out;
        }
        return "REJECT";
    }
};
using Fields = map<string, string>;
string scalar(string v) {
    v = trim(v);
    if (v.size() >= 2 && (v[0] == '\'' || v[0] == '"') && v.back() == v.front())
        return v.substr(1, v.size() - 2);
    return v;
}
pair<string, string> field(string s) {
    auto i = s.find(':');
    check(i > 0 && i != s.npos, "expected key/value");
    return {trim(s.substr(0, i)), scalar(s.substr(i + 1))};
}
// Never include option values, raw links or exception text in feed diagnostics.
string optionKey(const string &k) {
    if (k.empty() || k.size() > 40 ||
        k.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != string::npos)
        return "<redacted>";
    return k;
}
struct QuicIssues {
    string protocol, stage;
    set<string> reasons;
    void start(const string &type) {
        protocol = type == "tuic" ? "TUIC" :
                   type == "hy2" || type == "hysteria2" ? "Hysteria2" : "";
        stage = "name invalid or duplicate";
        reasons.clear();
    }
    void issue(const string &reason) {
        if (reasons.size() < 12) reasons.insert(reason);
        else reasons.insert("additional errors");
    }
    string summary() const {
        string out;
        for (const auto &r : reasons) out += (out.empty() ? "" : ", ") + r;
        return protocol + " (" + (out.empty() ? stage : out) + ")";
    }
};
void addItem(Config &c, string sec, Fields f, QuicIssues *feed = nullptr) {
    auto get = [&](string k) {
        string v = f[k];
        f.erase(k);
        return v;
    };
    string n = get("name"), t = get("type");
    check(!n.empty() && n != "*" && !c.known(n), "invalid or duplicate name");
    if (sec == "proxies") {
        if (feed) feed->stage = "server or port invalid";
        Node a{t, {validHost(get("server")), num(get("port"))}, "", "", "", "", "", ""};
        if (t == "hysteria2" || t == "hy2" || t == "tuic") {
#ifndef RIPPLE_QUIC
            if (feed) feed->issue("build with RIPPLE_QUIC");
            throw runtime_error("requires a RIPPLE_QUIC build");
#else
            QuicIssues local;
            auto &errors = feed ? *feed : local;
            if (t == "hy2") a.type = "hysteria2";
            try { a.sni = f.count("sni") ? validHost(get("sni")) : a.server.host; }
            catch (const runtime_error &) { errors.issue("sni invalid hostname"); }
            a.pass = get("password");
            if (a.pass.empty()) errors.issue("password missing");
            if (f.count("alpn")) {
                auto alpn = get("alpn");
                if (alpn != "h3" && alpn != "[h3]") errors.issue("alpn requires h3");
            }
            if (f.count("skip-cert-verify") && get("skip-cert-verify") != "false")
                errors.issue("skip-cert-verify must be false");
            if (t == "tuic") {
                a.id = get("uuid");
                try { uuid(a.id); }
                catch (const runtime_error &) { errors.issue("uuid missing or invalid"); }
                a.congestion = get("congestion-controller");
                if (!a.congestion.empty() && a.congestion != "bbr" &&
                    a.congestion != "cubic" && a.congestion != "new_reno")
                    errors.issue("congestion_control/congestion-controller expects bbr, cubic or new_reno");
                if (f.count("udp-relay-mode")) {
                    auto mode = get("udp-relay-mode");
                    if (mode != "native" && mode != "quic")
                        errors.issue("udp_relay_mode/udp-relay-mode expects native or quic");
                }
            } else if (f.count("obfs")) {
                if (get("obfs") != "salamander") errors.issue("obfs requires salamander");
                a.obfs = get("obfs-password");
                if (a.obfs.empty()) errors.issue("obfs-password missing");
            }
            for (const auto &kv : f) errors.issue(optionKey(kv.first) + " unsupported");
            if (!errors.reasons.empty()) throw runtime_error(errors.summary());
            errors.stage = "name duplicate";
            c.nodes[n] = std::move(a);
            return;
#endif
        }
        if (t == "trojan" || f.count("tls")) {
            auto flag = get("tls");
            check(flag == "true" || flag == "false" || (t == "trojan" && flag.empty()),
                  "invalid TLS option");
            if (flag != "false") {
                check(t == "trojan" || t == "vless", "TLS option not supported");
#if !defined(_WIN32) && !defined(__APPLE__)
                throw runtime_error("no system TLS backend");
#endif
                a.sni = a.server.host;
                if (f.count("sni"))
                    a.sni = validHost(get("sni"));
                if (f.count("servername"))
                    a.sni = validHost(get("servername"));
            }
        }
        if (t == "trojan") {
            check(!a.sni.empty(), "Trojan requires TLS");
            a.pass = lower(get("password-sha224"));
#ifdef __APPLE__
            if (f.count("password") && a.pass.empty()) {
                auto pwd = get("password");
                check(!pwd.empty());
                unsigned char hash[28];
                CC_SHA224(pwd.data(), CC_LONG(pwd.size()), hash);
                string hex = "0123456789abcdef";
                for (auto x : hash) {
                    a.pass += hex[x >> 4];
                    a.pass += hex[x & 15];
                }
            }
#endif
            check(a.pass.size() == 56 &&
                      a.pass.find_first_not_of("0123456789abcdef") == string::npos,
                  "Trojan requires password-sha224");
        } else if (t == "ss") {
            check(ss::available(), "system AES-GCM unavailable");
            a.pass = get("password");
            a.id = get("cipher");
            check(!a.pass.empty() && (a.id == "aes-128-gcm" || a.id == "aes-256-gcm"),
                  "SS requires AES-GCM and password");
        } else if (t == "vless") {
            a.id = uuid(get("uuid"));

        } else {
            check(t == "http" || t == "socks5", "unsupported proxy type: " + t);
            a.user = get("username");
            a.pass = get("password");
            check(a.user.size() < 256 && a.pass.size() < 256 && a.user.empty() == a.pass.empty(),
                  "invalid credentials");
        }
        if (f.count("network")) {
            auto transport = get("network");
            if (transport == "ws") {
#if !defined(__APPLE__) && !defined(_WIN32) && !defined(RIPPLE_TEST_CRYPTO)
                throw runtime_error("websocket requires system crypto");
#endif
                check(t == "vless" || t == "trojan");
                if (f.count("ws-opts"))
                    check(get("ws-opts").empty());
                if (f.count("headers"))
                    check(get("headers").empty());
                a.path = f.count("path") ? get("path") : "/";
                check(!a.path.empty() && a.path.front() == '/');
                for (unsigned char ch : a.path)
                    check(ch > 32 && ch != 127);
                a.wsHost = f.count("Host") ? validHost(get("Host"))
                                           : (a.sni.empty() ? a.server.host : a.sni);
            } else
                check(transport == "tcp");
        }
        c.nodes[n] = a;
    } else {
        check(t == "select" || t == "fallback" || t == "url-test" || t == "load-balance",
              "unsupported group");
        auto s = get("proxies");
        check(s.size() > 2 && s.front() == '[' && s.back() == ']', "expected group list");
        auto names = split(s.substr(1, s.size() - 2), ',');
        for (auto &x : names)
            x = scalar(x);
        c.groups[n] = {t, names};
        if (t == "url-test") {
            auto &g = c.groups[n];
            auto u = get("url");
            check(u.substr(0, 7) == "http://", "url-test needs explicit http:// URL");
            for (unsigned char ch : u)
                check(ch > 32 && ch != 127);
            auto pos = u.find('/', 7);
            g.target = parseTarget(u.substr(7, pos - 7), 80);
            g.resource = pos == u.npos ? "/" : u.substr(pos);
            if (f.count("interval"))
                g.interval = num(get("interval"), 86400, 5);
            for (auto &x : names)
                check(x != "DIRECT" && x != "REJECT", "url-test needs proxy nodes");
        }
    }
    if (!f.empty())
        throw runtime_error("unknown field: " + f.begin()->first);
}
// A subscription is data only: it cannot modify routes, listeners or controller settings.
string unescape(const string &s) {
    string v;
    string digits = "0123456789abcdef";
    for (size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        if (c == '%') {
            check(i + 2 < s.size(), "invalid percent escape");
            auto a = digits.find(tolower((unsigned char)s[++i])),
                 b = digits.find(tolower((unsigned char)s[++i]));
            check(a < 16 && b < 16, "invalid percent escape");
            c = char(a * 16 + b);
        }
        check((unsigned char)c >= 32, "invalid URI");
        v += c;
    }
    return v;
}
namespace feed {
string download(string);
}
string readLocal(const string &path) {
    ifstream file(path, ios::binary | ios::ate);
    check(file && file.tellg() >= 0 && file.tellg() < 4194304,
          "cannot open subscription or file too large");
    file.seekg(0);
    string data((istreambuf_iterator<char>(file)), {});
    return data;
}
void subscription(Config &c, string data) {
    check(data.size() <= 4194304 && data.find('\0') == data.npos, "invalid feed");
    if (data.substr(0, 3) == "\xef\xbb\xbf")
        data.erase(0, 3);
    int skipped = 0;
    map<string,int> rejected, notices;
    string category;
    QuicIssues issues;
    auto before = c.nodes.size();
    auto finish = [&] {
        for (auto &entry : notices)
            cerr << entry.first << ": " << entry.second << " imported\n";
        for (auto &entry : rejected)
            cerr << entry.first << ": " << entry.second << " skipped\n";
        check(c.nodes.size() > before, "subscription contains no usable nodes");
        if (skipped)
            cerr << "Skipped " << skipped << " unsupported or invalid subscription entries\n";
    };
    if (data.find("proxies:") != data.npos) {
        istringstream input(data);
        string line;
        bool inside = false;
        string block;
        auto flush = [&] {
            if (block.empty())
                return;
            issues.start("");
            try {
                check(c.nodes.size() < 4096);
                Fields fields;
                auto put = [&](string x) {
                    auto [k, v] = field(x);
                    check(fields.emplace(k, v).second);
                };
                auto item = trim(block);
                if (item.front() == '{') {
                    check(item.back() == '}');
                    for (auto &x : split(item.substr(1, item.size() - 2), ','))
                        put(x);
                } else
                    for (auto &x : split(item, '\n'))
                        if (!x.empty())
                            put(x);
                issues.start(fields["type"]);
                if (fields.count("udp")) {
                    issues.stage = "udp expects true or false";
                    check(fields["udp"] == "true" || fields["udp"] == "false");
                    fields.erase("udp");
                }
                if (fields.count("skip-cert-verify") && fields["skip-cert-verify"] == "false")
                    fields.erase("skip-cert-verify");
                issues.stage = "name invalid or duplicate";
                check(fields["name"].find_first_of("\r\n\t\x1b") == string::npos);
                Config one;
                addItem(one, "proxies", fields, &issues);
                auto &node = *one.nodes.begin();
                check(!c.known(node.first));
                c.nodes.insert(node);
            } catch (exception &) {
                if (!issues.protocol.empty()) ++rejected[issues.summary()];
                ++skipped;
            }
            block.clear();
        };
        while (getline(input, line)) {
            string x = trim(line);
            if (x.empty() || x.front() == '#')
                continue;
            if (!inside) {
                inside = line.front() == 'p' && x == "proxies:";
                continue;
            }
            if (x.substr(0, 2) == "- ") {
                flush();
                block = x.substr(2);
            } else if (line.front() != ' ')
                break;
            else if (!block.empty())
                block += "\n" + x;
        }
        flush();
        finish();
        return;
    }
    if (data.find("://") == data.npos)
        data = b64(data, true);
    int count = 0;
    for (auto line : split(data, '\n')) {
        if (line.empty() || line.front() == '#')
            continue;
        try {
            category.clear();
            issues.start("");
            check(++count <= 4096 && line.size() < 16384 && line.find('\0') == line.npos);
            auto p = line.find("://");
            check(p != line.npos);
            string type = lower(line.substr(0, p)), s = line.substr(p + 3);
            issues.start(type);
            bool quic = !issues.protocol.empty();
            if (!quic && type == "vless" && s.find("security=reality") != s.npos)
                category = "VLESS REALITY (unsupported)";
            Fields f;
            f["type"] = type;
            auto hash = s.find('#');
            f["name"] = hash == s.npos ? "node-" + to_string(count) : unescape(s.substr(hash + 1));
            if (hash != s.npos)
                s.resize(hash);
            string certFlag;
            bool fastOpen = false, seenFastOpen = false, requestedInsecure = false;
            auto q = s.find('?');
            if (q != s.npos) {
                for (auto item : split(s.substr(q + 1), '&')) {
                    if (item.empty())
                        continue;
                    auto e = item.find('=');
                    if (quic) {
                        auto k = item.substr(0, e);
                        if (e == item.npos) {
                            issues.issue("malformed query parameter");
                            continue;
                        }
                        string v;
                        try { v = unescape(item.substr(e + 1)); }
                        catch (const runtime_error &) {
                            issues.issue(optionKey(k) + " invalid encoding");
                            continue;
                        }
                        if (k == "insecure" || k == "allowInsecure" || k == "allow_insecure" ||
                            (k == "fastopen" && type != "tuic")) {
                            v = lower(v);
                            bool enabled = v == "1" || v == "true";
                            if (!enabled && v != "0" && v != "false")
                                issues.issue(k + " expects 0, 1, false or true");
                            if (k == "fastopen") {
                                if (seenFastOpen) issues.issue("fastopen duplicate");
                                seenFastOpen = true;
                                fastOpen = enabled;
                            } else if (!certFlag.empty()) {
                                issues.issue(certFlag + " and " + k + " duplicate certificate flags");
                            } else {
                                certFlag = k;
                                // Never forward a verification override to the TLS transport.
                                requestedInsecure = enabled;
                            }
                        } else if (k == "sni" || k == "alpn" || k == "obfs" || k == "obfs-password" ||
                                   k == "congestion_control" || k == "udp_relay_mode") {
                            auto key = k == "congestion_control" ? "congestion-controller" :
                                       k == "udp_relay_mode" ? "udp-relay-mode" : k;
                            if (!f.emplace(key, v).second) issues.issue(k + " duplicate");
                        } else issues.issue(optionKey(k) + " unsupported");
                        continue;
                    }
                    check(e != item.npos);
                    auto k = item.substr(0, e), v = unescape(item.substr(e + 1));
                    if (k == "type")
                        f["network"] = v;
                    else if (k == "path")
                        f["path"] = v;
                    else if (k == "host")
                        f["Host"] = v;
                    else if (k == "security") {
                        check(v == "tls" || v == "none");
                        f["tls"] = v == "tls" ? "true" : "false";
                    } else if (k == "sni")
                        f["sni"] = v;
                    else if (k == "encryption")
                        check(v == "none");
                    else if (k == "allowInsecure")
                        check(v == "0" || v == "false");
                    else
                        throw runtime_error("unsupported URI option");
                }
                s.resize(q);
            }
            if (!s.empty() && s.back() == '/')
                s.pop_back();
            if (type == "ss" && s.find('@') == s.npos)
                s = b64(s, true);
            auto at = s.rfind('@');
            issues.stage = "credentials invalid encoding";
            string id = at == s.npos ? "" : unescape(s.substr(0, at));
            issues.stage = "server or port invalid";
            auto t = parseTarget(at == s.npos ? s : s.substr(at + 1));
            f["server"] = t.host;
            f["port"] = to_string(t.port);
            if (type == "tuic") {
                issues.stage = "expected uuid and password";
                auto colon = id.find(':');
                check(colon != id.npos);
                f["uuid"] = id.substr(0, colon);
                f["password"] = id.substr(colon+1);
            } else if (quic)
                f["password"] = id;
            else if (type == "vless")
                f["uuid"] = id;
            else if (type == "trojan")
                f["password"] = id;
            else if (!id.empty()) {
                if (type == "ss" && id.find(':') == id.npos)
                    id = b64(id, true);
                auto colon = id.find(':');
                check(colon != id.npos);
                f[type == "ss" ? "cipher" : "username"] = id.substr(0, colon);
                f["password"] = id.substr(colon + 1);
            }
            Config one;
            issues.stage = "name invalid or duplicate";
            addItem(one, "proxies", f, &issues);
            auto &node = *one.nodes.begin();
            check(!c.known(node.first));
            c.nodes.insert(node);
            if (requestedInsecure)
                ++notices[issues.protocol + " (" + certFlag + " ignored, certificate verification enforced)"];
            if (fastOpen)
                ++notices["Hysteria2 (fastopen ignored, normal handshake)"];
        } catch (exception &) {
            if (!issues.protocol.empty()) ++rejected[issues.summary()];
            else if (!category.empty()) ++rejected[category];
            ++skipped;
        }
    }
    finish();
}

void rule(Config &c, string s) {
    auto v = split(s, ',');
    Rule r;
    r.type = v[0];
    r.out = v.back();
    if (r.type == "MATCH")
        check(v.size() == 2);
    else {
        check(v.size() == 3 ||
                  (v.size() == 4 && v[3] == "no-resolve" && r.type.find("IP-CIDR") == 0),
              "invalid rule");
        r.arg = lower(v[1]);
        r.out = v[2];
        check(!r.arg.empty());
        if (r.type == "IP-CIDR" || r.type == "IP-CIDR6")
            r.net = make_shared<Net>(r.arg);
        else if (r.type == "DST-PORT")
            num(r.arg);
        else
            check(r.type == "DOMAIN" || r.type == "DOMAIN-SUFFIX" || r.type == "DOMAIN-KEYWORD",
                  "unsupported rule: " + r.type);
    }
    c.rules.push_back(r);
}
Config load(string path) {
    ifstream in(path, ios::binary);
    check(bool(in), "cannot open config");
    string line, sec;
    Config c;
    Fields f;
    int ln = 0;
    set<string> keys;
    bool list = false;
    auto flush = [&] {
        if (!f.empty())
            addItem(c, sec, f);
        f.clear();
        list = false;
    };
    auto put = [&](string s) {
        auto [k, v] = field(s);
        check(f.emplace(k, v).second, "duplicate field");
        list = k == "proxies" && v.empty();
        if (list)
            f[k] = "[]";
    };
    try {
        while (getline(in, line)) {
            ++ln;
            check(ln <= 50000 && line.size() < 65536 && line.find('\0') == line.npos,
                  "invalid input");
            if (ln == 1 && line.substr(0, 3) == "\xef\xbb\xbf")
                line.erase(0, 3);
            auto s = trim(line);
            if (s.empty() || s.front() == '#')
                continue;
            if (line.front() != ' ' && s.substr(0, 2) != "- ") {
                flush();
                auto [k, v] = field(s);
                check(keys.insert(k).second, "duplicate key");
                sec = "";
                if (k == "proxies" || k == "proxy-groups" || k == "rules") {
                    check(v.empty() || v == "[]");
                    sec = k;
                } else if (k == "mixed-port")
                    c.port = num(v);
                else if (k == "subscription-file") {
                    auto pos = path.find_last_of("/\\");
                    if (pos != path.npos && v.size() && v.front() != '/' && v.find(':') == v.npos)
                        v = path.substr(0, pos + 1) + v;
                    subscription(c, readLocal(v));
                } else if (k == "subscription-url") {
                    if (v == "$RIPPLE_URL") {
                        auto env = getenv("RIPPLE_URL");
                        check(env && *env, "set RIPPLE_URL");
                        v = env;
                    }
                    subscription(c, feed::download(v));
                } else if (k == "subscription-interval") {
                    c.refresh = num(v, 86400, 60);
                } else if (k == "workers")
                    c.workers = num(v, 64);
                else if (k == "max-connections")
                    c.limit = num(v, 10000);
                else if (k == "mode")
                    c.mode = lower(v);
                else if (k == "global")
                    c.global = v;
                else if (k == "secret")
                    c.secret = v;
                else if (k == "external-controller") {
                    auto a = parseTarget(v);
                    check(a.host == "127.0.0.1");
                    c.api = a.port;
                } else if (k == "allow-lan")
                    check(v == "false", "LAN disabled");
                else if (k == "tun") {
                    check(v == "true" || v == "false");
                    c.tun = v == "true";
                } else
                    throw runtime_error("unsupported key: " + k);
                continue;
            }
            check(!sec.empty(), "unexpected indent");
            if (s.substr(0, 2) == "- ") {
                s = trim(s.substr(2));
                if (list && line.find('-') >= 6) {
                    auto &v = f["proxies"];
                    v.pop_back();
                    if (v.size() > 1)
                        v += ',';
                    v += s + "]";
                    continue;
                }
                flush();
                if (sec == "rules") {
                    rule(c, scalar(s));
                    continue;
                }
                if (!s.empty() && s.front() == '{') {
                    check(s.back() == '}');
                    int depth = 0;
                    string part;
                    for (char ch : s.substr(1, s.size() - 2) + ",") {
                        if (ch == '[')
                            depth++;
                        if (ch == ']')
                            depth--;
                        if (ch == ',' && !depth) {
                            put(part);
                            part.clear();
                        } else
                            part += ch;
                    }
                    check(!depth);
                    flush();
                    continue;
                }
            }
            check(sec != "rules");
            put(s);
        }
        flush();
        check(!c.refresh || keys.count("subscription-url"), "interval requires subscription-url");
        check(in.eof(), "config read failed");
        check(c.mode == "direct" || c.mode == "global" || c.mode == "rule", "invalid mode");
        if (c.mode == "global")
            check(c.known(c.global), "missing global target");
        if (c.mode == "rule")
            check(!c.rules.empty(), "rules required");
        for (auto &r : c.rules)
            check(c.known(r.out), "unknown rule target");
        for (auto &g : c.groups) {
            if (g.second.names == vector<string>{"*"}) {
                g.second.names.clear();
                for (auto &entry : c.nodes)
                    g.second.names.push_back(entry.first);
                check(!g.second.names.empty(), "empty wildcard group");
            }
            for (auto &n : g.second.names)
                check(c.known(n) && !c.groups.count(n), "unknown or nested group");
        }
        check(!c.api || (c.secret.size() >= 12 && c.api != c.port),
              "controller requires distinct port and secret >=12 bytes");
        return c;
    } catch (exception &e) {
        throw runtime_error("config near line " + to_string(ln) + ": " + e.what());
    }
}

namespace io {
void closefd(FD f) {
#ifdef _WIN32
    closesocket(f);
#else
    close(f);
#endif
}
bool pending() {
#ifdef _WIN32
    int e = WSAGetLastError();
    return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS || errno == EINTR;
#endif
}
struct Socket {
    FD fd = invalid;
    Socket() = default;
    explicit Socket(FD x) : fd(x) {}
    ~Socket() {
        if (fd != invalid)
            closefd(fd);
    }
    Socket(Socket &&x) noexcept : fd(x.fd) { x.fd = invalid; }
    Socket &operator=(Socket &&x) noexcept {
        swap(fd, x.fd);
        return *this;
    }
    void nonblock() {
#ifdef _WIN32
        u_long on = 1;
        check(ioctlsocket(fd, FIONBIO, &on) == 0);
#else
        check(fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
#endif
    }
    void wait(short what, Clock::time_point until) {
        Event p{fd, what, 0};
        while (!stopping && Clock::now() < until) {
            int n = poll(&p, 1, 100);
            if (n > 0)
                return;
            if (n < 0 && !pending())
                break;
        }
        throw runtime_error("timeout");
    }
    void writeAll(const Bytes &s) {
        auto end = Clock::now() + chrono::seconds(8);
        for (size_t i = 0; i < s.size();) {
            auto n = send(fd, s.data() + i, int(s.size() - i), 0);
            if (n > 0)
                i += n;
            else if (n < 0 && pending())
                wait(POLLOUT, end);
            else
                throw runtime_error("send failed");
        }
    }
};
struct Reader {
    Socket &sock;
    Bytes data{};
    Clock::time_point end = Clock::now() + chrono::seconds(10);
    void more() {
        char buf[8192];
        for (;;) {
            int n = recv(sock.fd, buf, sizeof(buf), 0);
            if (n > 0) {
                data.append(buf, n);
                return;
            }
            check(n != 0, "EOF");
            check(pending(), "read failed");
            sock.wait(POLLIN, end);
        }
    }
    Bytes take(size_t n) {
        while (data.size() < n)
            more();
        auto s = data.substr(0, n);
        data.erase(0, n);
        return s;
    }
    int byte() { return uint8_t(take(1)[0]); }
    Bytes headers() {
        for (;;) {
            auto p = data.find("\r\n\r\n");
            if (p != data.npos)
                return take(p + 4);
            check(data.size() < 32768);
            more();
        }
    }
};
Socket listener(int port) {
    Socket s(socket(AF_INET, SOCK_STREAM, 0));
    int on = 1;
#ifdef _WIN32
    setsockopt(s.fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char *)&on, sizeof(on));
#else
    setsockopt(s.fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
#endif
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    check(::bind(s.fd, (sockaddr *)&a, sizeof(a)) == 0 && listen(s.fd, 512) == 0,
          "listen failed on " + to_string(port));
    s.nonblock();
    return s;
}
Socket dial(Target t) {
    addrinfo hints{}, *head = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    check(getaddrinfo(t.host.c_str(), to_string(t.port).c_str(), &hints, &head) == 0, "DNS failed");
    unique_ptr<addrinfo, decltype(&freeaddrinfo)> guard(head, freeaddrinfo);
    for (auto p = head; p && !stopping; p = p->ai_next) {
        try {
            Socket s(socket(p->ai_family, SOCK_STREAM, 0));
            s.nonblock();
            if (connect(s.fd, p->ai_addr, int(p->ai_addrlen)) == 0)
                return s;
            if (!pending())
                continue;
            s.wait(POLLOUT, Clock::now() + chrono::seconds(5));
            int err = 0;
#ifdef _WIN32
            int len = sizeof(err);
#else
            socklen_t len = sizeof(err);
#endif
            sockaddr_storage peer{};
            if (getsockopt(s.fd, SOL_SOCKET, SO_ERROR, (char *)&err, &len) == 0 && !err) {
                len = sizeof(peer);
                if (getpeername(s.fd, (sockaddr *)&peer, &len) == 0)
                    return s;
            }
        } catch (exception &) {
        }
    }
    throw runtime_error("connect failed");
}
string address(Reader &r) {
    int kind = r.byte();
    if (kind == 3)
        return validHost(r.take(r.byte()));
    check(kind == 1 || kind == 4);
    char s[64];
    auto b = r.take(kind == 1 ? 4 : 16);
    check(inet_ntop(kind == 1 ? AF_INET : AF_INET6, b.data(), s, sizeof(s)) != nullptr);
    return s;
}
} // namespace io
using namespace io;
enum class Kind { Unknown, Socks, Connect, Plain };
struct Request {
    Target target;
    Kind kind = Kind::Unknown;
    Bytes payload;
};
void handshake(Reader &r, Request &q) {
    r.more();
    if (r.data.front() == 5) {
        r.byte();
        auto m = r.take(r.byte());
        if (m.find('\0') == m.npos) {
            r.sock.writeAll(octets({5, 255}));
            throw runtime_error("authentication");
        }
        r.sock.writeAll(octets({5, 0}));
        q.kind = Kind::Socks;
        check(r.take(3) == octets({5, 1, 0}));
        q.target.host = address(r);
        q.target.port = u16(r.take(2).data());
        check(q.target.port > 0);
    } else {
        q.kind = Kind::Connect;
        istringstream h(r.headers());
        string line;
        getline(h, line);
        auto a = split(trim(line), ' ');
        check(a.size() == 3 && (a[2] == "HTTP/1.1" || a[2] == "HTTP/1.0"));
        if (a[0] == "CONNECT")
            q.target = parseTarget(a[1]);
        else {
            check(a[1].substr(0, 7) == "http://");
            auto p = a[1].find_first_of("/?", 7);
            q.target = parseTarget(a[1].substr(7, p - 7), 80);
            string path = p == string::npos ? "/" : a[1].substr(p);
            if (path.front() == '?')
                path = "/" + path;
            q.payload =
                a[0] + " " + path + " " + a[2] + "\r\nHost: " + q.target.authority() + "\r\n";
            while (getline(h, line) && line != "\r") {
                auto k = lower(field(line).first);
                if (k != "host" && k != "connection" && k.substr(0, 6) != "proxy-")
                    q.payload += line + "\n";
            }
            q.payload += "Connection: close\r\n\r\n";
            q.kind = Kind::Plain;
        }
    }
    q.payload += r.data;
}
#ifdef _WIN32
#define SECURITY_WIN32
#include <schannel.h>
#include <security.h>
#ifdef _MSC_VER
#pragma comment(lib, "secur32.lib")
#endif
#endif
namespace tls {
#ifdef _WIN32
struct Channel {
    CredHandle cred{};
    CtxtHandle ctx{};
    bool hasCred = false, hasCtx = false;
    SecPkgContext_StreamSizes sizes{};
    Bytes input;
    ~Channel() {
        if (hasCtx)
            DeleteSecurityContext(&ctx);
        if (hasCred)
            FreeCredentialsHandle(&cred);
    }
    void start(Socket &s, const string &hostname) {
        wstring name(hostname.begin(), hostname.end());
        SCHANNEL_CRED cfg{};
        cfg.dwVersion = SCHANNEL_CRED_VERSION;
        cfg.dwFlags =
            SCH_CRED_AUTO_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
        TimeStamp expires{};
        check(AcquireCredentialsHandleW(nullptr, (SEC_WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND,
                                        nullptr, &cfg, nullptr, nullptr, &cred,
                                        &expires) == SEC_E_OK,
              "Schannel credentials");
        hasCred = true;
        ULONG opts = ISC_REQ_STREAM | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONFIDENTIALITY |
                     ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT;
        Reader r{s};
        for (int pass = 0; pass < 128; pass++) {
            if (pass && r.data.empty())
                r.more();
            check(r.data.size() < 262144);
            SecBuffer in[2] = {{ULONG(r.data.size()), SECBUFFER_TOKEN, r.data.data()},
                               {0, SECBUFFER_EMPTY, nullptr}};
            SecBufferDesc src{SECBUFFER_VERSION, 2, in};
            SecBuffer out{0, SECBUFFER_TOKEN, nullptr};
            SecBufferDesc dst{SECBUFFER_VERSION, 1, &out};
            ULONG attrs = 0;
            auto rc = InitializeSecurityContextW(&cred, hasCtx ? &ctx : nullptr, name.data(), opts,
                                                 0, SECURITY_NATIVE_DREP, pass ? &src : nullptr, 0,
                                                 &ctx, &dst, &attrs, &expires);
            Bytes reply;
            if (out.pvBuffer) {
                reply.assign((char *)out.pvBuffer, out.cbBuffer);
                FreeContextBuffer(out.pvBuffer);
            }
            if (rc == SEC_E_INCOMPLETE_MESSAGE) {
                r.more();
                continue;
            }
            check(rc == SEC_E_OK || rc == SEC_I_CONTINUE_NEEDED, "Schannel handshake");
            hasCtx = true;
            if (!reply.empty())
                s.writeAll(reply);
            if (in[1].BufferType == SECBUFFER_EXTRA)
                r.data.erase(0, r.data.size() - in[1].cbBuffer);
            else
                r.data.clear();
            if (rc == SEC_E_OK) {
                check(QueryContextAttributesW(&ctx, SECPKG_ATTR_STREAM_SIZES, &sizes) == SEC_E_OK &&
                      sizes.cbMaximumMessage);
                input = std::move(r.data);
                return;
            }
        }
        throw runtime_error("TLS handshake too long");
    }
    Bytes encode(const Bytes &plain) {
        Bytes result;
        for (size_t off = 0; off < plain.size(); off += sizes.cbMaximumMessage) {
            auto part = plain.substr(off, sizes.cbMaximumMessage);
            Bytes head(sizes.cbHeader, 0), tail(sizes.cbTrailer, 0);
            SecBuffer b[4] = {{sizes.cbHeader, SECBUFFER_STREAM_HEADER, head.data()},
                              {ULONG(part.size()), SECBUFFER_DATA, part.data()},
                              {sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, tail.data()},
                              {0, SECBUFFER_EMPTY, nullptr}};
            SecBufferDesc d{SECBUFFER_VERSION, 4, b};
            check(EncryptMessage(&ctx, 0, &d, 0) == SEC_E_OK);
            for (int j = 0; j < 3; j++)
                result.append((char *)b[j].pvBuffer, b[j].cbBuffer);
        }
        return result;
    }
    Bytes decode(const Bytes &data) {
        input += data;
        Bytes result;
        check(input.size() < 262144);
        while (!input.empty()) {
            SecBuffer b[4]{};
            b[0] = {ULONG(input.size()), SECBUFFER_DATA, input.data()};
            SecBufferDesc d{SECBUFFER_VERSION, 4, b};
            auto rc = DecryptMessage(&ctx, &d, 0, nullptr);
            if (rc == SEC_E_INCOMPLETE_MESSAGE)
                break;
            if (rc == SEC_I_CONTEXT_EXPIRED) {
                input.clear();
                break;
            }
            check(rc == SEC_E_OK);
            size_t left = 0;
            for (auto &v : b) {
                if (v.BufferType == SECBUFFER_DATA)
                    result.append((char *)v.pvBuffer, v.cbBuffer);
                if (v.BufferType == SECBUFFER_EXTRA)
                    left = v.cbBuffer;
            }
            check(left < input.size());
            input.erase(0, input.size() - left);
        }
        return result;
    }
};
#elif defined(__APPLE__)
// Resolve Secure Transport from the system framework. Default trust validation remains enabled.
struct Channel {
    using Status = int32_t;
    using Ctx = void *;
    using Read = Status (*)(const void *, void *, size_t *);
    using Write = Status (*)(const void *, const void *, size_t *);
    template <class T> static T symbol(const char *name) {
        static void *lib =
            dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW | RTLD_LOCAL);
        check(lib != nullptr);
        auto p = dlsym(lib, name);
        check(p != nullptr, "Secure Transport unavailable");
        return reinterpret_cast<T>(p);
    }
    void (*release)(Ctx) = symbol<void (*)(Ctx)>("CFRelease");
    Ctx ctx = nullptr;
    Bytes input, output;
    Status (*readTLS)(Ctx, void *, size_t, size_t *) = symbol<decltype(readTLS)>("SSLRead");
    Status (*writeTLS)(Ctx, const void *, size_t,
                       size_t *) = symbol<decltype(writeTLS)>("SSLWrite");
    ~Channel() {
        if (ctx)
            release(ctx);
    }
    static Status pull(const void *p, void *b, size_t *n) {
        auto &s = ((Channel *)p)->input;
        size_t m = min(*n, s.size());
        memcpy(b, s.data(), m);
        s.erase(0, m);
        auto need = *n;
        *n = m;
        return m == need ? 0 : -9803;
    }
    static Status push(const void *p, const void *b, size_t *n) {
        auto &s = ((Channel *)p)->output;
        if (s.size() + *n > 262144)
            return -9800;
        s.append((const char *)b, *n);
        return 0;
    }
    void start(Socket &s, const string &hostname) {
        ctx = symbol<Ctx (*)(void *, int, int)>("SSLCreateContext")(nullptr, 1, 0);
        check(ctx != nullptr);
        check(symbol<Status (*)(Ctx, Read, Write)>("SSLSetIOFuncs")(ctx, pull, push) == 0);
        check(symbol<Status (*)(Ctx, const void *)>("SSLSetConnection")(ctx, this) == 0);
        check(symbol<Status (*)(Ctx, const char *, size_t)>("SSLSetPeerDomainName")(
                  ctx, hostname.data(), hostname.size()) == 0);
        check(symbol<Status (*)(Ctx, int)>("SSLSetProtocolVersionMin")(ctx, 8) == 0);
        auto step = symbol<Status (*)(Ctx)>("SSLHandshake");
        Reader r{s};
        for (int pass = 0; pass < 128; pass++) {
            int status = step(ctx);
            s.writeAll(output);
            output.clear();
            if (!status)
                return;
            check(status == -9803, "TLS handshake failed");
            r.more();
            input += r.data;
            r.data.clear();
        }
        throw runtime_error("TLS handshake too long");
    }
    Bytes encode(const Bytes &s) {
        if (!s.empty()) {
            size_t n = 0;
            check(writeTLS(ctx, s.data(), s.size(), &n) == 0 && n == s.size());
        }
        Bytes result;
        result.swap(output);
        return result;
    }
    Bytes decode(const Bytes &s) {
        input += s;
        check(input.size() < 262144);
        Bytes result;
        for (;;) {
            char buf[16384];
            size_t n = 0;
            auto status = readTLS(ctx, buf, sizeof(buf), &n);
            result.append(buf, n);
            if (status == -9803 || status == -9805)
                break;
            check(status == 0 && n);
        }
        return result;
    }
};
#else
struct Channel {
    void start(Socket &, const string &) { throw runtime_error("system TLS unavailable"); }
    Bytes encode(const Bytes &) { throw runtime_error("system TLS unavailable"); }
    Bytes decode(const Bytes &) { throw runtime_error("system TLS unavailable"); }
};
#endif
} // namespace tls

namespace feed {
string chunks(const string &s) {
    string out;
    for (size_t i = 0;;) {
        auto j = s.find("\r\n", i);
        check(j != s.npos && j > i && j - i <= 32);
        size_t n = 0;
        for (; i < j && s[i] != ';'; ++i) {
            auto v = string("0123456789abcdef").find(tolower((unsigned char)s[i]));
            check(v < 16 && n <= 4194304);
            n = n * 16 + v;
        }
        i = j + 2;
        check(n <= 4194304 - out.size() && i + n + 2 <= s.size() &&
              s.compare(i + n, 2, "\r\n") == 0);
        if (!n)
            return out;
        out.append(s, i, n);
        i += n + 2;
    }
}
string download(string url) {
    bool secure = url.substr(0, 8) == "https://";
    check(secure || url.substr(0, 7) == "http://", "expected HTTPS URL");
    for (unsigned char ch : url)
        check(ch > 32 && ch != 127 && ch != '#', "invalid subscription URL");
    auto start = secure ? 8 : 7;
    auto pos = url.find_first_of("/?", start);
    auto t = parseTarget(url.substr(start, pos - start), secure ? 443 : 80);
    check(secure || t.host == "127.0.0.1" || t.host == "::1", "HTTP only allowed on loopback");
    string resource = pos == url.npos ? "/" : url.substr(pos);
    if (resource.front() == '?')
        resource = "/" + resource;
    auto peer = dial(t);
    tls::Channel transport;
    if (secure)
        transport.start(peer, t.host);
    string request = "GET " + resource + " HTTP/1.1\r\nHost: " + t.authority() +
                     "\r\nUser-Agent: clash.meta (Ripple/0.2)\r\nAccept-Encoding: "
                     "identity\r\nConnection: close\r\n\r\n";
    peer.writeAll(secure ? transport.encode(request) : request);
    Reader r{peer};
    string payload;
    bool headers = false, chunked = false;
    size_t length = string::npos;
    for (;;) {
        check(Clock::now() < r.end, "subscription timeout");
        try {
            r.more();
        } catch (const runtime_error &e) {
            if (string(e.what()) == "EOF" && headers)
                break;
            throw;
        }
        payload += secure ? transport.decode(r.data) : r.data;
        r.data.clear();
        check(payload.size() <= 5 * 1024 * 1024, "subscription too large");
        if (!headers) {
            auto end = payload.find("\r\n\r\n");
            if (end == payload.npos) {
                check(payload.size() < 32768);
                continue;
            }
            istringstream h(payload.substr(0, end));
            string line;
            getline(h, line);
            auto v = split(line, ' ');
            check(v.size() >= 2 && v[1] == "200",
                  "subscription must return HTTP 200 without redirects");
            while (getline(h, line)) {
                auto [k, value] = field(line);
                k = lower(k);
                if (k == "content-length") {
                    check(length == string::npos);
                    length = num(value, 4194304);
                }
                if (k == "transfer-encoding") {
                    check(lower(value) == "chunked");
                    chunked = true;
                }
                if (k == "content-encoding")
                    check(lower(value) == "identity", "compressed feed unavailable");
            }
            check(!chunked || length == string::npos);
            headers = true;
            payload.erase(0, end + 4);
        }
        if (payload.size() >= length)
            break;
        if (chunked && payload.size() >= 7 &&
            payload.compare(payload.size() - 7, 7, "\r\n0\r\n\r\n") == 0)
            break;
    }
    check(headers && (length == string::npos || length == payload.size()),
          "incomplete subscription");
    return chunked ? chunks(payload) : payload;
}
} // namespace feed

namespace websocket {
Bytes acceptHash(const Bytes &key) {
    auto data = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    Bytes out(20, 0);
#ifdef _WIN32
    ss::Algorithm a(BCRYPT_SHA1_ALGORITHM);
    ss::good(BCryptHash(a.a, nullptr, 0, ss::raw(data), ULONG(data.size()), ss::raw(out), 20));
#elif defined(__APPLE__)
    CC_SHA1(data.data(), CC_LONG(data.size()), (unsigned char *)out.data());
#elif defined(RIPPLE_TEST_CRYPTO)
    check(EVP_Digest(data.data(), data.size(), (unsigned char *)out.data(), nullptr, EVP_sha1(),
                     nullptr) == 1);
#else
    throw runtime_error("SHA1 unavailable");
#endif
    return b64(out);
}
struct Stream {
    Bytes partial, control;
    bool continuation = false;
    void upgrade(Reader &r, tls::Channel *t, const Node &node) {
        string key = b64(ss::salt(16));
        Bytes req = "GET " + node.path + " HTTP/1.1\r\nHost: " + node.wsHost +
                    "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: "
                    "13\r\nSec-WebSocket-Key: " +
                    key + "\r\n\r\n";
        r.sock.writeAll(t ? t->encode(req) : req);
        string reply;
        while (reply.find("\r\n\r\n") == reply.npos) {
            check(reply.size() < 32768);
            r.more();
            reply += t ? t->decode(r.data) : r.data;
            r.data.clear();
        }
        auto end = reply.find("\r\n\r\n");
        partial = reply.substr(end + 4);
        istringstream in(reply.substr(0, end));
        string line;
        getline(in, line);
        check(line.substr(0, 12) == "HTTP/1.1 101");
        bool valid = false, up = false;
        while (getline(in, line)) {
            auto [k, v] = field(line);
            k = lower(k);
            if (k == "sec-websocket-accept")
                valid = v == acceptHash(key);
            if (k == "upgrade")
                up = lower(v) == "websocket";
            check(k != "sec-websocket-extensions");
        }
        check(valid && up, "websocket upgrade failed");
    }
    Bytes frame(Bytes data, int op = 2) {
        if (data.empty() && op == 2)
            return {};
        check(data.size() < 65536);
        auto mask = ss::salt(4);
        Bytes head = octets({128 + op});
        if (data.size() < 126)
            head += char(128 + data.size());
        else
            head += octets({254}) + be(int(data.size()));
        for (size_t i = 0; i < data.size(); i++)
            data[i] ^= mask[i % 4];
        return head + mask + data;
    }
    Bytes decode(const Bytes &data) {
        partial += data;
        Bytes out;
        size_t pos = 0;
        while (partial.size() - pos >= 2) {
            auto p = partial.data() + pos;
            int op = p[0] & 15;
            bool fin = p[0] & 128;
            check(!(p[0] & 112) && !(p[1] & 128));
            uint64_t len = p[1] & 127;
            size_t hdr = len == 126 ? 4 : len == 127 ? 10 : 2;
            if (partial.size() - pos < hdr)
                break;
            if (hdr > 2) {
                len = 0;
                for (size_t i = 2; i < hdr; i++)
                    len = len * 256 + uint8_t(p[i]);
            }
            check(len <= 65536);
            if (partial.size() - pos < hdr + len)
                break;
            if (op >= 8) {
                check(fin && len <= 125 && (op == 9 || op == 10));
                if (op == 9)
                    control += frame(Bytes(p + hdr, len), 10);
                check(control.size() <= 65536);
            } else {
                check(op == (continuation ? 0 : 2));
                continuation = !fin;
                out.append(p + hdr, len);
            }
            pos += hdr + len;
        }
        partial.erase(0, pos);
        return out;
    }
};
} // namespace websocket

struct Flow {
#ifdef RIPPLE_QUIC
    Bytes quicToken;
    ~Flow() {
        if (!quicToken.empty())
            RippleCloseQUIC(quicToken.data());
    }
#endif
    unique_ptr<websocket::Stream> ws;
    Bytes pushData(Bytes data) {
        if (ws)
            data = ws->frame(std::move(data));
        if (channel)
            return channel->encode(data);
        if (codec)
            return codec->encode(data);
        return data;
    }
    Bytes pullData(Bytes data) {
        if (channel)
            data = channel->decode(data);
        if (codec)
            return codec->decode(data);
        if (!ws)
            return data;
        auto result = ws->decode(data);
        if (!ws->control.empty()) {
            check(buf[0].size() < 131072);
            buf[0] += channel ? channel->encode(ws->control) : ws->control;
            ws->control.clear();
        }
        return result;
    }
    unique_ptr<tls::Channel> channel;
    unique_ptr<ss::Codec> codec;
    Socket client, remote;
    Bytes buf[2];
    bool eof[2]{}, sentFin[2]{};
    int vl = 0;
    Clock::time_point last = Clock::now();
    FD fd(int i) const { return i ? remote.fd : client.fd; }
    void open(const Config &c, string name, Target t) {
        if (name == "DIRECT") {
            remote = dial(t);
            return;
        }
        auto &n = c.nodes.at(name);
        auto &s = n.server;
#ifdef RIPPLE_QUIC
        if (n.type == "tuic" || n.type == "hysteria2") {
            Bytes token(32, 0);
            int port = RippleQUIC(n.type.c_str(), s.authority().c_str(), n.sni.c_str(),
                                  n.id.c_str(), n.pass.c_str(), n.obfs.c_str(),
                                  n.congestion.c_str(), t.authority().c_str(), token.data());
            if (port <= 0) {
                const char *reason = port == -1 ? "invalid UUID" :
                    port == -2 ? "client initialization failed" :
                    port == -4 ? "local relay setup failed" :
                    port == -5 ? "certificate hostname mismatch" :
                    port == -6 ? "certificate issuer not trusted" :
                    port == -7 ? "certificate verification failed" :
                    port == -8 ? "connection timed out" : "connection failed (cause unknown)";
                if (port != -3 || n.type != "hysteria2") cerr << (n.type + " QUIC: " + reason + "\n");
                throw runtime_error("QUIC connection failed");
            }
            auto link = dial({"127.0.0.1", port});
            link.writeAll(token);
            Reader auth{link};
            check(auth.byte() == 1);
            buf[1] = std::move(auth.data);
            quicToken = std::move(token);
            remote = std::move(link);
            return;
        }
#endif
        auto peer = dial(s);
        Reader r{peer};
        if (!n.sni.empty() || !n.path.empty()) {
            unique_ptr<tls::Channel> tlsClient;
            unique_ptr<websocket::Stream> websocket;
            if (!n.sni.empty()) {
                tlsClient = make_unique<tls::Channel>();
                tlsClient->start(peer, n.sni);
            }
            if (!n.path.empty()) {
                websocket = make_unique<websocket::Stream>();
                websocket->upgrade(r, tlsClient.get(), n);
            }
            Bytes greeting = n.type == "trojan"
                                 ? n.pass + "\r\n" + octets({1}) + t.addr() + be(t.port) + "\r\n"
                                 : octets({0}) + n.id + octets({0, 1}) + be(t.port) + t.addr(true);
            if (websocket)
                greeting = websocket->frame(std::move(greeting));
            peer.writeAll(tlsClient ? tlsClient->encode(greeting) : greeting);
            ws = std::move(websocket);
            channel = std::move(tlsClient);
            if (n.type == "vless")
                vl = 2;
        } else if (n.type == "ss") {
            auto a = make_unique<ss::Codec>(n.pass, n.id == "aes-128-gcm" ? 16 : 32);
            peer.writeAll(a->txsalt + a->encode(t.addr() + be(t.port)));
            codec = std::move(a);
        } else if (n.type == "http") {
            auto a = t.authority();
            peer.writeAll("CONNECT " + a + " HTTP/1.1\r\nHost: " + a + "\r\n" +
                          (n.user.empty() ? ""
                                          : "Proxy-Authorization: Basic " +
                                                b64(n.user + ":" + n.pass) + "\r\n") +
                          "\r\n");
            auto status = split(r.headers(), ' ');
            check(status.size() > 1 && status[1] == "200");
        } else if (n.type == "socks5") {
            bool auth = !n.user.empty();
            peer.writeAll(octets({5, 1, auth ? 2 : 0}));
            check(r.take(2) == octets({5, auth ? 2 : 0}));
            if (auth) {
                peer.writeAll(octets({1, int(n.user.size())}) + n.user +
                              octets({int(n.pass.size())}) + n.pass);
                check(r.take(2) == octets({1, 0}));
            }
            peer.writeAll(octets({5, 1, 0}) + t.addr() + be(t.port));
            check(r.take(3) == octets({5, 0, 0}));
            address(r);
            r.take(2);
        } else if (n.type == "vless") {
            peer.writeAll(octets({0}) + n.id + octets({0, 1}) + be(t.port) + t.addr(true));
            vl = 2;
        } else
            throw runtime_error("unsupported protocol");
        buf[1] = std::move(r.data);
        remote = std::move(peer);
    }
    short events(int i) {
        return short((!eof[i] && buf[i].size() < 32768 ? POLLIN : 0) |
                     (!buf[1 - i].empty() && !(i == 0 && vl) ? POLLOUT : 0));
    }
    bool pump(short a, short b) {
        short ev[] = {a, b};
        for (int i : {0, 1}) {
            int j = 1 - i;
            auto &out = buf[j];
            if (ev[i] & (POLLERR | POLLNVAL))
                return false;
            if ((ev[i] & POLLOUT) && !out.empty() && !(i == 0 && vl)) {
                int n = send(fd(i), out.data(), int(out.size()), 0);
                if (n > 0) {
                    out.erase(0, n);
                    last = Clock::now();
                } else if (!n || !pending())
                    return false;
            }
            if (!eof[i] && (ev[i] & (POLLIN | POLLHUP)) && buf[i].size() < 32768) {
                char tmp[65536];
                int n = recv(fd(i), tmp, (codec || channel || ws) ? 16384 : int(sizeof(tmp)), 0);
                if (n > 0) {
                    if (codec || channel || ws) {
                        try {
                            buf[i] += i ? pullData(Bytes(tmp, n)) : pushData(Bytes(tmp, n));
                        } catch (...) {
                            return false;
                        }
                    } else
                        buf[i].append(tmp, n);
                    last = Clock::now();
                    if (i && vl && buf[i].size() >= 2) {
                        if (buf[i][0] != 0)
                            return false;
                        vl = 2 + uint8_t(buf[i][1]);
                        if (buf[i].size() >= size_t(vl)) {
                            buf[i].erase(0, vl);
                            vl = 0;
                        }
                    }
                } else if (!n) {
                    if (i && (vl || (codec && (codec->want || !codec->partial.empty()))))
                        return false;
                    eof[i] = true;
                } else if (!pending())
                    return false;
            }
        }
        for (int i : {0, 1})
            if (eof[1 - i] && buf[1 - i].empty() && !sentFin[i]) {
                shutdown(fd(i), 1);
                sentFin[i] = true;
            }
        return !(sentFin[0] && sentFin[1]) && Clock::now() - last < chrono::minutes(10);
    }
};

#ifdef __APPLE__
#include <sys/kern_control.h>
#ifndef AF_SYS_CONTROL
#define AF_SYS_CONTROL 2
#endif
#ifndef SYSPROTO_CONTROL
#define SYSPROTO_CONTROL 2
#endif
#include <sys/ioctl.h>
#elif !defined(_WIN32)
#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/ioctl.h>
#endif
#include <random>
namespace tun {
// The caller owns routes. Do not capture the proxy's own upstream connection.
struct Device {
#ifdef _WIN32
    HMODULE lib = nullptr;
    using Handle = void *;
    Handle adapter = nullptr, session = nullptr;
    void(WINAPI *end)(Handle) = nullptr;
    void(WINAPI *release)(Handle) = nullptr;
    BYTE *(WINAPI *receive)(Handle, DWORD *) = nullptr;
    void(WINAPI *done)(Handle, BYTE *) = nullptr;
    BYTE *(WINAPI *allocate)(Handle, DWORD) = nullptr;
    void(WINAPI *transmit)(Handle, BYTE *) = nullptr;
    template <class T> T sym(const char *name) {
        auto p = GetProcAddress(lib, name);
        check(p != nullptr, "incompatible Wintun");
        return reinterpret_cast<T>(p);
    }
    void start() {
        wchar_t path[32768];
        auto n = GetModuleFileNameW(nullptr, path, 32768);
        check(n && n < 32768);
        wstring p(path, n);
        p.resize(p.find_last_of(L"\\/") + 1);
        p += L"wintun.dll";
        lib = LoadLibraryExW(p.c_str(), nullptr,
                             LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR);
        check(lib != nullptr, "put official x64 wintun.dll beside Ripple.exe");
        auto create = sym<Handle(WINAPI *)(LPCWSTR, LPCWSTR, const GUID *)>("WintunCreateAdapter");
        auto begin = sym<Handle(WINAPI *)(Handle, DWORD)>("WintunStartSession");
        release = sym<decltype(release)>("WintunCloseAdapter");
        end = sym<decltype(end)>("WintunEndSession");
        receive = sym<decltype(receive)>("WintunReceivePacket");
        done = sym<decltype(done)>("WintunReleaseReceivePacket");
        allocate = sym<decltype(allocate)>("WintunAllocateSendPacket");
        transmit = sym<decltype(transmit)>("WintunSendPacket");
        adapter = create(L"Ripple", L"Ripple", nullptr);
        check(adapter != nullptr, "cannot create Wintun adapter (administrator required)");
        session = begin(adapter, 0x400000);
        check(session != nullptr, "Wintun session failed");
        cerr << "Adapter: Ripple\n";
    }
    ~Device() {
        if (session)
            end(session);
        if (adapter)
            release(adapter);
        if (lib)
            FreeLibrary(lib);
    }
    Bytes readPacket() {
        DWORD n;
        auto data = receive(session, &n);
        if (!data) {
            check(GetLastError() == ERROR_NO_MORE_ITEMS, "Wintun read failed");
            return {};
        }
        Bytes b((char *)data, n);
        done(session, data);
        return b;
    }
    void emit(const Bytes &s) {
        if (auto b = allocate(session, DWORD(s.size()))) {
            memcpy(b, s.data(), s.size());
            transmit(session, b);
        }
    }
#else
    Socket dev;
    void start() {
#ifdef __APPLE__
        dev = Socket(socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL));
        ctl_info info{};
        strcpy(info.ctl_name, "com.apple.net.utun_control");
        check(ioctl(dev.fd, CTLIOCGINFO, &info) == 0, "utun control unavailable");
        sockaddr_ctl addr{};
        addr.sc_len = sizeof(addr);
        addr.sc_family = AF_SYSTEM;
        addr.ss_sysaddr = AF_SYS_CONTROL;
        addr.sc_id = info.ctl_id;
        check(connect(dev.fd, (sockaddr *)&addr, sizeof(addr)) == 0, "utun requires privileges");
        char name[64]{};
        socklen_t n = sizeof(name);
        check(getsockopt(dev.fd, SYSPROTO_CONTROL, 2, name, &n) == 0);
        cerr << "Adapter: " << name << "\n";
#else
#ifdef RIPPLE_TEST_FD
        dev = Socket(atoi(getenv("RIPPLE_TEST_FD")));
#else
        dev = Socket(::open("/dev/net/tun", O_RDWR));
        ifreq req{};
        req.ifr_flags = IFF_TUN | IFF_NO_PI;
        strcpy(req.ifr_name, "ripple%d");
        check(ioctl(dev.fd, TUNSETIFF, &req) == 0, "TUN device or privileges unavailable");
        cerr << "Adapter: " << req.ifr_name << "\n";
#endif
#endif
        dev.nonblock();
    }
    Bytes readPacket() {
        char b[65540];
        int n = ::read(dev.fd, b, sizeof(b));
        if (n < 0 && pending())
            return {};
        check(n > 0, "TUN read failed");
#ifdef __APPLE__
        return n >= 4 ? Bytes(b + 4, n - 4) : Bytes();
#else
        return Bytes(b, n);
#endif
    }
    void emit(Bytes s) {
#ifdef __APPLE__
        s = octets({0, 0, 0, AF_INET}) + s;
#endif
        auto n = ::write(dev.fd, s.data(), s.size());
        if (n < 0 && !pending())
            throw runtime_error("TUN write failed");
    }
#endif
};
uint32_t get32(const char *p) { return uint32_t(u16(p)) << 16 | u16(p + 2); }
Bytes put32(uint32_t n) { return be(n >> 16) + be(n & 65535); }
int checksum(const Bytes &s) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < s.size(); i += 2)
        sum += u16(s.data() + i);
    if (s.size() % 2)
        sum += uint8_t(s.back()) << 8;
    while (sum >> 16)
        sum = (sum & 65535) + (sum >> 16);
    return (~sum) & 65535;
}
struct Stream {
    Socket sock;
    Bytes ip, ports, output, reply, pendingPacket;
    uint32_t next = 0, ack = 0;
    int retries = 0, window = 0;
    bool halfClosed = false, negotiated = false, established = false, finIn = false, finOut = false,
         closed = false;
    Clock::time_point last = Clock::now(), sent = last;
    Bytes packet(int flags, Bytes body = {}) {
        Bytes t =
            ports + put32(next) + put32(ack) + octets({80, flags}) + be(16384) + Bytes(4, 0) + body;
        t.replace(16, 2, be(checksum(ip + be(6) + be(int(t.size())) + t)));
        Bytes h = octets({69, 0}) + be(int(t.size() + 20)) + be(0) + be(0x4000) + octets({64, 6}) +
                  be(0) + ip;
        h.replace(10, 2, be(checksum(h)));
        return h + t;
    }
    void sendSegment(Device &d, int flags, Bytes body = {}) {
        pendingPacket = packet(flags, body);
        d.emit(pendingPacket);
        next += uint32_t(body.size()) + ((flags & 3) != 0);
        sent = Clock::now();
        retries = 0;
    }
    void input(Device &d, const Bytes &b, int off) {
        auto tcp = b.data() + 20;
        int flags = uint8_t(tcp[13]);
        if (flags & 4) {
            closed = true;
            return;
        }
        if (flags & 2) {
            if (!established && !pendingPacket.empty())
                d.emit(pendingPacket);
            return;
        }
        if (!negotiated || !(flags & 16))
            return;
        last = Clock::now();
        if (get32(tcp + 8) == next) {
            pendingPacket.clear();
            established = true;
        }
        if (!established)
            return;
        window = u16(tcp + 14);
        if (b.size() == size_t(off) && !(flags & 1))
            return;
        if (get32(tcp + 4) == ack && !finIn && output.size() + b.size() - off <= 65536) {
            output += b.substr(off);
            ack += uint32_t(b.size() - off);
            if (flags & 1) {
                finIn = true;
                ack++;
            }
        }
        d.emit(packet(16));
    }
    bool tick(Device &d) {
        auto now = Clock::now();
        if (closed || (finIn && finOut && pendingPacket.empty()))
            return false;
        if (now - last > chrono::seconds(established ? 300 : 15))
            throw runtime_error("expired");
        if (!output.empty()) {
            int n = send(sock.fd, output.data(), int(output.size()), 0);
            if (n > 0)
                output.erase(0, n);
            else
                check(n < 0 && pending());
        } else if (finIn && !halfClosed) {
            shutdown(sock.fd, 1);
            halfClosed = true;
        }
        if (!negotiated) {
            char tmp[12];
            int n = recv(sock.fd, tmp, int(12 - reply.size()), 0);
            if (n > 0)
                reply.append(tmp, n);
            else
                check(n < 0 && pending());
            if (reply.size() == 12) {
                check(reply.substr(0, 4) == octets({5, 0, 5, 0}));
                negotiated = true;
                sendSegment(d, 18);
            }
            return true;
        }
        if (!pendingPacket.empty()) {
            if (now - sent > chrono::milliseconds(350 << min(4, retries))) {
                check(++retries <= 6);
                d.emit(pendingPacket);
                sent = now;
            }
            return true;
        }
        if (established && window && !finOut) {
            char data[536];
            int n = recv(sock.fd, data, min(window, 536), 0);
            if (n > 0)
                sendSegment(d, 24, Bytes(data, n));
            else if (n == 0) {
                finOut = true;
                sendSegment(d, 17);
            } else
                check(pending());
        }
        return true;
    }
};
void run(Device &d, int port) {
    map<string, Stream> sessions;
    mt19937 rng(random_device{}());
    while (!stopping) {
        bool busy = false;
        for (int k = 0; k < 64; k++) {
            Bytes b = d.readPacket();
            if (b.empty())
                break;
            busy = true;
            if (b.size() < 40 || b[0] != 69 || b[9] != 6 || (u16(b.data() + 6) & 0x3fff) ||
                u16(b.data() + 2) != int(b.size()) || checksum(b.substr(0, 20)))
                continue;
            int off = 20 + 4 * (uint8_t(b[32]) >> 4);
            if (off < 40 || off > int(b.size()))
                continue;
            if (checksum(b.substr(12, 8) + be(6) + be(int(b.size()) - 20) + b.substr(20)))
                continue;
            string key = b.substr(12, 12);
            auto it = sessions.find(key);
            if (it != sessions.end()) {
                it->second.input(d, b, off);
                continue;
            }
            if ((b[33] & 23) != 2 || sessions.size() >= 512)
                continue;
            Stream f;
            f.ip = b.substr(16, 4) + b.substr(12, 4);
            f.ports = b.substr(22, 2) + b.substr(20, 2);
            f.ack = get32(b.data() + 24) + 1;
            f.next = rng();
            try {
                f.sock = dial({"127.0.0.1", port});
                f.output = octets({5, 1, 0, 5, 1, 0, 1}) + b.substr(16, 4) + b.substr(22, 2);
                sessions.emplace(key, std::move(f));
            } catch (...) {
                d.emit(f.packet(20));
            }
        }
        for (auto i = sessions.begin(); i != sessions.end();) {
            bool keep = false;
            try {
                keep = i->second.tick(d);
            } catch (exception &) {
                d.emit(i->second.packet(20));
            }
            if (keep)
                ++i;
            else
                i = sessions.erase(i);
        }
        if (!busy)
            this_thread::sleep_for(chrono::milliseconds(sessions.empty() ? 10 : 2));
    }
}
} // namespace tun

namespace core {
atomic<int> active{0};
atomic<uint64_t> failures{0}, accepted{0}, rr{0};
mutex confLock, queueLock;
condition_variable ready;
shared_ptr<Config> current;
string path, pinned;
map<string, string> selected;
struct Job {
    Socket s;
    bool api;
};
deque<Job> jobs;
vector<unique_ptr<Flow>> fresh;
shared_ptr<Config> snapshot() {
    lock_guard<mutex> l(confLock);
    return current;
}
void reload() {
    static mutex updating;
    lock_guard<mutex> update(updating);
    auto c = make_shared<Config>(load(path));
    check(pinned.empty() || (c->mode == "global" && c->nodes.count(pinned)),
          "selected node missing");
    lock_guard<mutex> l(confLock);
    if (current)
        check(current->port == c->port && current->api == c->api &&
                  current->workers == c->workers && current->tun == c->tun,
              "restart required");
    for (auto i = selected.begin(); i != selected.end();) {
        auto g = c->groups.find(i->first);
        if (g == c->groups.end() || g->second.type != "select" ||
            find(g->second.names.begin(), g->second.names.end(), i->second) ==
                g->second.names.end())
            i = selected.erase(i);
        else
            ++i;
    }
    current = c;
}
vector<string> choices(const Config &c, string action) {
    if (!c.groups.count(action))
        return {action};
    auto g = c.groups.at(action);
    if (g.type == "select" || g.type == "url-test") {
        lock_guard<mutex> l(confLock);
        auto p = selected.find(action);
        if (current.get() == &c && p != selected.end())
            return {p->second};
        return {g.type == "url-test" ? "REJECT" : g.names.front()};
    }
    if (g.type == "load-balance")
        return {g.names[rr++ % g.names.size()]};
    return g.names;
}
// Measure a complete HTTP exchange via each candidate. Never probe a built-in direct route.
void refreshLoop() {
    while (!stopping) {
        auto cfg = snapshot();
        int ticks = cfg->refresh ? cfg->refresh * 4 : 4;
        while (!stopping && ticks-- && snapshot() == cfg)
            this_thread::sleep_for(chrono::milliseconds(250));
        if (!stopping && cfg->refresh && snapshot() == cfg)
            try {
                reload();
            } catch (exception &) {
                cerr << "Subscription refresh failed, keeping active configuration\n";
            }
    }
}
void probeLoop() {
    shared_ptr<Config> last;
    map<string, Clock::time_point> due;
    while (!stopping) {
        auto c = snapshot();
        if (last != c) {
            due.clear();
            last = c;
        }
        for (auto &[name, g] : c->groups) {
            if (g.type != "url-test" || Clock::now() < due[name])
                continue;
            auto best = Clock::duration::max();
            string winner = "REJECT";
            for (auto &n : g.names) {
                if (stopping || snapshot() != c)
                    break;
                try {
                    auto start = Clock::now();
                    Flow f;
                    f.open(*c, n, g.target);
                    f.remote.writeAll(f.pushData("GET " + g.resource +
                                                 " HTTP/1.1\r\nHost: " + g.target.authority() +
                                                 "\r\nConnection: close\r\n\r\n"));
                    Reader r{f.remote};
                    Bytes response = f.buf[1];
                    while (response.size() < 32768) {
                        r.more();
                        response += f.pullData(r.data);
                        r.data.clear();
                        if (!f.buf[0].empty()) {
                            f.remote.writeAll(f.buf[0]);
                            f.buf[0].clear();
                        }
                        if (f.vl) {
                            if (response.size() < 2)
                                continue;
                            check(response[0] == 0);
                            size_t len = 2 + uint8_t(response[1]);
                            if (response.size() < len)
                                continue;
                            response.erase(0, len);
                            f.vl = 0;
                        }
                        if (response.find("\r\n") != response.npos)
                            break;
                    }
                    check(response.substr(0, 7) == "HTTP/1." && response.size() >= 12 &&
                          response[9] == '2');
                    auto elapsed = Clock::now() - start;
                    if (elapsed < best) {
                        best = elapsed;
                        winner = n;
                    }
                } catch (exception &) {
                }
            }
            {
                lock_guard<mutex> l(confLock);
                if (c == current)
                    selected[name] = winner;
            }
            due[name] = Clock::now() + chrono::seconds(g.interval);
        }
        this_thread::sleep_for(chrono::milliseconds(200));
    }
}

string json(string s) {
    string o = "\"";
    for (unsigned char ch : s) {
        if (ch == '"' || ch == '\\')
            o += '\\';
        if (ch >= 32)
            o += ch;
    }
    return o + "\"";
}
void api(Socket &s, shared_ptr<Config> c) {
    Reader r{s};
    istringstream in(r.headers());
    string line;
    getline(in, line);
    auto a = split(trim(line), ' ');
    check(a.size() == 3);
    bool auth = false;
    while (getline(in, line) && line != "\r") {
        auto [k, v] = field(line);
        if (lower(k) == "authorization" && v == "Bearer " + c->secret)
            auth = true;
    }
    auto reply = [&](string status, string body) {
        s.writeAll("HTTP/1.1 " + status +
                   "\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " +
                   to_string(body.size()) + "\r\n\r\n" + body);
    };
    if (!auth)
        return reply("401 Unauthorized", "{}");
    try {
        if (a[0] == "GET" && a[1] == "/stats")
            return reply("200 OK", "{\"active\":" + to_string(active.load()) +
                                       ",\"accepted\":" + to_string(accepted.load()) +
                                       ",\"failed\":" + to_string(failures.load()) + "}");
        if (a[0] == "GET" && a[1] == "/proxies") {
            string body = "{";
            for (auto &p : c->groups) {
                if (body.size() > 1)
                    body += ",";
                body += json(p.first) + ":{\"type\":" + json(p.second.type) + ",\"all\":[";
                bool first = true;
                for (auto &n : p.second.names) {
                    if (!first)
                        body += ",";
                    body += json(n);
                    first = false;
                }
                body += "]";
                if (p.second.type == "select" || p.second.type == "url-test")
                    body += ",\"now\":" + json(choices(*c, p.first)[0]);
                body += "}";
            }
            return reply("200 OK", body + "}");
        }
        if (a[0] == "POST" && a[1] == "/reload") {
            reload();
            return reply("200 OK", "{}");
        }
        auto v = split(a[1], '/');
        for (auto &part : v)
            part = unescape(part);
        if (a[0] == "PUT" && v.size() == 4 && v[1] == "select") {
            auto &g = c->groups.at(v[2]);
            check(g.type == "select" &&
                  find(g.names.begin(), g.names.end(), v[3]) != g.names.end());
            {
                lock_guard<mutex> l(confLock);
                check(c == current);
                selected[v[2]] = v[3];
            }
            return reply("200 OK", "{}");
        }
        reply("404 Not Found", "{}");
    } catch (exception &) {
        reply("400 Bad Request", "{}");
    }
}
void connectFlow(Flow &f, Target t) {
    auto c = snapshot();
    for (auto &n : choices(*c, pinned.empty() ? c->route(t) : pinned)) {
        if (n == "REJECT")
            break;
        try {
            f.open(*c, n, t);
            return;
        } catch (exception &) {
            if (stopping)
                break;
        }
    }
    throw runtime_error("unavailable");
}
void worker() {
    while (!stopping) {
        Job j;
        {
            unique_lock<mutex> l(queueLock);
            ready.wait_for(l, chrono::milliseconds(200), [] { return stopping || !jobs.empty(); });
            if (stopping)
                return;
            if (jobs.empty())
                continue;
            j = std::move(jobs.front());
            jobs.pop_front();
        }
        auto f = make_unique<Flow>();
        f->client = std::move(j.s);
        Request q;
        try {
            if (j.api) {
                api(f->client, snapshot());
                continue;
            }
            Reader r{f->client};
            handshake(r, q);
            connectFlow(*f, q.target);
            if (q.kind == Kind::Socks)
                f->client.writeAll(octets({5, 0, 0, 1, 0, 0, 0, 0, 0, 0}));
            else if (q.kind == Kind::Connect)
                f->client.writeAll("HTTP/1.1 200 Connection Established\r\n\r\n");
            f->buf[0] = f->pushData(std::move(q.payload));
            f->last = Clock::now();
            lock_guard<mutex> l(queueLock);
            fresh.push_back(std::move(f));
        } catch (exception &) {
            if (j.api)
                continue;
            failures++;
            active--;
            try {
                if (q.kind == Kind::Socks)
                    f->client.writeAll(octets({5, 1, 0, 1, 0, 0, 0, 0, 0, 0}));
                else if (q.kind != Kind::Unknown)
                    f->client.writeAll("HTTP/1.1 502 Bad Gateway\r\nContent-Length: "
                                       "0\r\nConnection: close\r\n\r\n");
            } catch (...) {
            }
        }
    }
}
void acceptSome(FD fd, bool admin) {
    for (int i = 0; i < 48; i++) {
        Socket s(accept(fd, nullptr, nullptr));
        if (s.fd == invalid)
            return;
        s.nonblock();
        auto c = snapshot();
        {
            lock_guard<mutex> l(queueLock);
            if (jobs.size() >= 256 || (!admin && active >= c->limit))
                continue;
            if (!admin) {
                active++;
                accepted++;
            }
            jobs.push_back({std::move(s), admin});
        }
        ready.notify_one();
    }
}
void run() {
    auto c = snapshot();
    Socket local = listener(c->port), controller;
    if (c->api)
        controller = listener(c->api);
    tun::Device device;
    if (c->tun)
        device.start();
    vector<thread> workers;
    vector<unique_ptr<Flow>> flows;
    vector<Event> events;
    auto finish = [&] {
        stopping = 1;
        ready.notify_all();
        for (auto &w : workers)
            if (w.joinable())
                w.join();
    };
    try {
        workers.emplace_back(probeLoop);
        workers.emplace_back(refreshLoop);
        if (c->tun)
            workers.emplace_back([&] {
                try {
                    tun::run(device, c->port);
                } catch (exception &e) {
                    cerr << e.what() << "\n";
                    stopping = 1;
                }
            });
        for (int i = 0; i < c->workers; i++)
            workers.emplace_back(worker);
        cerr << "Ripple listening on 127.0.0.1:" << c->port << "\n";
        auto scan = Clock::now();
        while (!stopping) {
            {
                lock_guard<mutex> l(queueLock);
                for (auto &f : fresh)
                    flows.push_back(std::move(f));
                fresh.clear();
            }
            events.clear();
            events.push_back({local.fd, POLLIN, 0});
            if (c->api)
                events.push_back({controller.fd, POLLIN, 0});
            auto base = events.size();
            for (auto &f : flows)
                for (int i : {0, 1})
                    events.push_back({f->fd(i), f->events(i), 0});
            int n = poll(events.data(), int(events.size()), 10);
            if (n < 0) {
                if (pending())
                    continue;
                throw runtime_error("poll failed");
            }
            if (events[0].revents & POLLIN)
                acceptSome(local.fd, false);
            if (c->api && (events[1].revents & POLLIN))
                acceptSome(controller.fd, true);
            bool expire = Clock::now() >= scan;
            if (expire)
                scan = Clock::now() + chrono::seconds(1);
            for (size_t i = flows.size(); i-- > 0;) {
                auto p = &events[base + 2 * i];
                if (!expire && !p[0].revents && !p[1].revents)
                    continue;
                if (!flows[i]->pump(p[0].revents, p[1].revents)) {
                    active--;
                    swap(flows[i], flows.back());
                    flows.pop_back();
                }
            }
        }
    } catch (...) {
        finish();
        throw;
    }
    finish();
}
} // namespace core
int main(int argc, char **argv) {
#ifdef _WIN32
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w))
        return 2;
#else
    signal(SIGPIPE, SIG_IGN);
#endif
    signal(SIGINT, [](int) { stopping = 1; });
    signal(SIGTERM, [](int) { stopping = 1; });
    try {
        if (argc < 2) {
            cerr << "Ripple CONFIG.yaml [--check | --list | --use NODE | --route HOST:PORT]\n";
            return 1;
        }
        core::path = argv[1];
        core::reload();
        auto c = core::snapshot();
        if (argc == 3 && string(argv[2]) == "--check") {
            cout << "OK: " << c->nodes.size() << " proxies, " << c->rules.size() << " rules\n";
            return 0;
        }
        if (argc == 4 && string(argv[2]) == "--route") {
            cout << c->route(parseTarget(argv[3])) << "\n";
            return 0;
        }
        if (argc == 3 && string(argv[2]) == "--list") {
            for (auto &[name, node] : c->nodes)
                cout << node.type << "\t" << name << "\n";
            return 0;
        }
        if (argc == 4 && string(argv[2]) == "--use") {
            check(c->nodes.count(argv[3]), "unknown node");
            check(c->mode == "global", "--use requires global mode");
            core::pinned = argv[3];
        } else
            check(argc == 2, "invalid arguments");
        core::run();
    } catch (exception &e) {
        cerr << e.what() << "\n";
        return 1;
    }
}
