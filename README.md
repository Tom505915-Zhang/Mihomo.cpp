# Ripple 0.3 · 可选 QUIC 传输

## macOS / Linux 构建增强版

安装 Go 1.25.5 或更高版本和系统 C++17 编译器。macOS 使用 Xcode 命令行工具。第一次构建需要下载 go.mod 锁定的模块。Windows x64 使用 Go、MinGW-w64 GCC 和 PowerShell 执行 ./build-quic.ps1。

~~~sh
sh build-quic.sh
./ripple-quic subscription.yaml --check
./ripple-quic remote.yaml --list
./ripple-quic remote.yaml --use '节点名称'
~~~

remote.yaml 需要提前设置 RIPPLE_URL，方法见下方。已有本地订阅时，可把 subscription.yaml 复制为 local.yaml，将 subscription-file 指向实际文件，再把命令中的 remote.yaml 换成 local.yaml。不要把个人订阅覆盖到受版本控制的 nodes.txt。

增强版支持 Hysteria2（hy2 别名）和 TUIC v5 的 TCP 转发。普通版仍只需 Ripple.cpp。增强版把 quic/main.go 和依赖打成静态库再链接进同一可执行文件，无需另装 Go 运行环境。底层使用 UDP 通信，应用端仍只接受 TCP。每条 TCP 连接单独建立 QUIC 会话，经本机一次性认证的回环连接交给事件循环。当前没有跨连接复用，完整 TCP 半关闭语义也未验证。订阅中的 VLESS REALITY 仍不支持。

使用 `./ripple-quic local.yaml --list >/dev/null` 仅查看标准错误中的导入诊断。按协议和原因组合统计，每个被拒条目只计一次。URI 的 `insecure`、`allowInsecure`、`allow_insecure` 为同一开关，重复指定会拒绝。上述开关和 Hysteria2 的 `fastopen` 接受 `0/1` 或 `false/true`。请求跳过校验或启用快速打开时，程序会提示并忽略该请求，仍使用正常握手和证书验证。YAML 的 `skip-cert-verify` 只接受 `false`。未知参数会标出字段名，重复的拥塞控制或 UDP 转发模式字段也会拒绝。列表阶段不发起节点握手。用 `./ripple-quic local.yaml --use "节点名"` 启动后，在另一终端执行 `curl --noproxy "" -x http://127.0.0.1:7890 --max-time 20 https://ipinfo.io/json` 触发连接。首个终端会报告主机名不匹配、签发机构不受信、其他证书错误或连接超时。未能归类的连接失败不能据此判定为协议错误。构建后用 `python3 quic/options_test.py` 离线验证。

Hysteria2 连接失败时自动向标准错误输出一行阶段诊断。用 `RIPPLE_QUIC_DEBUG=1 ./ripple-quic local.yaml --use "节点名"` 也记录成功连接。每行带进程内连接编号和耗时。诊断不输出地址、凭据、请求头、证书内容或服务端自由文本。

- DNS 的 `ip-literal` 表示直接使用 IP。UDP 的 `socket-connected` 只表示本地套接字已连接，不能证明对端有响应。
- QUIC 的 `started` 表示已发起握手，`complete` 表示握手完成。TLS 的 `verified` 表示证书链及主机名已通过校验。`not-observed` 表示没有观察到结果。
- HTTP3-auth 的 `accepted(233)` 表示服务端接受认证。`rejected(404)` 表示返回了非成功状态，单凭这个状态不能断定密码错误。握手超时也不能证明认证失败。
- error 尽可能保留系统错误号、QUIC 传输层或应用层错误码、HTTP/3 错误码和超时类型。无法分类时只记录底层错误类型。

使用 TLS 1.3 和 h3，验证系统信任链及主机名。需要自签名证书、跳过验证、端口跳跃或特殊 ALPN 的条目不适用。不要通过删除原有安全参数来强行导入节点。可用的简化配置如下，替换为自己的节点后再连接。

~~~yaml
mode: global
global: HY
proxies:
  - name: HY
    type: hysteria2
    server: server.example
    port: 443
    password: REPLACE_ME
    sni: server.example
  - name: TU
    type: tuic
    server: server.example
    port: 443
    uuid: 01000000-0000-0000-0000-000000000000
    password: REPLACE_ME
    congestion-controller: bbr
    sni: server.example
~~~

Linux 上构建后执行 (cd quic && go test -buildvcs=false -count=1 -v .) 可复测本地 QUIC 对端和证书拒绝行为。需要 Python 3 和 openssl。测试对端和客户端使用同一库，未验证第三方节点。增强版依赖 [sing-quic v0.7.1](https://github.com/SagerNet/sing-quic/tree/v0.7.1)（GPL-3.0-or-later），其他依赖见 quic/go.mod 和 go.sum。本次仅提交源码，不附带增强版二进制。

## 普通版

本仓库是独立实现，仅兼容部分 Clash 配置。请先按下方命令编译。Windows MinGW 使用 g++ -std=c++17 -O2 -pthread Ripple.cpp -o ripple.exe -lws2_32 -lbcrypt -lsecur32。

### macOS 快速开始

~~~zsh
/usr/bin/clang++ -std=c++17 -O2 -pthread Ripple.cpp -o ripple
read -rs 'RIPPLE_URL?订阅 HTTPS 地址：'
echo
export RIPPLE_URL
./ripple remote.yaml --list
./ripple remote.yaml --use '节点名称'
~~~

把最后的名称换成列表中的完整节点名。第二个终端使用 curl --proxy http://127.0.0.1:7890 https://example.com/ 测试。退出后可用 unset RIPPLE_URL 清除当前终端的环境变量。不要提交自己的订阅链接或节点文件。

remote.yaml 使用系统 TLS 直接请求订阅。只接受 HTTPS 或本机回环 HTTP，要求最终地址直接返回 200，暂不跟随跳转、不解压 gzip，正文最多 4 MiB。Linux 普通构建没有 HTTPS 下载能力，可用本地 subscription-file。每次启动和 --list 都重新请求，不写入磁盘。subscription-interval 以秒计，最小 60，示例每小时刷新。第一次加载失败会退出，运行中刷新失败继续使用旧配置。

支持逐行 URI、Base64 URI 列表和简化 YAML 的 proxies 列表。远程规则、管理端口和 TUN 设置不会生效。订阅内不支持的条目会跳过并报告数量，所有条目均不可用时拒绝更新。节点的 udp 标志不启用 UDP 转发。--use 仅用于 global 模式，刷新时所选节点消失会拒绝更新。select 组在成功重载后保留仍然存在的选择。


这是一个可测试的早期版本。Linux x64 版用于本地验证。源码为 Ripple.cpp，普通运行不加载第三方库。文件名和配置均区分大小写。

## 先试本地代理

在仓库目录内打开两个终端。Windows PowerShell 第一个窗口运行以下命令。

~~~powershell
.\ripple.exe direct.yaml
~~~

macOS Apple Silicon 对应命令如下。若系统阻止运行，可用下方源码编译命令在本机生成程序。

~~~sh
chmod +x ripple-mac
./ripple-mac direct.yaml
~~~

Linux 运行 ./ripple direct.yaml。第二个窗口用 Windows 的 curl.exe 或 macOS 的 curl 指定本机代理。

~~~powershell
curl.exe --proxy http://127.0.0.1:7890 https://example.com/
curl.exe --proxy socks5h://127.0.0.1:7890 https://example.com/
~~~

direct.yaml 只测试本地转发，出口仍是本机网络。不会设置系统代理或自动修改路由。用 Ctrl+C 退出。首次测试不需要管理员权限。

## 使用自己的节点

- example.yaml 演示基于规则的分流。示例端口 1080 与 8080 仅代表本机已有服务，需要换成自己的地址和端口。Proxy 默认选列表首项。
- subscription.yaml 读取同目录 nodes.txt，可以换成逐行 URI 或其整体 Base64 编码。示例里的星号按名称排序展开全部节点，因此默认使用名称排在最前的节点。需要固定出口时将 global 改成某个节点名。远程订阅见上方 remote.yaml。请勿上传或分享含有真实凭据的文件。
- 配置仅支持简化 YAML。推荐使用多行块和独立注释行。内联映射中的字符值不能含逗号。未知字段和不支持的节点会使整个配置失败。先执行下列命令。--route 只打印规则目标，不测试连通性。

~~~powershell
.\ripple.exe example.yaml --check
.\ripple.exe example.yaml --route example.com:443
.\ripple.exe subscription.yaml --check
.\ripple.exe subscription.yaml
~~~

可把下面的任一节点替换到 example.yaml 的 proxies 下，并在代理组里修改对应名称。示例保留域名无法用于真实转发。

~~~yaml
proxies:
  - name: my-ss
    type: ss
    server: proxy.example
    port: 443
    cipher: aes-256-gcm
    password: REPLACE_ME
  - name: my-vless
    type: vless
    server: proxy.example
    port: 443
    uuid: 00000000-0000-0000-0000-000000000000
    tls: true
    servername: proxy.example
    network: ws
    ws-opts:
      path: /socket
      headers:
        Host: proxy.example
  - name: my-trojan
    type: trojan
    server: proxy.example
    port: 443
    sni: proxy.example
    password-sha224: REPLACE_WITH_56_HEX_DIGITS
~~~

- Windows 用 Schannel 和 BCrypt。Trojan 需在本地预先计算密码的 SHA-224 小写十六进制值，和密码一样保密。可在装了 Python 的机器上用 python -c "import getpass,hashlib;print(hashlib.sha224(getpass.getpass().encode()).hexdigest())"。Windows 不接受带明文密码的 Trojan URI。
- macOS 用 Secure Transport 和 CommonCrypto。Trojan 也接受 password 字段。SS 运行时查找系统 GCM 符号，缺失时会拒绝配置。macOS 编译会对旧 SS 协议规定的 MD5 派生过程发出弃用警告。
- SS 仅支持 aes-128-gcm 与 aes-256-gcm。VLESS 支持 TCP 和 WS，默认无 TLS，建议显式设置 tls: true。Trojan 必须开启 TLS。WS 支持二进制帧，单帧最多 64 KiB。不支持跳过证书验证。HTTP 和 SOCKS5 上游支持 username 和 password，链路本身不加密。Linux 发布版仅支持 HTTP、SOCKS5、明文 VLESS TCP 和直连。
- 入站仅监听 127.0.0.1，无用户认证。混合端口支持 SOCKS5 CONNECT、HTTP CONNECT 和普通 HTTP 绝对 URI。普通 HTTP 请求要求对端关闭连接，不适用于管线化多请求。TLS 隧道不解密终端流量。
- 规则按顺序匹配 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、DST-PORT、IP-CIDR、IP-CIDR6、MATCH。CIDR 仅匹配 IP 字面量，不为规则查询域名。域名交给上游或直连时交给系统 DNS。无匹配规则时拒绝。mode 可取 rule、global 或 direct。
- 组支持 select、fallback、load-balance 和 url-test，不支持嵌套。fallback 在建立上游连接或握手失败时依次尝试，不能发现已建立后发生的所有协议错误。只有规则或列表显式写了 DIRECT 才会使用直连。load-balance 按连接轮询。url-test 需要显式提供 http:// 开头的 url 和可选 interval 秒数，默认 300 秒。程序通过各候选节点依次发出 GET，选择返回 2xx 最快的节点。初次测速完成前、全部失败时拒绝转发。只使用你允许访问的无敏感信息测试地址。

## 本机管理

在配置顶层加 external-controller: 127.0.0.1:9090 和 secret: 后跟自己生成的长随机值，至少 12 字节。默认不开放。以下是本程序的简化接口，不能直接替代完整 Clash API。PowerShell 示例假定已将密钥设在当前窗口的 RIPPLE_SECRET 中。

~~~powershell
$headers = @{Authorization = "Bearer $env:RIPPLE_SECRET"}
Invoke-RestMethod http://127.0.0.1:9090/stats -Headers $headers
Invoke-RestMethod http://127.0.0.1:9090/proxies -Headers $headers
Invoke-RestMethod http://127.0.0.1:9090/select/Proxy/local-socks -Method Put -Headers $headers
Invoke-RestMethod http://127.0.0.1:9090/reload -Method Post -Headers $headers
~~~

组名和节点名使用 URL 路径编码。切换只影响新连接。重启会重置选择。重载失败保留旧配置。监听端口、线程数和 TUN 开关变化要求重启。

## 实验性 TUN

仅在隔离测试环境使用。配置顶层设置 tun: true 并以足够权限启动。Windows 需要将官方 x64 wintun.dll 放在 exe 同目录，包内不附带驱动。macOS 使用 utun，Linux 使用 /dev/net/tun。启动后终端输出接口名。

本版仅创建接口，需自行为接口分配测试 IP 并将单个测试目标的 /32 路由指向它。务必让上游节点 IP 继续通过原物理网络访问。只使用指向远端代理的 global 配置，避免直连流量再次进入 TUN。退出时移除手动添加的测试路由。不要更改默认路由，也不要用于全机接管。没有自动路由恢复、DNS 劫持或断网保护。

仅处理未分片、无 IP 选项的 IPv4 TCP，最多 512 条会话，送入本机 SOCKS5 入口。采用单段等待确认的简化发送机制，速度受限。未支持 UDP、IPv6 TUN、完整 TCP 拥塞控制和高丢包场景。没有真机网卡测试。

## 构建和复测

Windows 使用 Visual Studio x64 Native Tools 终端，macOS 使用 Xcode 工具链。测试目录只用于开发，正常构建只需 Ripple.cpp。

~~~sh
cl /std:c++17 /EHsc /O2 /MT Ripple.cpp /Fe:ripple.exe
/usr/bin/clang++ -std=c++17 -O2 -pthread Ripple.cpp -o ripple-mac
g++ -std=c++17 -O2 -pthread Ripple.cpp -o ripple
~~~

事件处理采用 poll/WSAPoll 和固定工作线程池。默认 6 个握手线程、1500 条连接上限。系统 DNS 和握手可能暂时占用工作线程。数据转发采用非阻塞套接字和按需分配的缓冲区。普通版不含 QUIC。两个版本均未实现 VMess、REALITY、gRPC、UDP、DoH、Fake-IP、系统代理开关和 TUI。未验证 24 小时运行稳定性或真实供应商节点兼容性。

在 Linux 仓库目录执行 bash check.sh。完整测试另外需要 Python 3、cryptography、OpenSSL 开发头文件、openssl 和 curl，文件描述符限制建议至少 8192。测试专用编译开关会使用 OpenSSL 代替系统加密接口，并用本地数据报套接字代替 TUN 设备。这些开关没有用于发布程序。bash san.sh 运行 ASan 和 UBSan，因当前容器的 ptrace 限制关闭泄漏检查。
