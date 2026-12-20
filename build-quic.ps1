$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $env:CGO_ENABLED = '1'
    go -C quic build -mod=readonly -buildvcs=false -trimpath -buildmode=c-archive -ldflags="-s -w" -o ripple.a .
    if ($LASTEXITCODE -ne 0) { throw "QUIC archive build failed" }
    g++ -std=c++17 -O2 -static -pthread -DRIPPLE_QUIC Ripple.cpp quic/ripple.a -lws2_32 -lbcrypt -lsecur32 -lcrypt32 -liphlpapi -lntdll -lwinmm -o ripple-quic.exe
    if ($LASTEXITCODE -ne 0) { throw "MinGW link failed" }
    .\ripple-quic.exe direct.yaml --check
    if ($LASTEXITCODE -ne 0) { throw "Configuration check failed" }
} finally { Pop-Location }
