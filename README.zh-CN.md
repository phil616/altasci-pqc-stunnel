# AltasCI PQC Stunnel

[English](README.md) · [下载发行版](https://github.com/phil616/altasci-pqc-stunnel/releases) · [构建记录](https://github.com/phil616/altasci-pqc-stunnel/actions)

这是 stunnel 的独立构建发行版。可执行文件静态链接 OpenSSL 3.5 LTS，使用
上游 stunnel 的控制台接口和 OpenSSL 原生默认 provider，无需系统提供
OpenSSL 共享库。

| 平台 | 运行环境 |
| --- | --- |
| Linux amd64 | x86-64 ELF 和 glibc。在 Ubuntu 24.04 构建并测试，Debian 13 满足 glibc 基线。具体最低符号版本见 `linkage.txt`。 |
| Windows amd64 | x86-64 PE 控制台程序。使用 MinGW-w64 交叉构建，在 Windows Server 2025 运行器测试，兼容目标为 Windows 10 和 11。 |

Windows 发行包可直接用命令行运行。Linux 构建使用系统 libc，关闭了可选的
systemd 套接字激活和 TCP wrappers 功能。使用额外 provider、legacy 模块
或 FIPS 模块需要单独安装和配置。

## TLS 配置

OpenSSL 3.5 提供 TLS 1.3 纯 PQC 组 `MLKEM512`、`MLKEM768`、
`MLKEM1024` 和混合组 `X25519MLKEM768`、`SecP384r1MLKEM1024`，
以及 ML-DSA-44、ML-DSA-65、ML-DSA-87 签名和 X.509 支持。
两组配置示例均校验证书链并检查对端 DNS 身份。

[严格服务端](configs/cnsa2-server.conf)与[严格客户端](configs/cnsa2-client.conf)
限定 TLS 1.3、`MLKEM1024`、双端握手签名 `mldsa87` 和
`TLS_AES_256_GCM_SHA384`。stunnel 补丁新增
`requireMLDSA87Chain = yes`，校验对端链中包括信任锚在内的证书公钥和
证书签名均使用 ML-DSA-87。严格配置关闭会话恢复。
[混合服务端](configs/hybrid-pqc-server.conf)与[混合客户端](configs/hybrid-pqc-client.conf)
支持两种混合密钥交换组，并使用 ML-DSA-87 完成 TLS 身份认证。

严格配置覆盖 CNSA 2.0 核心算法组合。CNSA 2.0 和 FIPS 140-3 正式认证
超出本项目范围。

## 安装与双向 TLS

在 Linux x86-64 上，可从 Release 单独下载 `openssl-linux-amd64` 和 `SHA256SUMS`。
OpenSSL、musl libc 和默认 provider 都内置于这个 ELF，运行无需动态库或配套文件。
需要证书、信任库或配置的命令仍可接收相应文件作为输入。

```sh
grep '  openssl-linux-amd64$' SHA256SUMS | sha256sum -c - &&
  chmod +x openssl-linux-amd64 && ./openssl-linux-amd64 version
```

从 Release 下载相应平台的发行包及 `SHA256SUMS`，先校验摘要，再解包。

```sh
grep '  stunnel-pqc-linux-amd64.tar.gz$' SHA256SUMS | sha256sum -c -
tar -xzf stunnel-pqc-linux-amd64.tar.gz
cd stunnel-pqc-linux-amd64
./stunnel -version
```

```powershell
$name = 'stunnel-pqc-windows-amd64.zip'
$expected = ((Select-String -Path SHA256SUMS -SimpleMatch "  $name").Line -split '\s+')[0]
if ((Get-FileHash $name -Algorithm SHA256).Hash -ne $expected) { throw 'SHA-256 mismatch' }
Expand-Archive $name .
Set-Location stunnel-pqc-windows-amd64
.\stunnel.exe -version
```

为最小 mTLS 实例配置专用 ML-DSA-87 根 CA 和签发 CA，再签发 ML-DSA-87
服务端和客户端证书。服务端使用 DNS SAN `server.pqc.example`、
digitalSignature 与 serverAuth。客户端使用 DNS SAN `client.pqc.example`、
digitalSignature 与 clientAuth。签发 CA 需要 CA Basic Constraints 和
keyCertSign。各端的 `*-chain.pem` 按叶证书、签发 CA 的顺序存放，
`root.pem` 仅存放信任的根证书。各端应限制自身私钥的文件访问权限，
并通过专用 CA 的签发策略确保对应 SAN 专属于获准接入的服务或客户端。

示例使用相对路径。请将证书与私钥放到程序目录。在 Linux 从该目录启动。
Windows 以程序所在目录为证书相对路径的基准。也可在配置中填写绝对路径。
先在 `127.0.0.1:9000` 启动明文后端，再分别运行
`./stunnel configs/cnsa2-server.conf` 和 `./stunnel configs/cnsa2-client.conf`。
Windows 使用 `.\stunnel.exe .\configs\cnsa2-server.conf` 和
`.\stunnel.exe .\configs\cnsa2-client.conf`。应用连接 `127.0.0.1:8080`。
异机部署时，按需修改 TLS 监听和目标地址，并限制对明文端口的访问。

使用支持相应算法的 OpenSSL 3.5 CLI 检查协商组、密码套件和双端的
CertificateVerify 签名。

```sh
openssl s_client -connect 127.0.0.1:8443 -servername server.pqc.example \
  -verify_hostname server.pqc.example -verify_return_error -CAfile root.pem \
  -cert client.pem -cert_chain issuing.pem -key client.key \
  -tls1_3 -groups MLKEM1024 -sigalgs mldsa87 \
  -ciphersuites TLS_AES_256_GCM_SHA384 -trace
```

## 构建、测试与静态链接检查

构建机使用 Linux amd64，安装 GCC、binutils、GNU make、Perl、Python 3.11+、
GnuPG、Git 和 patch。独立 Linux CLI 还需要 `musl-tools` 和 `linux-libc-dev`。
Windows 交叉构建还需要 MinGW-w64 x86-64 Win32 编译器及开发库。
Ubuntu 24.04 可安装 `build-essential`、
`gcc-mingw-w64-x86-64-win32` 和 `binutils-mingw-w64-x86-64`。

```sh
python3 scripts/sources.py resolve --locked --manifest .work/versions.json --sources .work/sources
bash scripts/build.sh linux-amd64 .work/versions.json .work/sources .work/linux
python3 scripts/test_tls.py --stunnel .work/linux/bin/stunnel --openssl .work/linux/bin/openssl \
  --manifest .work/versions.json --logs .work/linux/tests
bash scripts/build.sh windows-amd64 .work/versions.json .work/sources .work/windows
```

Windows 使用构建得到的两个 `.exe` 和同一版本清单原生运行测试。
测试按需创建临时 PKI，并在退出时清理私钥。重建某个 Release 时，使用该
版本源码归档中的项目源码及已解析的 `versions.json`。

在 Linux 用 `readelf -d stunnel` 及 `ldd stunnel` 查看直接和间接依赖。
在 Windows 构建机用 `x86_64-w64-mingw32-objdump -p stunnel.exe` 查看
DLL 导入表。也可运行 `scripts/check-linkage.sh`。发行包内附检查报告
和记录两个被测程序 SHA-256 的测试结果。Linux 发行包还附带
`openssl-linkage.txt`，记录独立 ELF 的解释器和共享库依赖检查。

## 自动更新与发行

默认分支上的 **Build and release** 每六小时检查一次官网稳定版 stunnel
和 OpenSSL 3.5 LTS 最新稳定补丁，包含正式发布的安全修复。任一上游版本
更新都会触发构建。已有独立 OpenSSL 附件的版本组合会跳过构建。对于缺少
该附件的已发行组合，定时任务会发布下一个修订号。
上游归档使用官方 SHA-256 和固定主密钥指纹对应的 OpenPGP 签名校验。
构建任务共享源码工件，并在解包前重新校验。

在 Actions 中选择 **Run workflow** 可手动运行相同流程。版本参数留空会
自动检测，也可指定稳定版测试。默认只构建和测试。若在默认分支勾选
**Publish**，全部平台通过后，自动以
`v<stunnel>-openssl<openssl>-r<revision>` 发布新组合或指定的新修订号。
发布阶段先校验草稿附件，再公开发行。工作流最后重新下载公开产物校验。

发行包带有校验文件、构建清单、测试结果、SPDX SBOM 和完整对应源码。
组合发行与上游许可见[发行声明](NOTICE.md)。如果上游轮换签名密钥，
应先按上游公告核对新指纹，再更新脚本中的指纹列表。新版本导致补丁
无法应用时，构建会停止，维护者需核对补丁。

提交问题时附上发行标签、操作系统及清理过的日志。
[问题追踪](https://github.com/phil616/altasci-pqc-stunnel/issues)

[stunnel 上游](https://www.stunnel.org/) · [OpenSSL 上游](https://www.openssl-library.org/)
