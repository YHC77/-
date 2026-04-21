# mDNS Surveyor CLI (Go)

一个用于网站/资产测绘的 mDNS CLI 工具。

输入 `IP网段 + 端口范围`，输出该范围内 mDNS 资产信息，包含 `ip / port / host / banner(TXT)`，并提供与题目示例一致的文本结构。

## Features

- 参数输入：`--cidr`、`--ports`、`--timeout`、`--output`
- mDNS 服务发现：查询 `_services._dns-sd._udp.local.`，并合并扫描常见服务类型，避免漏掉 `_qdiscover._tcp` 等资产
- 过滤：仅输出命中 CIDR 且端口命中范围的资产
- 资产字段：输出 `ip / port / host / hostname / IPv4 / IPv6`
- Banner 深度识别：
  - 保留完整 TXT 原始字段
  - 自动提取 `k=v` 到结构化 `banner`（如 `path/model/fwVer/accessType/accessPort`）
  - 支持 `accessType=https,accessPort=86,model=...` 这类逗号分隔的多字段 TXT 深度解析
- 输出格式：`text`（示例风格）和 `json`

## Build

```bash
go mod tidy
go build -o mdns-surveyor .
```

## Usage

```bash
./mdns-surveyor --cidr 192.168.1.0/24 --ports 1-10000,445,5000 --timeout 5s --output text
```

或直接运行：

```bash
go run . --cidr 192.168.1.0/24 --ports 1-10000,445,5000 --timeout 5s --output text
```

参数说明：

- `--cidr`：必填，目标网段（如 `192.168.1.0/24`）
- `--ports`：必填，端口范围（如 `1-10000,445,5000`）
- `--timeout`：可选，每个服务类型发现超时（默认 `5s`）
- `--output`：可选，`text|json`（默认 `text`）

## Text Output Example

```text
services:
9/tcp workstation:
Name=slw-nas [24:5e:be:69:a3:13]
IP=192.168.1.10
Host=slw-nas.local
IPv4=192.168.1.10
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
5000/tcp http:
Name=slw-nas
IP=192.168.1.10
Host=slw-nas.local
IPv4=192.168.1.10
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
path=/
Banner:
path=/
5000/tcp qdiscover:
Name=slw-nas
IP=192.168.1.10
Host=slw-nas.local
IPv4=192.168.1.10
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214
Banner:
accessPort=86
accessType=https
displayModel=TS-464C
fwBuildNum=20260214
fwVer=5.2.9
model=TS-X64
device-info:
Name=slw-nas(AFP)
IP=192.168.1.10
Host=slw-nas.local
IPv4=192.168.1.10
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
model=Xserve
Banner:
model=Xserve
548/tcp afpovertcp:
Name=slw-nas(AFP)
IP=192.168.1.10
Host=slw-nas.local
IPv4=192.168.1.10
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
answers:
PTR:
_workstation._tcp.local
_http._tcp.local
_smb._tcp.local
_qdiscover._tcp.local
_device-info._tcp.local
_afpovertcp._tcp.local
```

## JSON Output Example

```bash
go run . --cidr 192.168.1.0/24 --ports 1-10000 --output json
```

## Notes

- 需要本地网络允许 mDNS 多播（`224.0.0.251:5353`）。
- 在无可发现服务时，`services` 可能为空，但仍会输出 `answers.PTR`。
