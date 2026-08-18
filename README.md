<div align="center">

# AttackSurface

**攻击面收集 · 安全评估辅助工具**

纯 Python 实现的攻击面侦察工具：解析目标 → 枚举资产 → 全端口快速扫描 → 服务指纹识别 → DeepSeek 智能分析建议。

</div>

---

## ✨ 功能特性

| 模块 | 说明 |
|---|---|
| 🌐 **目标解析** | 域名 → A 记录、IP → PTR 反查域名 |
| 🧩 **子域名枚举** | crt.sh 证书透明度 + hackertarget 备用 + 内置字典 DNS 爆破（三级来源） |
| 📋 **域名 WHOIS** | RDAP 接口 + TCP 43 纯文本 + who.is 网页（多源兜底，兼容 .cn GBK 编码） |
| 📍 **IP 归属地** | 国家 / 地区 / 城市 / ISP / AS 号（三源轮询） |
| 🚀 **端口扫描** | 全端口 1-65535，优先 nmap `-sS` SYN 半连接快扫，自动降级 Python 并发扫描 |
| 🔓 **绕过禁 ping** | TCP 连接存活探测，不依赖 ICMP |
| 🧬 **服务指纹** | banner 抓取 + HTTP 响应指纹（Server / Title / 重定向） |
| 🤖 **LLM 分析** | DeepSeek 生成攻击面评估建议（仅思路，不执行任何操作） |
| 📄 **报告输出** | 彩色终端输出 + Markdown 报告自动保存 |

## 🚀 快速上手

### 环境要求
- **Python 3.8+**
- 安装依赖：`pip install requests`
- 可选：[Nmap](https://nmap.org/) + Npcap —— 装了走 SYN 半连接快扫（1-3 分钟全端口）；没装自动退回 Python 并发扫描

### 配置 DeepSeek API Key（可选）
```bash
# Windows (cmd)
set DEEPSEEK_API_KEY=sk-xxxx
# Windows (PowerShell)
$env:DEEPSEEK_API_KEY="sk-xxxx"
# Linux / macOS
export DEEPSEEK_API_KEY=sk-xxxx
```
> 没有 Key 也能跑完整侦察流程，只是跳过 LLM 分析建议。

### 运行示例
```bash
# 扫描一个 IP，全端口
python attack.py 1.2.3.4

# 扫描一个域名（含子域名枚举 + WHOIS）
python attack.py example.com

# 自定义端口范围
python attack.py example.com --ports 1-10000

# 指定端口
python attack.py 1.2.3.4 --ports 22,80,443,8080-8090

# 跳过子域名枚举 / 跳过 LLM
python attack.py example.com --no-subs
python attack.py example.com --no-llm
```

## ⚙️ 参数说明

| 参数 | 默认值 | 说明 |
|---|---|---|
| `target` | 必填 | 目标 IP 或域名 |
| `--ports` | `1-65535` | 端口范围，支持 `22,80,443` / `1-10000` / 混合 |
| `--timeout` | `0.9` | 单端口连接超时（秒），调小更快但更易漏报 |
| `--threads` | `600` | Python 扫描并发线程数 |
| `--apikey` | 环境变量 | DeepSeek API Key |
| `--model` | `deepseek-chat` | DeepSeek 模型（可选 `deepseek-reasoner`） |
| `--no-subs` | `false` | 跳过子域名枚举 |
| `--nmap` | 自动探测 | 指定 nmap 可执行文件路径 |
| `--no-llm` | `false` | 跳过 DeepSeek 分析 |
| `--report` | 自动 | 报告输出路径（默认 `attack_report_<目标>.md`） |

## 📊 输出说明

**终端**：彩色分步输出（目标解析 → WHOIS → 子域名 → IP 归属地 → 端口 → 服务指纹 → LLM 分析），重要信息蓝紫高亮。

**Markdown 报告**：`attack_report_<目标>.md`，含完整资产信息表格，可直接归档或共享。

## 🔌 免费接口清单

> 全部免费，无需 API Key（仅 DeepSeek 需要）。脚本内置多源自动降级，单点故障不影响结果。

| 接口 | 用途 | 说明 |
|---|---|---|
| [crt.sh](https://crt.sh) | 子域名枚举 | 证书透明度日志，免费但偶发不稳定 |
| [hackertarget](https://api.hackertarget.com/hostsearch/) | 子域名备用 | crt.sh 失败时自动兜底 |
| [RDAP](https://rdap.org) | 域名 WHOIS / IP 网段 | 免费，对 `.cn` 等 TLD 引导受限 |
| [whois.cnnic.cn](https://www.cnnic.cn/) | `.cn` WHOIS | TCP 43 端口纯文本，GBK 编码 |
| [who.is](https://who.is) | WHOIS 网页兜底 | 前两者都失败时的最后手段 |
| [ip-api.com](http://ip-api.com) | IP 归属地 | 免费版仅 HTTP，约 45 次/分钟 |
| [ipwho.is](https://ipwho.is) | IP 归属地备用 | 免费 |
| [ip.sb](https://ip.sb/geoip/) | IP 归属地备用 | 免费 |
| [DeepSeek](https://platform.deepseek.com/) | LLM 分析 | 需 API Key |

## ❓ 常见问题

**Q: 全端口扫描会不会很慢？**
A: 装 Nmap 并以管理员运行走 `-sS` SYN 半连接，1-3 分钟完成全端口；否则 Python 600 线程并发，约 3-8 分钟。建议先 `--ports 1-10000` 快速摸底。

**Q: 为什么需要管理员权限？**
A: SYN 半连接扫描需在网络层构造原始数据包，Windows 下需管理员 + Npcap。非管理员自动用 TCP connect 扫描。

**Q: DeepSeek 不给具体攻击步骤？**
A: 是的。脚本只请求**评估思路、关注点、工具清单**，不输出具体攻击载荷，同时附边界提醒。

**Q: 为什么 WHOIS 有时显示"RDAP 查询失败"？**
A: RDAP 对 `.cn` 等 TLD 引导受限（返回 404），脚本会自动降级到 TCP 43 纯文本 WHOIS / who.is 网页。如仍失败请检查网络或目标域名是否过期。

**Q: 指纹识别为什么有的端口显示"无指纹"？**
A: 部分服务不主动返回 banner；HTTP 端口无指纹可能是目标 WAF/安全组拦截了连接。

**Q: 报证书错误 / 连不上接口？**
A: 脚本已禁用 SSL 校验以兼容免费接口证书问题。个别接口不稳定时自动切换备用源。

## ⚖️ 免责声明

本工具仅用于**合法授权的安全评估、安全研究、CTF 等场景**。使用者须对自身行为负责：

- 对未授权目标执行端口扫描 / 资产收集可能违反当地法律法规
- 收集到的信息请妥善保管，勿用于任何非法用途
- 请在渗透测试合同 / 授权书明确许可的范围内使用

## 📝 License

MIT License
