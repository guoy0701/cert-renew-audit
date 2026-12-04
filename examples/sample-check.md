# 域名证书检查

- 生成时间：2026-12-03 20:40（UTC）  工具版本：cert-renew-audit 0.1.0
- 结论：**有 0 项严重、1 项需要注意**（退出码 1）
- 本工具只读：没有修改、删除、新建任何配置文件或证书

## 要处理的问题

| 级别 | 来源 | 位置 | 问题 | 建议 |
|---|---|---|---|---|
| 注意 | 域名 | `example.com:443` | 本机校验不过：unable to get local issuer certificate（剩 81 天，签发方 SSL Corporation / Cloudflare TLS Issuing ECC CA 3） | 多半是本机根证书库缺这家 CA；换一台机器或用 openssl s_client -connect example.com:443 -servername example.com 复核 |

## 域名实测

| 域名 | 剩余天数 | 到期日 | 签发方 | 证书总有效期 | 备注 |
|---|---|---|---|---|---|
| example.com:443 | 81 | 2027-02-22 | SSL Corporation / Cloudflare TLS Issuing ECC CA 3 | 90 天 | unable to get local issuer certificate |
| www.python.org:443 | 73 | 2027-02-14 | GlobalSign nv-sa / GlobalSign Atlas R3 DV TLS CA 2025 Q4 | 397 天 |  |

