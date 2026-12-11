# 双向认证客户端证书用途检查（clientAuth）

- 生成时间：2026-12-11 00:00（UTC）  工具版本：cert-renew-audit 0.2.0
- 结论：**有 1 项严重、2 项需要注意**（退出码 2）
- 本工具只读：没有修改、删除、新建任何配置文件或证书

## 要处理的问题

| 级别 | 来源 | 位置 | 问题 | 建议 |
|---|---|---|---|---|
| 严重 | nginx | `examples/eku-demo-root/etc/nginx/conf.d/partner-api.conf:4` | 拿 api.example.test（签发方 Let's Encrypt / R12，到期 2027-03-01） 当客户端证书，但它的用途只有 serverAuth，没有 clientAuth；对端校验用途时会拒绝，OpenSSL 1.1.1 报 unsupported certificate purpose、3.x 报 unsuitable certificate purpose，Go 报 incompatible key usage | 这是公网 CA 证书，续一次就丢了 clientAuth，换别家公网 CA 也一样；改用私有 CA（step-ca、OpenSSL 自建、对端指定的 CA）签带 clientAuth 的客户端证书，并把根证书交给对端 |
| 注意 | nginx | `examples/eku-demo-root/etc/nginx/conf.d/inbound-mtls.conf:4` | 用公网 CA（ISRG Root X1）校验对方的客户端证书；对方续期后拿不到带 clientAuth 的公网证书，会连不上你 | 和对接方约定改用私有 CA（你签发或对方提供根证书），把 ssl_client_certificate 换成私有根；过渡期两套根并存 |
| 注意 | Postfix | `examples/eku-demo-root/etc/postfix/main.cf:2` | 客户端证书 mx.example.test（签发方 GlobalSign nv-sa / GlobalSign GCC R3 DV TLS CA 2020，到期 2026-12-30） 现在还带 clientAuth，剩 19 天；下次续期后新证书不会再有 clientAuth，那天起双向认证会断 | 到期前改用私有 CA 签客户端证书，先和对端约好信任哪个根；续期脚本里加一步 EKU 检查 |

## 其他记录（不用处理）

- [HAProxy] `examples/eku-demo-root/etc/haproxy/haproxy.cfg:2`：客户端证书 svc.internal（签发方 Example Internal / Example Internal Client CA，到期 2028-06-01） 用途 clientAuth，签发方看着是私有 CA，不受公网 CA 停发 clientAuth 影响

## 关键日期（公网证书去掉 clientAuth）

| 日期 | 事件 | 来源 |
|---|---|---|
| 2026-02-11 | Let's Encrypt 默认配置不再带 clientAuth（之后续出来的证书都只能当服务器证书） | https://letsencrypt.org/2025/05/14/ending-tls-client-authentication/ |
| 2026-06-15 | Chrome 根证书计划：此后新披露的中间 CA 只能签 serverAuth；各家公网 CA 2026 年中前后陆续停发 clientAuth | https://googlechrome.github.io/chromerootprogram/crp/policy |
| 2026-07-08 | Let's Encrypt 临时 tlsclient 配置关停，再也签不出带 clientAuth 的证书；最后一批 10 月初过期 | https://letsencrypt.org/2025/05/14/ending-tls-client-authentication/ |
| 2027-03-15 | Chrome 根证书计划 v1.8：此后签发的公网 TLS 证书必须只带 serverAuth（所有公网 CA 的最后期限） | https://googlechrome.github.io/chromerootprogram/crp/policy |

只有“拿公网证书当客户端证书”的那一跳会断；网站 HTTPS 本身不受影响。

