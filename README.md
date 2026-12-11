# cert-renew-audit：证书续期还活着吗？

Let's Encrypt **2027-02-10** 起默认证书从 90 天改成 **64 天**，**2027-03-15** 起所有公网 TLS 证书最长 **100 天**。
写死“第 60 天续”“到期前 5 天续”“每月 1 号跑一次”的续期任务，在新规下会让证书在续上之前过期；而 Let's Encrypt 的到期提醒邮件 2025-06-04 起已经停发，过期前没人提醒你。

这个脚本做一次体检：

- **scan**：扫 crontab（含 /etc/cron.d、cron.daily/weekly/monthly 和它调用的脚本）、systemd timer、Windows 计划任务、acme.sh、certbot、宝塔、win-acme 的配置，找写死的天数、太低的运行频率、已经停掉的续期、续签配置里残留的已删除域名
- **ari**：按各项目官方更新日志判断客户端版本是否支持 ARI（让 CA 告诉客户端什么时候续）
- **check**：连一遍域名，报剩余天数、到期日、签发方和证书总有效期
- **pkg-scan**：解析 macOS .pkg 里的签名证书链，标出中间证书不是 Developer ID G2 的包（2027-02-01 起装不上）
- **eku-scan**（0.2.0 新增）：找“拿公网证书当双向认证客户端证书”的配置。公网 CA 2026 年起不再签带 clientAuth 用途的证书（Let's Encrypt 2026-02-11 默认去掉、2026-07-08 彻底停），这类配置**续一次证书就断**，换别家公网 CA 也没用

只用 Python 3.8+ 标准库，单文件，MIT 许可。

## 遇到这些报错，多半就是续期断了

| 你看到的 | 先查 |
|---|---|
| 浏览器 `NET::ERR_CERT_DATE_INVALID` / “您的连接不是私密连接”；`curl: (60) SSL certificate problem: certificate has expired`；Java `PKIX path validation failed ... validity check failed` | `python cert_renew_audit.py check 域名` 看剩余天数和证书总有效期；`scan` 找停掉的定时任务和写死的天数 |
| certbot 定时续期失败：`An authentication script must be provided with --manual-auth-hook when using the manual plugin non-interactively.` | 当初用 `--manual` 手动 DNS 验证签的证书，没有 hook 就永远续不上；看 `/etc/letsencrypt/renewal/域名.conf` 里是不是 `authenticator = manual`，改用 DNS 插件或 acme.sh 的 DNS API（本工具目前不单独报这一项） |
| 宝塔里证书续签失败，提示部分域名验证失败 | 订单里有已经删掉的站点域名，整单失败；`scan` 会对照站点配置找出来 |
| 证书续期后，网站正常，但邮件中继、和合作方的双向认证接口、XMPP 服务器互联连不上；对端日志 `unsupported certificate purpose`（OpenSSL 1.1.1）/ `unsuitable certificate purpose`（OpenSSL 3.x，nginx 记成 `client SSL certificate verify error: (26:unsuitable certificate purpose)` 并回 `400 The SSL certificate error`），Postfix 记 `certificate verification failed for 主机[地址]: not designated for use as a client certificate`，Go 报 `x509: certificate specifies an incompatible key usage`，Java `Extended key usage does not permit use for TLS client authentication`；出示证书的一方看到 `alert unsupported certificate`（告警 43，前缀随 OpenSSL 版本是 sslv3、ssl/tls 或 tls） | 新证书没有 clientAuth 用途了。`python cert_renew_audit.py eku-scan` 找出所有拿公网证书当客户端证书的地方，改用私有 CA 签客户端证书 |
| 一直没收到 Let's Encrypt 的到期提醒邮件 | 2025-06-04 起官方已停发提醒邮件，不是邮箱问题 |

## 不改任何文件

本工具**只读**：不修改、不删除、不新建任何配置文件和证书，不重启服务，不调用 acme.sh/certbot，不向任何 CA 发请求。
唯一会写的文件是你用 `-o` 指定的报告。`check` 子命令只做 TLS 握手读证书，不发 HTTP 请求。测试里有一项专门核对扫描前后所有文件的哈希和修改时间不变。

## 用法

```bash
# 1. 扫本机（Linux 建议 root 跑，否则读不到 /root/.acme.sh 和 /var/spool/cron）
sudo python3 cert_renew_audit.py scan

# 顺带连一遍自己的域名，报告写文件
sudo python3 cert_renew_audit.py scan --domains-file domains.txt -o /var/log/cert-audit.md

# 按 2028 年的 45 天证书演练一遍
sudo python3 cert_renew_audit.py scan --lifetime 45

# 扫备份或容器的文件系统（把它当根目录）
python3 cert_renew_audit.py scan --root /mnt/backup-rootfs

# 装在非默认位置
python3 cert_renew_audit.py scan --acme-home /opt/acme --certbot-dir /srv/le --bt-panel /www/server/panel --win-acme 'C:\tools\win-acme\settings.json'

# 2. 只查域名
python3 cert_renew_audit.py check example.com shop.example.cn:8443

# 3. 查某个客户端版本支不支持 ARI；不带参数列出全表
python3 cert_renew_audit.py ari certbot 3.0.1
python3 cert_renew_audit.py ari

# 4. 查 Mac 安装包（任何系统上都能跑，不需要 macOS）
python3 cert_renew_audit.py pkg-scan ./dist ./release/MyApp-1.2.pkg
```

### eku-scan：双向认证会不会在下次续期时断

```bash
# 扫本机 nginx / Postfix / HAProxy / Apache / Prosody / ejabberd 的默认配置目录
sudo python3 cert_renew_audit.py eku-scan

# 顺带扫代码仓库和脚本（找 curl --cert、requests 的 cert=）
python3 cert_renew_audit.py eku-scan --path /srv/app --path /opt/scripts

# 单独看几张证书的用途
python3 cert_renew_audit.py eku-scan --cert /etc/letsencrypt/live/mx.example.com/cert.pem
```

它查三类问题：

| 情况 | 级别 | 意思 |
|---|---|---|
| 配置里拿去当客户端证书的证书，用途只有 serverAuth | 严重 | 已经断了（或对端一开始校验用途就断） |
| 当客户端证书的是公网 CA 证书，现在还带 clientAuth | 注意 | 下次续期就断，报告里给到期日 |
| 你这边 `ssl_client_certificate` 用公网 CA 根证书校验对方 | 注意 | 对方续期后连不上你 |

认的客户端证书配置：nginx `proxy_ssl_certificate` / `grpc_ssl_certificate` / `uwsgi_ssl_certificate`，Postfix `smtp_tls_cert_file` / `smtp_tls_chain_files`（`smtpd_` 开头的是服务器侧，不算），HAProxy `server ... crt`，Apache `SSLProxyMachineCertificateFile`，Prosody `certificate`（开了 s2s 时），ejabberd `certfiles`，脚本里的 `curl --cert/-E`，Python 的 `cert=`。路径里带变量的会列出来让你手动用 `--cert` 查。

注意“断”的样子各家不同：Go、Java、默认配置的 OpenSSL 程序直接握手失败；nginx 握手照样完成，但用途不对时回 400；Postfix 只把对方标成“证书未验证”，影响 `permit_tls_all_clientcerts`，开了 `smtpd_tls_req_ccert=yes` 且强制 TLS 时回 `421 4.7.1 … Client certificate not trusted` 断会话，按指纹放行的 `relay_clientcerts` 不看用途。

“公网 CA”按签发方名称关键字粗判（Let's Encrypt、DigiCert、Sectigo、GlobalSign、ZeroSSL、TrustAsia 等），自签名和不认识的签发方当私有 CA。示例报告见 [examples/sample-eku.md](examples/sample-eku.md)（用 `examples/eku-demo-root` 里的合成配置生成）。

怎么改：客户端证书改由私有 CA 签（step-ca、OpenSSL 自建 CA，或对端指定的 CA），签的时候写上 `extendedKeyUsage = clientAuth`，把私有根证书交给对端加进信任列表；过渡期让对端同时信任新旧两套。只有双向认证里“出示客户端证书”的那一跳要改，网站 HTTPS 不用动。

输出默认是中文 Markdown，加 `--json` 输出 JSON。`--now 2027-02-20` 可以按某一天演练。

### 退出码（便于放进 cron 告警）

| 退出码 | 含义 |
|---|---|
| 0 | 没发现问题 |
| 1 | 有需要注意的项（比如续得偏晚、频率每周一次、客户端不支持 ARI） |
| 2 | 有严重问题（会在续上之前过期、已经过期、续期已经停了、计划任务被禁用） |
| 3 | 工具本身出错或参数不对 |

```cron
# 每周一早上体检一次，有问题发邮件（mail 换成你自己的告警命令）
0 9 * * 1  python3 /opt/cert-renew-audit/cert_renew_audit.py scan --domains-file /etc/cert-domains.txt -o /tmp/cert-audit.md || mail -s "证书续期体检有问题" ops@example.com < /tmp/cert-audit.md
```

## 查什么、怎么判

判断口径默认按 64 天证书（`--lifetime` 可改）。Let's Encrypt 官方建议在有效期约 2/3 处续（64 天证书约第 43 天、剩 21 天左右），或者交给 ARI。

| 位置 | 查的内容 | 严重 | 注意 |
|---|---|---|---|
| crontab / cron.d / cron.daily 等 | 续期任务的运行频率；命令和被调用脚本里的 `--days N`、`--force-renewal`、疑似写死的 60/80/83/85/89/90 | 每月一次或更稀；`--days` 让续期晚于到期前 7 天 | 每周或隔几天一次；`@reboot`；强制续期；疑似写死的天数 |
| systemd timer | OnCalendar / OnUnitActiveSec 频率；定时器是否在 timers.target.wants 里 | 同上 | 同上；定时器没启用 |
| Windows 计划任务 | 含 wacs / win-acme 的任务：触发频率、是否被禁用 | 任务被禁用；每月一次 | 每周一次 |
| acme.sh | `acme.sh` 里的 `VER=`；account.conf 的 `NO_ARI`；域名 `.conf` 的 `Le_RenewalDays`、`Le_NextRenewTime`；本地 `.cer` 剩余天数 | `Le_RenewalDays` ≥ 57；计划续期时间已过 1 天以上还没续；老版本没写天数（默认第 60 天） | `Le_RenewalDays` 43～56；`NO_ARI=1`；版本 < 3.1.4 |
| certbot | `renewal/*.conf` 的 `version`、`renew_before_expiry`、`autorenew`、`server`；`cert` 指向的证书剩余天数 | 到期前 ≤3 天才续 | 到期前 <14 天；≥ 证书总有效期（每次都重签，撞频率限制）；`autorenew = False` |
| 宝塔 | `panel/config/letsencrypt_v2.json`、`letsencrypt.json` 里的订单；对照 `panel/vhost/nginx|apache/*.conf` 的 server_name | 证书已过期或 ≤7 天 | 订单里有域名不在任何站点配置里（整单续签会失败）；文件验证目录已不存在 |
| win-acme | settings.json 的 `ScheduledTask.RenewalDays`（默认 55）和 `RenewalDisableServerSchedule` | RenewalDays 偏晚且关掉了 ARI | RenewalDays 偏晚（2.2.9.1+ 有 ARI 兜底，版本待核） |
| 交叉核对 | 装了 acme.sh/certbot/宝塔，却找不到任何续期定时任务 | | 注意 |

### 客户端 ARI 支持（只收官方更新日志写明的，核对日期 2026-12-04）

| 客户端 | 支持 ARI 的最低版本 | 发布日期 | 备注 | 来源 |
|---|---|---|---|---|
| certbot | 4.1.0 | 2025-06-10 | ARI 给的更早时间覆盖 `renew_before_expiry`；4.0.0 起默认剩 1/3 有效期时续 | [CHANGELOG](https://github.com/certbot/certbot/blob/main/certbot/CHANGELOG.md) |
| acme.sh | 3.1.4 | 2026-07-17 | 默认开启，`NO_ARI=1` 关闭；自带 cron 改每 6 小时；3.1.5 起显式 `--days`/`--valid-to` 优先于 ARI | [Releases](https://github.com/acmesh-official/acme.sh/releases) |
| win-acme | 2.2.9.1 | 2024-05-25 | 2.2.3 首次加入（草案1），2.2.3～2.2.8 现在取 ARI 会报错；只提前不推迟 | [Releases](https://github.com/win-acme/win-acme/releases) |
| lego | 4.20.2 | 2024-11-11 | 4.12.0 首次加入，4.20.2 起默认检查 | [CHANGELOG](https://github.com/go-acme/lego/blob/master/CHANGELOG.md) |
| Caddy | 2.8.0 | 2024-05-29 | | [v2.8.0](https://github.com/caddyserver/caddy/releases/tag/v2.8.0) |
| 宝塔面板 | 待核 | | 没查到官方更新日志写明支持 ARI | |

注意 acme.sh 的一个坑：3.1.5 起**显式写了 `--days` 的证书不听 ARI**，所以 `Le_RenewalDays='60'` 升级后照样危险，要重新 `--issue` 时去掉 `--days`，或改成负数（`--days -22` 表示到期前 22 天续，3.1.4 起支持）。

## Mac .pkg 怎么查

Apple 2026-10-01 公告：旧的 Developer ID Certification Authority 中间证书 **2027-02-01** 到期，用它签发的证书签的 .pkg 从当天起装不上，要用 **G2** 中间证书签发的新 Developer ID Installer 证书重签；已签名且公证（带安全时间戳）的 .app 不受影响（[原文](https://developer.apple.com/news/?id=w4atic4c)）。

`pkg-scan` 直接读 .pkg（xar 格式）文件头里的目录，取出签名里的证书链，按“签发方 = 主题”找到签名证书和它的中间证书：

- 中间证书是 `Developer ID Certification Authority` 且 OU 是 `G2`：不受影响
- 中间证书是 `Developer ID Certification Authority` 但不是 G2：**严重**，要重签
- 未签名、App Store / 企业自签：不在这次范围
- 目录式老格式安装包：标“待核”

它只看证书链，不验证签名真伪，也不判断公证状态。在 Mac 上可以用系统命令复核：

```bash
pkgutil --check-signature MyApp.pkg          # 看证书链里的中间证书是否带 G2
productsign --sign "Developer ID Installer: 你的名字 (TEAMID)" old.pkg new.pkg
xcrun notarytool submit new.pkg --keychain-profile 你的配置名 --wait
xcrun stapler staple new.pkg
```

## 局限

- 宝塔的配置文件结构按常见版本写，字段对不上时只会少报，不会误改；宝塔版本号从 `class/common.py` 读，读不到标“?”。
- win-acme 的版本从配置里读不到，标“待核”，请运行 `wacs.exe --version`。
- 疑似写死天数是按数字 + 关键词匹配的，会有误报，报告里都标“注意”让人工核对。
- `check` 用运行机器自己的根证书库校验。报“unable to get local issuer certificate”多半是本机证书库不全，只算“注意”，请换机器或用 `openssl s_client` 复核。
- 不覆盖 Kubernetes cert-manager、各云厂商托管证书、CDN 上的证书（CDN 的可以用 `check` 直接连域名看）。
- `eku-scan` 只认上面列的配置写法；Java keystore、Go/Node 代码里加载的客户端证书、Envoy/Istio 的上游 TLS 配置不识别，请把证书导出成 PEM 后用 `--cert` 单独查。公网 CA 判断靠名称关键字，可能漏认小众 CA。

## 关键日期与来源

| 日期 | 事件 | 来源 |
|---|---|---|
| 2025-06-04 | Let's Encrypt 停发到期提醒邮件 | https://letsencrypt.org/2025/06/26/expiration-notification-service-has-ended/ |
| 2026-02-11 | Let's Encrypt 默认配置去掉 clientAuth | https://letsencrypt.org/2025/05/14/ending-tls-client-authentication/ |
| 2026-06-15 | Chrome 根证书计划：此后新披露的中间 CA 只能签 serverAuth（Policy v1.8 第 1.3.2 节） | https://googlechrome.github.io/chromerootprogram/crp/policy |
| 2026-07-08 | Let's Encrypt tlsclient 配置关停 | https://letsencrypt.org/2025/05/14/ending-tls-client-authentication/ |
| 2027-02-01 | Apple 旧 Developer ID 中间证书到期 | https://developer.apple.com/news/?id=w4atic4c |
| 2027-02-10 | Let's Encrypt 默认 64 天，授权复用期 10 天 | https://letsencrypt.org/2026/10/07/64-day-certs.html |
| 2027-03-15 | 公网 TLS 证书最长 100 天（CA/B Forum SC-081v3）；同日起 Chrome 要求公网证书只带 serverAuth | https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/ |
| 2027-05-11 | 最后一批 90 天证书大约过期 | https://letsencrypt.org/2026/10/07/64-day-certs.html |
| 2028-02-16 | Let's Encrypt 默认 45 天 | https://letsencrypt.org/2025/12/02/from-90-to-45/ |

## 开发

```bash
python3 -m unittest -v test_cert_renew_audit   # 33 项，全部用临时目录里的合成配置和合成证书，不联网
python3 cert_renew_audit.py scan --root examples/demo-root --now 2027-01-20   # 看示例报告
```

`examples/demo-root` 是一套合成的假服务器目录，`examples/sample-report.md` 是对它的扫描结果，`examples/sample-check.md` 是对 example.com 和 www.python.org 的一次联网演示，`examples/sample-eku.md` 是 `eku-scan --root examples/eku-demo-root --now 2026-12-11` 的结果。

## 作者

格里灰丝 · [myagilab.com](https://myagilab.com)：做 AI 落地和业务自动化。有问题欢迎提 Issue。
