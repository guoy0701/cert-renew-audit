# 证书续期自检报告

- 生成时间：2027-01-20 00:00（UTC）  工具版本：cert-renew-audit 0.1.0
- 判断口径：按 64 天证书算（Let's Encrypt 2027-02-10 起的默认值）；官方建议在有效期约 2/3 处续，或交给 ARI
- 结论：**有 4 项严重、7 项需要注意**（退出码 2）
- 本工具只读：没有修改、删除、新建任何配置文件或证书

## 要处理的问题

| 级别 | 来源 | 位置 | 问题 | 建议 |
|---|---|---|---|---|
| 严重 | crontab | `demo-root\var\spool\cron\crontabs\root:2` | 续期任务（acme.sh，计划 0 0 1 * *）：最长约 31 天才跑一次，64 天证书在两次运行之间就可能过期 | 改成每天至少一次（acme.sh 3.1.4 起自带 cron 每 6 小时） |
| 严重 | acme.sh | `demo-root\root\.acme.sh\shop.example_ecc\shop.example.conf` | shop.example：Le_RenewalDays=60，按 64 天证书算，第 60 天才续，只剩 4 天余量，失败一两次就过期（acme.sh 3.1.5 起显式 --days 优先于 ARI，升级也救不了） | 重新 --issue 时去掉 --days（3.1.4+ 交给 ARI），或改成负数表示到期前多少天续，例如 --days -22 |
| 严重 | acme.sh | `demo-root\root\.acme.sh\shop.example_ecc\shop.example.conf` | shop.example：计划续期时间 2027-01-01 已过 19 天还没续上，续期可能已经停了 | 手动跑 acme.sh --cron --home demo-root\root\.acme.sh 看报错；常见原因是换了服务器、DNS 接口密钥失效、80 端口被占 |
| 严重 | 宝塔 | `demo-root\www\server\panel\config\letsencrypt_v2.json` | 续签订单 [blog.example,old-shop.example] 证书剩 -5 天（2027-01-15 到期） | 在宝塔 SSL 页面手动续签看报错 |
| 注意 | 脚本 | `/usr/local/bin/renew-all.sh:3` | 疑似写死的续期天数 60：if [ $(( ( $(date +%s) - $(stat -c %Y /etc/ssl/api.pem) ) / 86400 )) -gt 60 ]; then certbot renew -- | 改成按证书实际到期日算，或交给客户端的 ARI |
| 注意 | acme.sh | `demo-root\root\.acme.sh` | acme.sh 3.0.7 不支持 ARI，续期时间全靠写死的天数（默认第 60 天） | acme.sh --upgrade 升到 3.1.4 及以上 |
| 注意 | certbot | `demo-root\etc\letsencrypt\renewal\api.example.conf` | api.example：renew_before_expiry = 5 days，到期前 5 天才续，余量偏小（官方建议约剩 1/3 有效期时续，64 天证书约剩 21 天） | 删掉这一行用默认值（4.0 起剩 1/3 有效期时续），或改成 22 days 左右 |
| 注意 | 宝塔 | `demo-root\www\server\panel\config\letsencrypt_v2.json` | 续签订单 [blog.example,old-shop.example] 里有域名已经不在任何站点配置里：old-shop.example。宝塔按整单验证，一个域名失败整单续不上 | 在宝塔里删掉旧站点对应的证书订单，或给现有站点重新申请只含在用域名的证书 |
| 注意 | 宝塔 | `demo-root\www\server\panel\config\letsencrypt_v2.json` | 续签订单 [blog.example,old-shop.example] 的文件验证目录 /www/wwwroot/old-shop.example 不存在（站点可能已删），续签会失败 | 删掉这个订单或改用 DNS 验证 |
| 注意 | win-acme | `demo-root\ProgramData\win-acme\settings.json` | RenewalDays = 55：按 64 天证书算，第 55 天才续，余量 9 天，比官方建议的 2/3（约第 42 天）晚。2.2.9.1 及以上版本会按 ARI 提前续，低于这个版本就靠这个数 | 确认 wacs.exe 版本 ≥ 2.2.9.1；保险起见把 RenewalDays 改成 40 左右 |
| 注意 | baota | `demo-root\www\server\panel` | 装了 宝塔面板，但在 crontab 和 systemd 定时器里都没找到它的续期任务 | 宝塔的续签任务在面板“计划任务”里，确认“续签 Let's Encrypt 证书”任务还在 |

## 客户端版本与 ARI 支持

| 客户端 | 位置 | 版本 | ARI | 说明 |
|---|---|---|---|---|
| acme.sh | `demo-root\root\.acme.sh` | 3.0.7 | 不支持 | 3.0.7 < 3.1.4，建议升级（3.1.4 起默认开启（NO_ARI=1 关闭），自带 cron 改成每 6 小时；3.1.5 起显式 --days/--valid-to 优先于 ARI 窗口） |
| certbot | `demo-root\etc\letsencrypt` | 2.1.0（renewal 配置里记录的版本） | 不支持 | 2.1.0 < 4.1.0，建议升级（4.1.0 起支持 ARI，ARI 给的更早时间会覆盖 renew_before_expiry；4.0.0 起默认在剩 1/3 有效期时续） |
| 宝塔面板 | `demo-root\www\server\panel` | 9.0.0 | 待核 | 没查到宝塔官方更新日志写明支持 ARI，待核 |
| win-acme | `demo-root\ProgramData\win-acme\settings.json` | ? | 待核 | 从配置读不到版本，运行 wacs.exe --version；2.2.3 首次加入（草案1），Let's Encrypt 停用草案1后 2.2.3～2.2.8 取 ARI 会报错，2.2.9.1 改到草案3；只会据 ARI 提前续、不会推迟；RenewalDisableServerSchedule=true 会关掉 |

## 其他记录（不用处理）

- [crontab] `demo-root\etc\cron.d\renew:1`：续期任务（certbot，计划 30 4 * * *）：至少每天跑一次
- [certbot] `demo-root\etc\letsencrypt`：certbot 2.1.0 不支持 ARI；默认到期前 30 天续，64 天证书暂时够用，但 45 天证书时代要升级。升级到 4.1.0 及以上（snap/pip/系统包都行），再跑 certbot renew --dry-run
- [win-acme] `demo-root\ProgramData\win-acme\settings.json`：没读到 win-acme 的计划任务（可能没权限读 C:\Windows\System32\Tasks）。运行 schtasks /query /fo LIST | findstr /i acme 核对

## 关键日期

| 日期 | 事件 | 来源 |
|---|---|---|
| 2025-06-04 | Let's Encrypt 停发证书到期提醒邮件 | https://letsencrypt.org/2025/06/26/expiration-notification-service-has-ended/ |
| 2027-02-01 | Apple 旧 Developer ID 中间证书到期，用它签的 .pkg 当天起装不上 | https://developer.apple.com/news/?id=w4atic4c |
| 2027-02-10 | Let's Encrypt 默认证书 90 天改 64 天（授权复用期 30 天改 10 天） | https://letsencrypt.org/2026/10/07/64-day-certs.html |
| 2027-03-15 | CA/B Forum SC-081v3：公网 TLS 证书最长 100 天 | https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/ |
| 2027-05-11 | Let's Encrypt 最后一批 90 天证书大约在这天过期 | https://letsencrypt.org/2026/10/07/64-day-certs.html |
| 2028-02-16 | Let's Encrypt 默认证书改 45 天（授权复用期 7 小时） | https://letsencrypt.org/2025/12/02/from-90-to-45/ |

