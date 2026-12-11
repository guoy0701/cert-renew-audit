#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cert-renew-audit：证书续期自检（只读，不改任何文件）。

Let's Encrypt 2027-02-10 起默认证书从 90 天改成 64 天，2027-03-15 起公网证书最长 100 天。
写死“第 60 天续期”“提前 N 天续期”的脚本会在新规下让证书过期，到期提醒邮件 2025-06 已停发。
这个脚本只用 Python 标准库：

  scan      扫 crontab、systemd timer、Windows 计划任务、acme.sh、certbot、宝塔、win-acme 配置，
            找写死的天数、过低的运行频率、已过期/快过期的证书、续签配置里残留的域名
  check     连一遍域名，报剩余天数、签发方、证书总有效期
  ari       查某个客户端版本是否支持 ARI（ACME Renewal Information）
  pkg-scan  解析 macOS .pkg（xar）里的签名证书链，标出中间证书不是 Developer ID G2 的包
  eku-scan  查双向认证里拿公网证书当客户端证书的配置：公网 CA 2026 年起停发 clientAuth，续一次就断

退出码：0 没问题；1 有需要注意的项；2 有严重问题（会过期或已过期）；3 工具本身出错。
MIT License.
"""
import argparse
import base64
import datetime as dt
import glob
import json
import os
import re
import socket
import ssl
import struct
import sys
import zlib
import xml.etree.ElementTree as ET

VERSION = "0.2.0"
UTC = dt.timezone.utc

# ---------------------------------------------------------------- 关键日期与 ARI 表
KEY_DATES = [
    ("2025-06-04", "Let's Encrypt 停发证书到期提醒邮件", "https://letsencrypt.org/2025/06/26/expiration-notification-service-has-ended/"),
    ("2027-02-01", "Apple 旧 Developer ID 中间证书到期，用它签的 .pkg 当天起装不上", "https://developer.apple.com/news/?id=w4atic4c"),
    ("2027-02-10", "Let's Encrypt 默认证书 90 天改 64 天（授权复用期 30 天改 10 天）", "https://letsencrypt.org/2026/10/07/64-day-certs.html"),
    ("2027-03-15", "CA/B Forum SC-081v3：公网 TLS 证书最长 100 天", "https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/"),
    ("2027-05-11", "Let's Encrypt 最后一批 90 天证书大约在这天过期", "https://letsencrypt.org/2026/10/07/64-day-certs.html"),
    ("2028-02-16", "Let's Encrypt 默认证书改 45 天（授权复用期 7 小时）", "https://letsencrypt.org/2025/12/02/from-90-to-45/"),
]

# 只收各项目官方 changelog / release notes 里写明的版本；查不到的标“待核”。核对日期 2026-12-04。
ARI_TABLE = {
    "certbot": {"min": "4.1.0", "date": "2025-06-10",
                "src": "https://github.com/certbot/certbot/blob/main/certbot/CHANGELOG.md",
                "note": "4.1.0 起支持 ARI，ARI 给的更早时间会覆盖 renew_before_expiry；4.0.0 起默认在剩 1/3 有效期时续"},
    "acme.sh": {"min": "3.1.4", "date": "2026-07-17",
                "src": "https://github.com/acmesh-official/acme.sh/releases",
                "note": "3.1.4 起默认开启（NO_ARI=1 关闭），自带 cron 改成每 6 小时；3.1.5 起显式 --days/--valid-to 优先于 ARI 窗口"},
    "win-acme": {"min": "2.2.9.1", "date": "2024-05-25",
                 "src": "https://github.com/win-acme/win-acme/releases",
                 "note": "2.2.3 首次加入（草案1），Let's Encrypt 停用草案1后 2.2.3～2.2.8 取 ARI 会报错，2.2.9.1 改到草案3；只会据 ARI 提前续、不会推迟；RenewalDisableServerSchedule=true 会关掉"},
    "lego": {"min": "4.20.2", "date": "2024-11-11",
             "src": "https://github.com/go-acme/lego/blob/master/CHANGELOG.md",
             "note": "4.12.0 首次加入，4.20.2 起默认检查 ARI（除非显式关闭）"},
    "caddy": {"min": "2.8.0", "date": "2024-05-29",
              "src": "https://github.com/caddyserver/caddy/releases/tag/v2.8.0",
              "note": "2.8.0 起支持 ARI；renewal_window_ratio 只是建议值，ARI 窗口优先"},
    "baota": {"min": None, "date": "", "src": "",
              "note": "没查到宝塔官方更新日志写明支持 ARI，待核"},
}

LEVELS = {"CRIT": 0, "WARN": 1, "INFO": 2, "OK": 3}
LEVEL_CN = {"CRIT": "严重", "WARN": "注意", "INFO": "信息", "OK": "正常"}


def parse_version(v):
    nums = re.findall(r"\d+", v or "")
    return tuple(int(x) for x in nums) if nums else None


def ari_status(client, version):
    """返回 ('支持'|'不支持'|'待核', 说明)。"""
    info = ARI_TABLE.get(client)
    if not info:
        return "待核", "这个客户端不在表里，查它的官方 changelog"
    if not info["min"]:
        return "待核", info["note"]
    pv = parse_version(version)
    if pv is None:
        return "待核", "没读到版本号；%s 起支持（%s）" % (info["min"], info["note"])
    need = parse_version(info["min"])
    n = max(len(pv), len(need))
    pv, need = pv + (0,) * (n - len(pv)), need + (0,) * (n - len(need))
    if pv >= need:
        return "支持", "%s ≥ %s（%s）" % (version, info["min"], info["note"])
    return "不支持", "%s < %s，建议升级（%s）" % (version, info["min"], info["note"])


# ---------------------------------------------------------------- 结果收集
class Report:
    def __init__(self, now, lifetime):
        self.now = now
        self.lifetime = lifetime
        self.findings = []
        self.clients = []   # (客户端, 位置, 版本, ARI状态, 说明)
        self.domains = []   # dict
        self.pkgs = []      # dict
        self.jobs = set()   # 找到定时任务的客户端
        self.installed = {} # 客户端 -> 位置

    def add(self, level, source, where, msg, advice=""):
        self.findings.append({"level": level, "source": source, "where": where,
                              "msg": msg, "advice": advice})

    def worst(self):
        lv = [LEVELS[f["level"]] for f in self.findings]
        return min(lv) if lv else 3

    def exit_code(self):
        w = self.worst()
        return 2 if w == 0 else (1 if w == 1 else 0)


# ---------------------------------------------------------------- 判断规则
def judge_after_issue(n, lifetime):
    """“签发后第 n 天续”（acme.sh 正数 --days、win-acme RenewalDays）。返回 (级别, 说明)。"""
    margin = lifetime - n
    rec = int(lifetime * 2 / 3)
    if margin <= 0:
        return "CRIT", "按 %d 天证书算，第 %d 天才续，证书第 %d 天就过期了" % (lifetime, n, lifetime)
    if margin <= 7:
        return "CRIT", "按 %d 天证书算，第 %d 天才续，只剩 %d 天余量，失败一两次就过期" % (lifetime, n, margin)
    if n > rec:
        return "WARN", "按 %d 天证书算，第 %d 天才续，余量 %d 天，比官方建议的 2/3（约第 %d 天）晚" % (lifetime, n, margin, rec)
    return "OK", "第 %d 天续，余量 %d 天" % (n, margin)


def judge_before_expiry(n, lifetime):
    """“到期前 n 天续”（certbot renew_before_expiry、lego --days、acme.sh 负数 --days）。"""
    if n >= lifetime:
        return "WARN", "到期前 %d 天就续，≥ 证书总有效期 %d 天，每次运行都会重签，容易撞频率限制" % (n, lifetime)
    if n <= 3:
        return "CRIT", "到期前 %d 天才续，几乎没有余量" % n
    if n < 14:
        return "WARN", "到期前 %d 天才续，余量偏小（官方建议约剩 1/3 有效期时续，%d 天证书约剩 %d 天）" % (n, lifetime, lifetime // 3)
    return "OK", "到期前 %d 天续" % n


def judge_gap(gap):
    """定时任务两次运行的最大间隔（天）。"""
    if gap is None:
        return "INFO", "看不出运行频率，人工核对"
    if gap >= 21:
        return "CRIT", "最长约 %d 天才跑一次，64 天证书在两次运行之间就可能过期" % round(gap)
    if gap > 1.01:
        return "WARN", "最长约 %g 天才跑一次，ARI 给的续期窗口可能错过，建议至少每天一次" % round(gap, 1)
    return "OK", "至少每天跑一次"


def days_left_level(days, warn=14, crit=7):
    if days < 0:
        return "CRIT"
    if days <= crit:
        return "CRIT"
    if days <= warn:
        return "WARN"
    return "OK"


# ---------------------------------------------------------------- 文件工具（只读）
def rooted(root, p):
    if root in ("", "/"):
        return p
    return os.path.normpath(os.path.join(root, p.lstrip("/\\")))


def read_text(path, limit=2 * 1024 * 1024):
    try:
        with open(path, "rb") as f:
            raw = f.read(limit)
    except OSError:
        return None
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8", errors="replace")


def listfiles(pattern):
    return sorted(p for p in glob.glob(pattern) if os.path.isfile(p))


RENEW_RE = re.compile(r"(acme\.sh|certbot|letsencrypt|\blego\b|wacs|acme_v2\.py|dehydrated|getssl|acme-client|\brenew)", re.I)
HARD_RE = re.compile(r"(?<![\d.:/-])(60|80|83|85|89|90)(?![\d.:])")
HARD_CTX = re.compile(r"(day|days|天|mtime|renew|expire|过期|续|86400)", re.I)


def tool_of(cmd):
    c = cmd.lower()
    if "acme_v2.py" in c or "/www/server/panel" in c:
        return "baota"
    for name in ("acme.sh", "certbot", "wacs", "lego", "caddy"):
        if name in c:
            return "win-acme" if name == "wacs" else name
    return "其他"


# ---------------------------------------------------------------- cron
def expand_field(field, lo, hi):
    """把 cron 字段展开成整数集合；看不懂返回 None。"""
    out = set()
    for part in field.split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            if not s.isdigit() or int(s) == 0:
                return None
            step = int(s)
        if part in ("*", "?"):
            a, b = lo, hi
        elif "-" in part:
            a, b = part.split("-", 1)
            if not (a.isdigit() and b.isdigit()):
                return None
            a, b = int(a), int(b)
        elif part.isdigit():
            a = int(part)
            b = hi if step > 1 else a
        else:
            return None
        out.update(range(a, b + 1, step))
    return out


def circular_gap(values, period):
    v = sorted(values)
    if not v:
        return None
    gaps = [(v[(i + 1) % len(v)] - v[i]) % period or period for i in range(len(v))]
    return max(gaps)


DOW_NAMES = {"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}
MON_NAMES = {m: i + 1 for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split())}


def cron_gap(sched):
    """估算一条 cron 表达式两次运行的最大间隔（天）。"""
    s = sched.strip().lower()
    special = {"@yearly": 365, "@annually": 365, "@monthly": 31, "@weekly": 7,
               "@daily": 1, "@midnight": 1, "@hourly": 1 / 24.0}
    if s.startswith("@"):
        return special.get(s)  # @reboot -> None
    f = s.split()
    if len(f) != 5:
        return None
    _m, _h, dom, mon, dow = f
    for k, v in MON_NAMES.items():
        mon = mon.replace(k, str(v))
    for k, v in DOW_NAMES.items():
        dow = dow.replace(k, str(v))
    dow = re.sub(r"-0(?!\d)", "-7", dow)  # mon-sun 写成 1-0 时按 1-7 算
    dom_all = dom in ("*", "?", "*/1")
    dow_set = expand_field(dow, 0, 7)
    if dow_set is not None:
        dow_set = {d % 7 for d in dow_set}
    dow_all = dow in ("*", "?", "*/1") or (dow_set is not None and len(dow_set) == 7)
    gap = 1.0
    if not dom_all and not dow_all:
        a = circular_gap(expand_field(dom, 1, 31) or [], 31)
        b = circular_gap(dow_set or [], 7)
        cand = [x for x in (a, b) if x]
        gap = min(cand) if cand else None
    elif not dom_all:
        gap = circular_gap(expand_field(dom, 1, 31) or [], 31)
    elif not dow_all:
        gap = circular_gap(dow_set or [], 7)
    if gap is None:
        return None
    if mon not in ("*", "?", "*/1"):
        ms = expand_field(mon, 1, 12)
        if ms is None:
            return None
        if len(ms) < 12:
            gap = max(gap, circular_gap(ms, 12) * 30.4)
    return float(gap)


def check_command_text(rep, cmd, where, source):
    """检查命令行里写死的天数。返回是否命中 --days。"""
    hit = False
    tool = tool_of(cmd)
    for m in re.finditer(r"--days[ =](-?\d+)", cmd):
        hit = True
        n = int(m.group(1))
        if tool == "lego" or (tool == "acme.sh" and n < 0):
            lv, why = judge_before_expiry(abs(n), rep.lifetime)
        else:
            lv, why = judge_after_issue(n, rep.lifetime)
        if lv != "OK":
            rep.add(lv, source, where, "命令里写死 --days %d：%s" % (n, why),
                    "去掉 --days，用客户端默认值或 ARI；一定要写就按有效期的 2/3 算（64 天证书约第 43 天）")
    if re.search(r"certbot\b.*(--force-renewal|--renew-by-default)", cmd):
        rep.add("WARN", source, where, "定时任务里 certbot 带 --force-renewal，每次运行都重签，容易撞 Let's Encrypt 频率限制",
                "改成 certbot renew（不带强制参数），让它自己判断该不该续")
    if not hit:
        tail = re.sub(r"\S*/\S*", " ", cmd)  # 路径里的数字不算
        tail = re.sub(r"(sleep\s+\S+|%\s*\d+|\d+>\S*)", " ", tail)  # 随机延时、重定向不算
        for m in HARD_RE.finditer(tail):
            rep.add("WARN", source, where, "续期命令里有疑似写死的天数 %s" % m.group(1),
                    "人工核对：Let's Encrypt 建议在 cron、脚本、运维手册里搜 83、80、60，改成按有效期 2/3 或用 ARI")
            break
    return hit


def scan_script(rep, path, label):
    text = read_text(path, 300 * 1024)
    if text is None:
        return
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") and "days" not in s.lower():
            continue
        m = re.search(r"--days[ =](-?\d+)", s)
        if m:
            check_command_text(rep, s, "%s:%d" % (label, i), "脚本")
            continue
        if HARD_CTX.search(s):
            h = HARD_RE.search(s)
            if h:
                rep.add("WARN", "脚本", "%s:%d" % (label, i),
                        "疑似写死的续期天数 %s：%s" % (h.group(1), s[:100]),
                        "改成按证书实际到期日算，或交给客户端的 ARI")


def scan_cron(rep, root):
    files = []
    for p in ("etc/crontab",):
        fp = rooted(root, "/" + p)
        if os.path.isfile(fp):
            files.append((fp, True))
    files += [(p, True) for p in listfiles(rooted(root, "/etc/cron.d/*"))]
    files += [(p, False) for p in listfiles(rooted(root, "/var/spool/cron/crontabs/*"))]
    files += [(p, False) for p in listfiles(rooted(root, "/var/spool/cron/*"))]
    for fp, sys_fmt in files:
        text = read_text(fp) or ""
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", s):
                continue
            if s.startswith("@"):
                parts = s.split(None, 2 if sys_fmt else 1)
                sched, cmd = parts[0], parts[-1] if len(parts) > 1 else ""
            else:
                parts = s.split(None, 6 if sys_fmt else 5)
                if len(parts) < (7 if sys_fmt else 6):
                    continue
                sched, cmd = " ".join(parts[:5]), parts[-1]
            scripts = []
            for tok in re.findall(r"(/[A-Za-z0-9_./-]+)", cmd):
                if tok.startswith(("/dev/", "/proc/")) or os.path.basename(tok) in ("acme.sh", "acme_v2.py", "certbot"):
                    continue
                sp = rooted(root, tok)
                if os.path.isfile(sp) and os.path.getsize(sp) < 300 * 1024:
                    scripts.append((tok, sp, read_text(sp, 300 * 1024) or ""))
            if not RENEW_RE.search(cmd) and not any(RENEW_RE.search(t) for _a, _b, t in scripts):
                continue
            where = "%s:%d" % (fp, i)
            tool = tool_of(cmd)
            if tool == "其他":
                tool = next((tool_of(t) for _a, _b, t in scripts if tool_of(t) != "其他"), tool)
            rep.jobs.add(tool)
            lv, why = judge_gap(cron_gap(sched))
            if sched.lower() == "@reboot":
                lv, why = "WARN", "只在开机时跑一次，服务器不重启就不会续"
            rep.add(lv if lv != "OK" else "INFO", "crontab", where,
                    "续期任务（%s，计划 %s）：%s" % (tool, sched, why),
                    "" if lv == "OK" else "改成每天至少一次（acme.sh 3.1.4 起自带 cron 每 6 小时）")
            check_command_text(rep, cmd, where, "crontab")
            for tok, sp, _t in scripts:
                scan_script(rep, sp, tok)
    for d, gap in (("cron.daily", 1), ("cron.weekly", 7), ("cron.monthly", 31)):
        for fp in listfiles(rooted(root, "/etc/%s/*" % d)):
            text = read_text(fp, 300 * 1024) or ""
            if not RENEW_RE.search(text):
                continue
            rep.jobs.add(tool_of(text))
            lv, why = judge_gap(gap)
            rep.add(lv if lv != "OK" else "INFO", "crontab", fp, "放在 /etc/%s 的续期脚本：%s" % (d, why),
                    "" if lv == "OK" else "挪到 /etc/cron.daily 或改成每天运行")
            scan_script(rep, fp, fp)


# ---------------------------------------------------------------- systemd
def parse_unit(text):
    data = {}
    sec = ""
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or s[0] in "#;":
            continue
        if s.startswith("[") and s.endswith("]"):
            sec = s[1:-1]
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            data.setdefault((sec, k.strip()), []).append(v.strip())
    return data


CAL_SHORT = {"minutely": 1 / 1440.0, "hourly": 1 / 24.0, "daily": 1, "weekly": 7, "monthly": 31,
             "quarterly": 92, "semiannually": 183, "yearly": 365, "annually": 365}


def timespan_days(v):
    units = {"us": 1e-6 / 86400, "ms": 1e-3 / 86400, "s": 1 / 86400.0, "sec": 1 / 86400.0, "second": 1 / 86400.0,
             "seconds": 1 / 86400.0, "m": 1 / 1440.0, "min": 1 / 1440.0, "minute": 1 / 1440.0, "minutes": 1 / 1440.0,
             "h": 1 / 24.0, "hr": 1 / 24.0, "hour": 1 / 24.0, "hours": 1 / 24.0, "d": 1, "day": 1, "days": 1,
             "w": 7, "week": 7, "weeks": 7, "M": 30.44, "month": 30.44, "months": 30.44,
             "y": 365.25, "year": 365.25, "years": 365.25}
    total = 0.0
    found = False
    for num, unit in re.findall(r"(\d+(?:\.\d+)?)\s*([A-Za-z]*)", v):
        if unit == "":
            unit = "s"
        if unit not in units:
            return None
        total += float(num) * units[unit]
        found = True
    return total if found else None


def oncalendar_gap(v):
    s = v.strip()
    if s.lower() in CAL_SHORT:
        return float(CAL_SHORT[s.lower()])
    toks = s.split()
    gap = 1.0
    dows = None
    if toks and re.match(r"^[A-Za-z]", toks[0]):
        names = re.findall(r"[A-Za-z]{3}", toks[0].split("..")[0])
        if ".." in toks[0]:
            a, b = toks[0].split("..", 1)
            a, b = DOW_NAMES.get(a[:3].lower()), DOW_NAMES.get(b[:3].lower())
            if a is None or b is None:
                return None
            dows = set(range(a, b + 1)) if a <= b else set(range(a, 7)) | set(range(0, b + 1))
        else:
            dows = {DOW_NAMES.get(n.lower()) for n in names}
            if None in dows:
                return None
        toks = toks[1:]
    date = next((t for t in toks if "-" in t and ":" not in t), None)
    if date:
        parts = date.split("-")
        if len(parts) >= 3:
            mon, day = parts[-2], parts[-1]
        else:
            mon, day = parts[0], parts[1]
        day = day.replace("~", "")
        if day not in ("*",):
            ds = expand_field(day, 1, 31)
            if ds is None:
                return None
            gap = circular_gap(ds, 31)
        if mon not in ("*",):
            ms = expand_field(mon, 1, 12)
            if ms is None:
                return None
            if len(ms) < 12:
                gap = max(gap, circular_gap(ms, 12) * 30.4)
    if dows is not None and len(dows) < 7:
        g2 = circular_gap(dows, 7)
        gap = max(gap, g2) if date and gap > 1 else g2
    return float(gap)


def scan_systemd(rep, root):
    seen = set()
    dirs = ["/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"]
    for d in dirs:
        for tp in listfiles(rooted(root, d + "/*.timer")):
            name = os.path.basename(tp)
            if name in seen:
                continue
            seen.add(name)
            t = parse_unit(read_text(tp))
            unit = (t.get(("Timer", "Unit")) or [name[:-6] + ".service"])[0]
            svc_text = None
            for d2 in dirs:
                sp = rooted(root, d2 + "/" + unit)
                if os.path.isfile(sp):
                    svc_text = read_text(sp)
                    break
            svc = parse_unit(svc_text)
            execs = svc.get(("Service", "ExecStart"), []) + svc.get(("Service", "ExecStartPre"), [])
            cmd = " ".join(execs)
            if not RENEW_RE.search(cmd) and not RENEW_RE.search(name):
                continue
            tool = tool_of(cmd or name)
            rep.jobs.add(tool)
            gaps = [oncalendar_gap(v) for v in t.get(("Timer", "OnCalendar"), [])]
            for k in ("OnUnitActiveSec", "OnUnitInactiveSec", "OnActiveSec"):
                gaps += [timespan_days(v) for v in t.get(("Timer", k), [])]
            gaps = [g for g in gaps if g is not None]
            gap = min(gaps) if gaps else None
            lv, why = judge_gap(gap)
            rep.add(lv if lv != "OK" else "INFO", "systemd", tp, "续期定时器 %s → %s（%s）：%s" % (name, unit, tool, why),
                    "" if lv == "OK" else "把 OnCalendar 改成 daily 或 *-*-* 00,12:00:00")
            wants = rooted(root, "/etc/systemd/system/timers.target.wants/" + name)
            if not os.path.lexists(wants):
                rep.add("WARN", "systemd", tp, "定时器 %s 可能没启用（timers.target.wants 里没有它）" % name,
                        "用 systemctl list-timers 核对；没启用就 systemctl enable --now %s" % name)
            if cmd:
                check_command_text(rep, cmd, tp, "systemd")


# ---------------------------------------------------------------- Windows 计划任务（win-acme 等）
def scan_win_tasks(rep, root):
    for fp in listfiles(rooted(root, "/Windows/System32/Tasks/*")):
        text = read_text(fp, 512 * 1024) or ""
        if not re.search(r"wacs|win-acme|certify|letsencrypt", text, re.I):
            continue
        rep.jobs.add("win-acme" if re.search(r"wacs|win-acme", text, re.I) else "其他")
        gap = None
        m = re.search(r"<ScheduleByDay>.*?<DaysInterval>(\d+)</DaysInterval>", text, re.S)
        if m:
            gap = float(m.group(1))
        elif "<ScheduleByDay>" in text:
            gap = 1.0
        m = re.search(r"<ScheduleByWeek>.*?<WeeksInterval>(\d+)</WeeksInterval>", text, re.S)
        if m:
            gap = 7.0 * int(m.group(1))
        if "<ScheduleByMonth" in text:
            gap = 31.0
        m = re.search(r"<Repetition>.*?<Interval>(P[^<]+)</Interval>", text, re.S)
        if m:
            g = iso_duration_days(m.group(1))
            if g is not None:
                gap = min(gap, g) if gap else g
        lv, why = judge_gap(gap)
        rep.add(lv if lv != "OK" else "INFO", "Windows 计划任务", fp, "续期计划任务：%s" % why,
                "" if lv == "OK" else "在任务计划程序里改成每天运行")
        settings = re.search(r"<Settings>(.*?)</Settings>", text, re.S)
        if settings and re.search(r"<Enabled>false</Enabled>", settings.group(1), re.I):
            rep.add("CRIT", "Windows 计划任务", fp, "续期计划任务被禁用了，证书不会自动续",
                    "在任务计划程序里启用它，或运行 wacs.exe --setuptaskscheduler")


def iso_duration_days(v):
    m = re.match(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$", v)
    if not m:
        return None
    d, h, mi, s = (int(x) if x else 0 for x in m.groups())
    return d + h / 24.0 + mi / 1440.0 + s / 86400.0


# ---------------------------------------------------------------- acme.sh
def parse_shconf(text):
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line)
        if m:
            v = m.group(2).strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            out[m.group(1)] = v
    return out


def cert_file_check(rep, path, source, where_label):
    text = read_text(path, 256 * 1024)
    if not text:
        return
    certs = pem_to_ders(text)
    if not certs:
        return
    try:
        c = parse_cert(certs[0])
    except ValueError:
        return
    days = (c["not_after"] - rep.now).total_seconds() / 86400.0
    life = (c["not_after"] - c["not_before"]).days
    lv = days_left_level(days)
    rep.add(lv if lv != "OK" else "INFO", source, where_label,
            "本地证书 %s 剩 %.0f 天（到期 %s，总有效期 %d 天，签发方 %s）" % (
                name_str(c["subject"], ("CN",)) or "?", days, c["not_after"].strftime("%Y-%m-%d"), life,
                name_str(c["issuer"])),
            "" if lv == "OK" else "证书没按时续上，先手动跑一次续期看报错")


def acme_homes(root, extra):
    homes = list(extra or [])
    for p in ("/root/.acme.sh", "/etc/acme.sh"):
        homes.append(rooted(root, p))
    homes += glob.glob(rooted(root, "/home/*/.acme.sh"))
    out = []
    for h in homes:
        if os.path.isdir(h) and os.path.abspath(h) not in [os.path.abspath(x) for x in out]:
            out.append(h)
    return out


def scan_acmesh(rep, root, extra=None):
    for home in acme_homes(root, extra):
        ver = None
        m = re.search(r"^VER=([0-9.]+)", read_text(os.path.join(home, "acme.sh"), 64 * 1024) or "", re.M)
        if m:
            ver = m.group(1)
        st, note = ari_status("acme.sh", ver)
        rep.clients.append(("acme.sh", home, ver or "?", st, note))
        rep.installed["acme.sh"] = home
        acct = parse_shconf(read_text(os.path.join(home, "account.conf")))
        no_ari = acct.get("NO_ARI", "") not in ("", "0")
        if no_ari:
            rep.add("WARN", "acme.sh", os.path.join(home, "account.conf"), "account.conf 里设了 NO_ARI=%s，ARI 被关掉了" % acct.get("NO_ARI"),
                    "删掉 NO_ARI，让 CA 告诉客户端什么时候续")
        if st == "不支持":
            rep.add("WARN", "acme.sh", home, "acme.sh %s 不支持 ARI，续期时间全靠写死的天数（默认第 60 天）" % ver,
                    "acme.sh --upgrade 升到 3.1.4 及以上")
        elif st == "待核":
            rep.add("INFO", "acme.sh", home, "没读到 acme.sh 版本号，ARI 支持情况待核", "运行 acme.sh --version")
        for conf in sorted(glob.glob(os.path.join(home, "*", "*.conf"))):
            d = os.path.basename(os.path.dirname(conf))
            base = os.path.basename(conf)[:-5]
            if base != re.sub(r"_ecc$", "", d):
                continue
            c = parse_shconf(read_text(conf))
            dom = c.get("Le_Domain", base)
            ca = c.get("Le_API", "")
            le = "letsencrypt" in ca or ca == ""
            rd = c.get("Le_RenewalDays", "").strip()
            where = conf
            if rd and re.match(r"^-?\d+$", rd):
                n = int(rd)
                if n < 0:
                    lv, why = judge_before_expiry(-n, rep.lifetime)
                else:
                    lv, why = judge_after_issue(n, rep.lifetime)
                if lv != "OK":
                    extra_note = "（acme.sh 3.1.5 起显式 --days 优先于 ARI，升级也救不了）" if n > 0 else ""
                    rep.add(lv if le else "WARN", "acme.sh", where, "%s：Le_RenewalDays=%s，%s%s" % (dom, rd, why, extra_note),
                            "重新 --issue 时去掉 --days（3.1.4+ 交给 ARI），或改成负数表示到期前多少天续，例如 --days -22")
            elif st == "不支持" and le:
                lv, why = judge_after_issue(60, rep.lifetime)
                rep.add(lv, "acme.sh", where, "%s：没写 Le_RenewalDays，老版本按默认第 60 天续，%s" % (dom, why),
                        "acme.sh --upgrade 到 3.1.4+（ARI 默认开启）")
            nrt = c.get("Le_NextRenewTime", "")
            if nrt.isdigit():
                t = dt.datetime.fromtimestamp(int(nrt), UTC)
                late = (rep.now - t).total_seconds() / 86400.0
                if late > 1:
                    rep.add("CRIT", "acme.sh", where,
                            "%s：计划续期时间 %s 已过 %.0f 天还没续上，续期可能已经停了" % (dom, t.strftime("%Y-%m-%d"), late),
                            "手动跑 acme.sh --cron --home %s 看报错；常见原因是换了服务器、DNS 接口密钥失效、80 端口被占" % home)
            cer = os.path.join(os.path.dirname(conf), dom + ".cer")
            if os.path.isfile(cer):
                cert_file_check(rep, cer, "acme.sh", cer)


# ---------------------------------------------------------------- certbot
def parse_certbot_conf(text):
    top, sec = {}, {}
    cur = top
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = sec.setdefault(s[1:-1], {})
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            cur[k.strip()] = v.strip()
    return top, sec


def interval_days(v):
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*(\w*)", v or "")
    if not m:
        return None
    n, u = float(m.group(1)), m.group(2).lower()
    mult = {"": 1, "d": 1, "day": 1, "days": 1, "w": 7, "week": 7, "weeks": 7,
            "h": 1 / 24.0, "hour": 1 / 24.0, "hours": 1 / 24.0, "m": 1 / 1440.0, "minute": 1 / 1440.0,
            "minutes": 1 / 1440.0, "s": 1 / 86400.0, "second": 1 / 86400.0, "seconds": 1 / 86400.0}
    if u not in mult:
        return None
    return n * mult[u]


def scan_certbot(rep, root, extra=None):
    dirs = list(extra or []) + [rooted(root, "/etc/letsencrypt")]
    done = set()
    for d in dirs:
        rdir = os.path.join(d, "renewal")
        if not os.path.isdir(rdir) or os.path.abspath(d) in done:
            continue
        done.add(os.path.abspath(d))
        rep.installed["certbot"] = d
        vers = []
        for conf in listfiles(os.path.join(rdir, "*.conf")):
            name = os.path.basename(conf)[:-5]
            top, sec = parse_certbot_conf(read_text(conf))
            v = top.get("version")
            if v:
                vers.append(v)
            rbe = top.get("renew_before_expiry")
            if rbe:
                n = interval_days(rbe)
                if n is None:
                    rep.add("INFO", "certbot", conf, "%s：renew_before_expiry=%s 看不懂，人工核对" % (name, rbe))
                else:
                    lv, why = judge_before_expiry(n, rep.lifetime)
                    if lv != "OK":
                        st, _ = ari_status("certbot", v)
                        note = "（certbot 4.1+ 的 ARI 能让它提前续，但过大的值仍会每次重签）" if st == "支持" and n < rep.lifetime else ""
                        if st == "支持" and n < rep.lifetime and lv == "WARN":
                            lv = "INFO"
                        rep.add(lv, "certbot", conf, "%s：renew_before_expiry = %s，%s%s" % (name, rbe, why, note),
                                "删掉这一行用默认值（4.0 起剩 1/3 有效期时续），或改成 22 days 左右")
            ar = top.get("autorenew", "").lower()
            if ar in ("false", "no", "0", "off"):
                rep.add("WARN", "certbot", conf, "%s：autorenew = False，这张证书不会自动续" % name,
                        "确认是故意的；否则删掉这一行")
            server = sec.get("renewalparams", {}).get("server", "")
            if "staging" in server:
                rep.add("INFO", "certbot", conf, "%s：用的是 Let's Encrypt 预发布环境（staging），证书浏览器不认" % name)
            cp = top.get("cert") or ""
            cands = [rooted(root, cp)] if cp else []
            cands.append(os.path.join(d, "live", name, "cert.pem"))
            for c in cands:
                if os.path.isfile(c):
                    cert_file_check(rep, c, "certbot", c)
                    break
        ver = max(vers, key=lambda x: parse_version(x) or (0,)) if vers else None
        st, note = ari_status("certbot", ver)
        rep.clients.append(("certbot", d, (ver or "?") + "（renewal 配置里记录的版本）", st, note))
        if st == "不支持":
            rep.add("INFO", "certbot", d, "certbot %s 不支持 ARI；默认到期前 30 天续，64 天证书暂时够用，但 45 天证书时代要升级" % ver,
                    "升级到 4.1.0 及以上（snap/pip/系统包都行），再跑 certbot renew --dry-run")


# ---------------------------------------------------------------- 宝塔
def walk_orders(obj, out):
    if isinstance(obj, dict):
        if isinstance(obj.get("domains"), list):
            out.append(obj)
        for v in obj.values():
            walk_orders(v, out)
    elif isinstance(obj, list):
        for v in obj:
            walk_orders(v, out)


def scan_baota(rep, root, panel=None):
    panel = panel or rooted(root, "/www/server/panel")
    if not os.path.isdir(panel):
        return
    rep.installed["baota"] = panel
    ver = None
    m = re.search(r"version\s*=\s*['\"]([0-9.]+)['\"]", read_text(os.path.join(panel, "class", "common.py"), 128 * 1024) or "")
    if m:
        ver = m.group(1)
    st, note = ari_status("baota", ver)
    rep.clients.append(("宝塔面板", panel, ver or "?", st, note))
    names = set()
    vhost = os.path.join(panel, "vhost")
    have_vhost = False
    for sub in ("nginx", "apache", "openlitespeed"):
        for fp in listfiles(os.path.join(vhost, sub, "*.conf")):
            have_vhost = True
            t = read_text(fp) or ""
            for mm in re.finditer(r"^\s*(?:server_name|ServerName|ServerAlias|vhDomain|vhAliases)\s+([^;\n]+)", t, re.M):
                for n in re.split(r"[\s,]+", mm.group(1)):
                    if n:
                        names.add(n.strip().lower())
    for cf in ("letsencrypt_v2.json", "letsencrypt.json"):
        fp = os.path.join(panel, "config", cf)
        txt = read_text(fp)
        if not txt:
            continue
        try:
            data = json.loads(txt)
        except ValueError:
            rep.add("INFO", "宝塔", fp, "续签配置不是合法 JSON，人工核对")
            continue
        orders = []
        walk_orders(data, orders)
        for o in orders:
            doms = [str(x).lower() for x in o.get("domains", [])]
            label = ",".join(doms[:3]) + ("…" if len(doms) > 3 else "")
            if have_vhost:
                gone = [x for x in doms if x not in names and not (x.startswith("*.") and any(n.endswith(x[1:]) for n in names))]
                if gone:
                    rep.add("WARN", "宝塔", fp, "续签订单 [%s] 里有域名已经不在任何站点配置里：%s。宝塔按整单验证，一个域名失败整单续不上" % (label, ", ".join(gone)),
                            "在宝塔里删掉旧站点对应的证书订单，或给现有站点重新申请只含在用域名的证书")
            at = str(o.get("auth_type", "")).lower()
            to = o.get("auth_to")
            if at in ("http", "tls", "file", "") and isinstance(to, str) and to.startswith("/"):
                if not os.path.isdir(rooted(root, to)):
                    rep.add("WARN", "宝塔", fp, "续签订单 [%s] 的文件验证目录 %s 不存在（站点可能已删），续签会失败" % (label, to),
                            "删掉这个订单或改用 DNS 验证")
            ct = o.get("cert_timeout")
            if isinstance(ct, (int, float)) or (isinstance(ct, str) and ct.isdigit()):
                t = dt.datetime.fromtimestamp(int(ct), UTC)
                days = (t - rep.now).total_seconds() / 86400.0
                lv = days_left_level(days)
                rep.add(lv if lv != "OK" else "INFO", "宝塔", fp, "续签订单 [%s] 证书剩 %.0f 天（%s 到期）" % (label, days, t.strftime("%Y-%m-%d")),
                        "" if lv == "OK" else "在宝塔 SSL 页面手动续签看报错")


# ---------------------------------------------------------------- win-acme
def load_json_loose(text):
    text = re.sub(r"^\s*//.*$", "", text or "", flags=re.M)
    return json.loads(text)


def scan_winacme(rep, root, extra=None):
    cands = list(extra or [])
    for p in ("/ProgramData/win-acme", "/win-acme", "/tools/win-acme", "/Program Files/win-acme"):
        cands.append(rooted(root, p))
    files = []
    for c in cands:
        if os.path.isfile(c) and c.endswith(".json"):
            files.append(c)
        elif os.path.isdir(c):
            files += glob.glob(os.path.join(c, "settings.json")) + glob.glob(os.path.join(c, "*", "settings.json"))
    seen = set()
    for fp in files:
        if os.path.abspath(fp) in seen:
            continue
        seen.add(os.path.abspath(fp))
        rep.installed["win-acme"] = fp
        try:
            data = load_json_loose(read_text(fp))
        except ValueError:
            rep.add("INFO", "win-acme", fp, "settings.json 不是合法 JSON，人工核对")
            continue
        stask = data.get("ScheduledTask", {}) if isinstance(data, dict) else {}
        days = stask.get("RenewalDays")
        default = days is None
        days = 55 if default else days
        disabled = bool(stask.get("RenewalDisableServerSchedule", False))
        rep.clients.append(("win-acme", fp, "?", "待核", "从配置读不到版本，运行 wacs.exe --version；" + ARI_TABLE["win-acme"]["note"]))
        try:
            n = int(days)
        except (TypeError, ValueError):
            continue
        lv, why = judge_after_issue(n, rep.lifetime)
        if lv == "OK":
            continue
        tag = "RenewalDays 用默认值 55" if default else "RenewalDays = %d" % n
        if disabled:
            rep.add(lv, "win-acme", fp, "%s，而且 RenewalDisableServerSchedule=true 关掉了 ARI：%s" % (tag, why),
                    "把 RenewalDays 改成 40 左右，并删掉 RenewalDisableServerSchedule")
        else:
            rep.add("WARN", "win-acme", fp, "%s：%s。2.2.9.1 及以上版本会按 ARI 提前续，低于这个版本就靠这个数" % (tag, why),
                    "确认 wacs.exe 版本 ≥ 2.2.9.1；保险起见把 RenewalDays 改成 40 左右")


def cross_check(rep):
    for tool, where in rep.installed.items():
        if tool in ("win-acme",):
            if tool not in rep.jobs:
                rep.add("INFO", tool, where, "没读到 win-acme 的计划任务（可能没权限读 C:\\Windows\\System32\\Tasks）",
                        "运行 schtasks /query /fo LIST | findstr /i acme 核对")
            continue
        if tool not in rep.jobs:
            rep.add("WARN", tool, where, "装了 %s，但在 crontab 和 systemd 定时器里都没找到它的续期任务" % ("宝塔面板" if tool == "baota" else tool),
                    "acme.sh 用 acme.sh --install-cronjob；certbot 看 systemctl list-timers 里有没有 certbot.timer 或 snap.certbot.renew.timer"
                    if tool != "baota" else "宝塔的续签任务在面板“计划任务”里，确认“续签 Let's Encrypt 证书”任务还在")


# ---------------------------------------------------------------- X.509 DER 解析（只取主题、签发方、有效期）
OID_EKU = b"\x55\x1d\x25"
EKU_NAMES = {b"\x2b\x06\x01\x05\x05\x07\x03\x01": "serverAuth", b"\x2b\x06\x01\x05\x05\x07\x03\x02": "clientAuth",
             b"\x2b\x06\x01\x05\x05\x07\x03\x03": "codeSigning", b"\x2b\x06\x01\x05\x05\x07\x03\x04": "emailProtection",
             b"\x55\x1d\x25\x00": "anyExtendedKeyUsage"}
OIDS = {b"\x55\x04\x03": "CN", b"\x55\x04\x0a": "O", b"\x55\x04\x0b": "OU", b"\x55\x04\x06": "C"}


def _tlv(buf, i):
    if i + 2 > len(buf):
        raise ValueError("DER 截断")
    tag = buf[i]
    ln = buf[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4:
            raise ValueError("DER 长度不支持")
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    if i + ln > len(buf):
        raise ValueError("DER 截断")
    return tag, i, i + ln


def _children(buf, start, end):
    out = []
    i = start
    while i < end:
        tag, s, e = _tlv(buf, i)
        out.append((tag, s, e))
        i = e
    return out


def _str(tag, raw):
    if tag == 0x1E:
        return raw.decode("utf-16-be", errors="replace")
    if tag in (0x14,):
        return raw.decode("latin-1")
    return raw.decode("utf-8", errors="replace")


def _name(buf, s, e):
    out = {}
    for _t, ss, se in _children(buf, s, e):          # SET
        for _t2, as_, ae in _children(buf, ss, se):  # SEQ
            kids = _children(buf, as_, ae)
            if len(kids) < 2:
                continue
            oid = bytes(buf[kids[0][1]:kids[0][2]])
            key = OIDS.get(oid)
            if key:
                out.setdefault(key, []).append(_str(kids[1][0], bytes(buf[kids[1][1]:kids[1][2]])))
    return out


def _time(tag, raw):
    s = raw.decode("ascii").rstrip("Z")
    if tag == 0x17:
        yy = int(s[:2])
        s = ("19" if yy >= 50 else "20") + s
    s = (s + "00")[:14] if len(s) == 12 else s[:14]
    return dt.datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=UTC)


def parse_cert(der):
    buf = memoryview(der) if not isinstance(der, memoryview) else der
    buf = bytes(buf)
    try:
        _t, s, e = _tlv(buf, 0)
        tbs_t, ts, te = _children(buf, s, e)[0]
        kids = _children(buf, ts, te)
        if kids and kids[0][0] == 0xA0:
            kids = kids[1:]
        issuer = _name(buf, kids[2][1], kids[2][2])
        val = _children(buf, kids[3][1], kids[3][2])
        subject = _name(buf, kids[4][1], kids[4][2])
        nb = _time(val[0][0], buf[val[0][1]:val[0][2]])
        na = _time(val[1][0], buf[val[1][1]:val[1][2]])
        eku = None   # None=没有 EKU 扩展（不限用途）；否则是用途列表
        for tag, es, ee in kids[6:]:
            if tag != 0xA3:
                continue
            for _t, xs, xe in _children(buf, *_children(buf, es, ee)[0][1:]):
                parts = _children(buf, xs, xe)
                if not parts or bytes(buf[parts[0][1]:parts[0][2]]) != OID_EKU:
                    continue
                octet = parts[-1]
                inner = _children(buf, octet[1], octet[2])[0]
                eku = [EKU_NAMES.get(bytes(buf[o[1]:o[2]]), "OID:" + bytes(buf[o[1]:o[2]]).hex())
                       for o in _children(buf, inner[1], inner[2])]
    except (IndexError, ValueError, UnicodeDecodeError) as ex:
        raise ValueError("证书解析失败：%s" % ex)
    return {"subject": subject, "issuer": issuer, "not_before": nb, "not_after": na, "eku": eku}


def pem_to_ders(text):
    out = []
    for b in re.findall(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text, re.S):
        try:
            out.append(base64.b64decode("".join(b.split())))
        except ValueError:
            pass
    return out


def name_str(n, keys=("O", "CN")):
    parts = []
    for k in keys:
        for v in n.get(k, []):
            if v not in parts:
                parts.append(v)
    return " / ".join(parts)


# ---------------------------------------------------------------- eku-scan：公网证书去掉 clientAuth 后双向认证会断在哪
# 只按签发方组织名（O）/CN 关键字粗判“公网 CA”；自签名（签发方=主题）视为私有。核对日期 2026-12-11。
PUBLIC_CA_HINTS = ("let's encrypt", "digicert", "sectigo", "comodo", "globalsign", "zerossl", "godaddy", "starfield",
                   "amazon", "google trust services", "entrust", "geotrust", "rapidssl", "thawte", "trustasia",
                   "certum", "buypass", "ssl.com", "encryption everywhere", "cpanel", "actalis", "harica",
                   "microsoft azure rsa tls", "microsoft azure ecc tls", "cloudflare", "telesec", "swisssign",
                   "e-tugra", "identrust", "certainly", "secom", "wotrus", "cfca",
                   "internet security research group", "isrg root", "usertrust", "baltimore cybertrust", "quovadis")

EKU_DATES = [
    ("2026-02-11", "Let's Encrypt 默认配置不再带 clientAuth（之后续出来的证书都只能当服务器证书）",
     "https://letsencrypt.org/2025/05/14/ending-tls-client-authentication/"),
    ("2026-06-15", "Chrome 根证书计划：此后新披露的中间 CA 只能签 serverAuth；各家公网 CA 2026 年中前后陆续停发 clientAuth",
     "https://googlechrome.github.io/chromerootprogram/crp/policy"),
    ("2026-07-08", "Let's Encrypt 临时 tlsclient 配置关停，再也签不出带 clientAuth 的证书；最后一批 10 月初过期",
     "https://letsencrypt.org/2025/05/14/ending-tls-client-authentication/"),
    ("2027-03-15", "Chrome 根证书计划 v1.8：此后签发的公网 TLS 证书必须只带 serverAuth（所有公网 CA 的最后期限）",
     "https://googlechrome.github.io/chromerootprogram/crp/policy"),
]

# (正则, 软件, 含义)；第 1 组是证书路径。role=client 表示“本机拿这张证书去连别人”
CLIENT_CERT_RULES = [
    (re.compile(r"^\s*(?:proxy|grpc|uwsgi)_ssl_certificate\s+([^;\s]+)\s*;", re.M), "nginx", "client"),
    (re.compile(r"^\s*smtp_tls_cert_file\s*=\s*(\S+)", re.M), "Postfix", "client"),
    (re.compile(r"^\s*smtp_tls_chain_files\s*=\s*([^,\s]+)", re.M), "Postfix", "client"),
    (re.compile(r"^\s*SSLProxyMachineCertificateFile\s+\"?([^\"\s]+)", re.M | re.I), "Apache", "client"),
    (re.compile(r"^\s*server\s+\S+\s+\S+.*?\bcrt\s+(\S+)", re.M), "HAProxy", "client"),
    (re.compile(r"(?:^|\s)(?:--cert|-E)\s+[\"']?([^\s\"':]+\.(?:pem|crt|cer))", re.M), "curl", "client"),
    (re.compile(r"\bcert\s*=\s*\(?\s*[rRbB]?[\"']([^\"']+\.(?:pem|crt|cer))[\"']"), "Python requests/httpx", "client"),
    (re.compile(r"^\s*ssl_client_certificate\s+([^;\s]+)\s*;", re.M), "nginx", "verify"),
    (re.compile(r"^\s*SSLCACertificateFile\s+\"?([^\"\s]+)", re.M | re.I), "Apache", "verify-maybe"),
]
XMPP_RULE = re.compile(r"^\s*certificates?\s*=\s*\"([^\"]+)\"", re.M)          # Prosody
EJ_RULE = re.compile(r"^\s*-\s*\"?([^\"\s]+\.pem)\"?", re.M)                    # ejabberd certfiles 列表
CONF_DIRS = ["etc/nginx", "etc/postfix", "etc/haproxy", "etc/apache2", "etc/httpd", "etc/prosody",
             "etc/ejabberd", "opt/ejabberd/conf", "usr/local/nginx/conf", "www/server/nginx/conf",
             "www/server/panel/vhost/nginx"]
CONF_EXT = (".conf", ".cf", ".cfg", ".lua", ".yml", ".yaml", ".sh", ".py", ".env", ".ini", "")


def is_public_ca(c):
    if c["issuer"] == c["subject"]:
        return False
    txt = (name_str(c["issuer"], ("O", "CN")) or "").lower()
    return any(h in txt for h in PUBLIC_CA_HINTS)


def is_public_ca_cert(c):
    """CA 包里的证书（根证书是自签名的）按主题和签发方关键字判断。"""
    txt = ((name_str(c["subject"], ("O", "CN")) or "") + " " + (name_str(c["issuer"], ("O", "CN")) or "")).lower()
    return any(h in txt for h in PUBLIC_CA_HINTS)


def eku_text(eku):
    return "没有 EKU 扩展（不限用途）" if eku is None else (", ".join(eku) or "空")


def can_client(eku):
    return eku is None or "clientAuth" in eku or "anyExtendedKeyUsage" in eku


def load_certs_from(path):
    try:
        with open(path, "rb") as f:
            raw = f.read(512 * 1024)
    except OSError:
        return None
    text = raw.decode("latin-1")
    ders = pem_to_ders(text) if "BEGIN CERTIFICATE" in text else ([raw] if raw[:1] == b"\x30" else [])
    out = []
    for d in ders:
        try:
            out.append(parse_cert(d))
        except ValueError:
            pass
    return out


def resolve(root, base_dir, p):
    p = p.strip().strip("\"'")
    if p.startswith("data:") or "$" in p or "{" in p:
        return None
    if re.match(r"^[A-Za-z]:[\\/]", p):
        return p
    if p.startswith("/"):
        return rooted(root, p)
    return os.path.normpath(os.path.join(base_dir, p))


def judge_client_cert(rep, c, soft, where, path):
    days = (c["not_after"] - rep.now).total_seconds() / 86400.0
    who = "%s（签发方 %s，到期 %s）" % (name_str(c["subject"], ("CN",)) or "?", name_str(c["issuer"]) or "?",
                                    c["not_after"].strftime("%Y-%m-%d"))
    pub = is_public_ca(c)
    if days < 0:
        rep.add("CRIT", soft, where, "客户端证书 %s 已过期" % who,
                "公网 CA 续出来的新证书不会再带 clientAuth，别指望续期解决；改用私有 CA 签发客户端证书" if pub else "")
        return
    if not can_client(c["eku"]):
        rep.add("CRIT", soft, where,
                "拿 %s 当客户端证书，但它的用途只有 %s，没有 clientAuth；对端校验用途时会拒绝，"
                "OpenSSL 1.1.1 报 unsupported certificate purpose、3.x 报 unsuitable certificate purpose，"
                "Go 报 incompatible key usage" % (who, eku_text(c["eku"])),
                ("这是公网 CA 证书，续一次就丢了 clientAuth，换别家公网 CA 也一样；改用私有 CA（step-ca、"
                 "OpenSSL 自建、对端指定的 CA）签带 clientAuth 的客户端证书，并把根证书交给对端"
                 if pub else "重新签一张带 extendedKeyUsage=clientAuth 的证书"))
        return
    if pub:
        rep.add("WARN", soft, where,
                "客户端证书 %s 现在还带 clientAuth，剩 %.0f 天；下次续期后新证书不会再有 clientAuth，"
                "那天起双向认证会断" % (who, days),
                "到期前改用私有 CA 签客户端证书，先和对端约好信任哪个根；续期脚本里加一步 EKU 检查")
        return
    rep.add("OK", soft, where, "客户端证书 %s 用途 %s，签发方看着是私有 CA，不受公网 CA 停发 clientAuth 影响" % (
        who, eku_text(c["eku"])))


def judge_verify_bundle(rep, certs, soft, where, role):
    pubs = [c for c in certs if is_public_ca_cert(c)]
    if not pubs:
        return
    names = "、".join(sorted({name_str(c["subject"], ("CN",)) or name_str(c["subject"]) for c in pubs})[:4])
    lv = "WARN" if role == "verify" else "INFO"
    rep.add(lv, soft, where,
            "用公网 CA（%s）校验对方的客户端证书；对方续期后拿不到带 clientAuth 的公网证书，会连不上你" % names,
            "和对接方约定改用私有 CA（你签发或对方提供根证书），把 ssl_client_certificate 换成私有根；"
            "过渡期两套根并存" if role == "verify" else
            "这一行只在同时开了 SSLVerifyClient 时才是校验客户端证书；没开可以忽略")


def iter_conf_files(root, extra):
    seen = set()
    starts = [os.path.join(root, d) for d in CONF_DIRS] + list(extra or [])
    for st in starts:
        if os.path.isfile(st):
            cands = [st]
        elif os.path.isdir(st):
            cands = []
            for dp, dns, fns in os.walk(st):
                dns[:] = [x for x in dns if x not in ("node_modules", ".git", "__pycache__", "venv", ".venv")]
                for fn in fns:
                    if os.path.splitext(fn)[1].lower() in CONF_EXT:
                        cands.append(os.path.join(dp, fn))
        else:
            continue
        for p in cands:
            ap = os.path.abspath(p)
            if ap not in seen:
                seen.add(ap)
                yield ap


def scan_eku(rep, root, extra_paths=None, cert_files=None):
    hits = 0
    for path in iter_conf_files(root, extra_paths):
        text = read_text(path, 1024 * 1024)
        if not text:
            continue
        base = os.path.dirname(path)
        rules = list(CLIENT_CERT_RULES)
        low = path.replace("\\", "/").lower()
        if "prosody" in low and ("s2s" in text or "modules_enabled" in text):
            rules.append((XMPP_RULE, "Prosody（服务器互联 s2s）", "client"))
        if "ejabberd" in low and "certfiles" in text:
            rules.append((EJ_RULE, "ejabberd（服务器互联 s2s）", "client"))
        for rx, soft, role in rules:
            for m in rx.finditer(text):
                if soft == "Apache" and role == "verify-maybe" and not re.search(r"SSLVerifyClient\s+(require|optional)", text, re.I):
                    continue
                if role == "verify-maybe":
                    role_eff = "verify"
                else:
                    role_eff = role
                line = text.count("\n", 0, m.start()) + 1
                where = "%s:%d" % (path, line)
                cp = resolve(root, base, m.group(1))
                if not cp:
                    rep.add("INFO", soft, where, "证书路径 %s 含变量，没法静态解析" % m.group(1), "手动用 eku-scan --cert 指定文件再查一次")
                    continue
                hits += 1
                certs = load_certs_from(cp)
                if certs is None:
                    rep.add("WARN", soft, where, "引用的证书文件 %s 读不到" % cp, "确认路径；用 --root 扫备份时路径要在备份里")
                    continue
                if not certs:
                    rep.add("INFO", soft, where, "%s 里没解析出证书" % cp)
                    continue
                if role_eff == "client":
                    judge_client_cert(rep, certs[0], soft, where, cp)
                else:
                    judge_verify_bundle(rep, certs, soft, where, role)
    for cf in cert_files or []:
        certs = load_certs_from(cf)
        if not certs:
            rep.add("WARN", "证书文件", cf, "读不到或没解析出证书")
            continue
        c = certs[0]
        days = (c["not_after"] - rep.now).total_seconds() / 86400.0
        pub = is_public_ca(c)
        msg = "%s 用途：%s；签发方 %s（%s）；到期 %s（剩 %.0f 天）" % (
            name_str(c["subject"], ("CN",)) or "?", eku_text(c["eku"]), name_str(c["issuer"]) or "?",
            "公网 CA" if pub else "看着是私有 CA/自签", c["not_after"].strftime("%Y-%m-%d"), days)
        if pub and can_client(c["eku"]) and c["eku"] is not None:
            rep.add("WARN", "证书文件", cf, msg + "；还带 clientAuth，下次续期就没了",
                    "如果这张证书被拿去做双向认证的客户端证书，到期前换私有 CA")
        else:
            rep.add("INFO", "证书文件", cf, msg, "" if can_client(c["eku"]) else "不能当客户端证书用")
        hits += 1
    if not hits:
        rep.add("INFO", "eku-scan", root, "没找到把证书当客户端证书用的配置（nginx proxy_ssl_certificate、Postfix smtp_tls_cert_file、"
                "HAProxy server crt、Apache SSLProxyMachineCertificateFile、Prosody/ejabberd、curl --cert、requests cert=）",
                "配置在别处就用 --path 指定目录或文件；单独查证书用 --cert")
    return hits


# ---------------------------------------------------------------- 联网检查域名
def parse_target(t):
    t = t.strip()
    t = re.sub(r"^https?://", "", t).split("/")[0]
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else 443
        return host, port
    if t.count(":") == 1:
        h, p = t.split(":")
        return h, int(p)
    return t, 443


def fetch_cert(host, port, timeout=8.0):
    """返回 (DER, 校验错误或 None)。只做 TLS 握手，不发 HTTP 请求。"""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                return ss.getpeercert(binary_form=True), None
    except ssl.SSLCertVerificationError as ex:
        err = ex.verify_message or str(ex)
    ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx2.check_hostname = False
    ctx2.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx2.wrap_socket(sock, server_hostname=host) as ss:
            return ss.getpeercert(binary_form=True), err


def check_domains(rep, targets, warn=14, crit=7, timeout=8.0, fetch=fetch_cert):
    for t in targets:
        if not t.strip() or t.strip().startswith("#"):
            continue
        host, port = parse_target(t)
        row = {"target": "%s:%d" % (host, port)}
        try:
            der, err = fetch(host, port, timeout)
            c = parse_cert(der)
        except (OSError, ValueError) as ex:
            row.update(days=None, error="连不上或握手失败：%s" % ex)
            rep.domains.append(row)
            rep.add("CRIT", "域名", row["target"], row["error"], "确认域名、端口和防火墙；网站本身打不开也算")
            continue
        days = (c["not_after"] - rep.now).total_seconds() / 86400.0
        life = (c["not_after"] - c["not_before"]).total_seconds() / 86400.0
        row.update(days=days, not_after=c["not_after"].strftime("%Y-%m-%d"), issuer=name_str(c["issuer"]),
                   life=round(life), error=err or "")
        rep.domains.append(row)
        if err and "local issuer" in err and days > crit:
            # 多半是运行本工具的机器根证书库不全（Windows 上常见），不一定是网站的问题
            rep.add("WARN", "域名", row["target"], "本机校验不过：%s（剩 %.0f 天，签发方 %s）" % (err, days, row["issuer"]),
                    "多半是本机根证书库缺这家 CA；换一台机器或用 openssl s_client -connect %s -servername %s 复核" % (row["target"], host))
        elif err:
            rep.add("CRIT", "域名", row["target"], "证书校验失败：%s（剩 %.0f 天）" % (err, days), "浏览器会报不安全，先修证书")
        else:
            lv = days_left_level(days, warn, crit)
            if lv != "OK":
                rep.add(lv, "域名", row["target"], "证书只剩 %.0f 天（%s 到期，签发方 %s）" % (days, row["not_after"], row["issuer"]),
                        "检查这个站的续期任务和日志")


# ---------------------------------------------------------------- macOS .pkg（xar）签名链
XAR_HDR = struct.Struct(">4sHHQQI")
APPLE_OLD_SUBCA_END = dt.datetime(2027, 2, 1, tzinfo=UTC)


def xar_certs(path):
    """返回 [(签名类型, [DER...])]；不是 xar 抛 ValueError。只读文件头和目录，不解包。"""
    with open(path, "rb") as f:
        head = f.read(XAR_HDR.size)
        if len(head) < XAR_HDR.size or head[:4] != b"xar!":
            raise ValueError("不是 xar 格式（可能是目录式老包或损坏）")
        _m, hsize, _v, clen, _ulen, _ck = XAR_HDR.unpack(head)
        if clen > 64 * 1024 * 1024:
            raise ValueError("目录区过大")
        f.seek(hsize)
        comp = f.read(clen)
    try:
        toc = zlib.decompress(comp)
        tree = ET.fromstring(toc)
    except (zlib.error, ET.ParseError) as ex:
        raise ValueError("xar 目录解不开：%s" % ex)
    out = []
    for el in tree.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag in ("signature", "x-signature"):
            ders = []
            for c in el.iter():
                if c.tag.rsplit("}", 1)[-1] == "X509Certificate" and c.text:
                    try:
                        ders.append(base64.b64decode("".join(c.text.split())))
                    except ValueError:
                        pass
            out.append((el.get("style", tag), ders))
    return out


def judge_pkg(path, now):
    row = {"file": path, "leaf": "", "inter": "", "leaf_end": "", "inter_end": "", "verdict": "", "level": "INFO"}
    try:
        sigs = xar_certs(path)
    except (OSError, ValueError) as ex:
        row.update(verdict="读不了：%s" % ex, level="INFO")
        return row
    sigs = [s for s in sigs if s[1]]
    if not sigs:
        row.update(verdict="未签名（与这次到期无关）")
        return row
    certs = [parse_cert(d) for d in sigs[0][1]]
    subjects = [c["subject"] for c in certs]
    leaf = next((c for c in certs if not any(c["subject"] == o["issuer"] for o in certs if o is not c)), certs[0])
    inter = next((c for c in certs if c["subject"] == leaf["issuer"] and c is not leaf), None)
    row["leaf"] = name_str(leaf["subject"], ("CN",))
    row["leaf_end"] = leaf["not_after"].strftime("%Y-%m-%d")
    if inter is None:
        row.update(verdict="签名里没带中间证书，待核：在 Mac 上 pkgutil --check-signature 看", level="WARN")
        return row
    row["inter"] = name_str(inter["subject"], ("CN", "OU"))
    row["inter_end"] = inter["not_after"].strftime("%Y-%m-%d")
    cn = " ".join(inter["subject"].get("CN", []))
    ous = " ".join(inter["subject"].get("OU", []))
    if "Developer ID Certification Authority" not in cn:
        row.update(verdict="不是 Developer ID 签名（App Store、企业自签等），不在这次公告范围")
        return row
    if "G2" in ous or "G2" in cn:
        row.update(verdict="中间证书是 G2，不受 2027-02-01 到期影响", level="OK")
        return row
    when = "已经过了 2027-02-01，这个包现在就装不上" if now >= APPLE_OLD_SUBCA_END else "2027-02-01 起装不上"
    row.update(verdict="旧 Developer ID 中间证书（不是 G2）：%s，要用 G2 签发的新 Developer ID Installer 证书重签" % when,
               level="CRIT")
    _ = subjects
    return row


def scan_pkgs(rep, paths):
    files = []
    for p in paths:
        if os.path.isdir(p) and not p.lower().endswith((".pkg", ".mpkg")):
            for dp, dns, fns in os.walk(p):
                for d in list(dns):
                    if d.lower().endswith((".pkg", ".mpkg")):
                        files.append(os.path.join(dp, d))
                        dns.remove(d)
                files += [os.path.join(dp, f) for f in fns if f.lower().endswith((".pkg", ".mpkg"))]
        else:
            files.append(p)
    for fp in sorted(files):
        if os.path.isdir(fp):
            row = {"file": fp, "leaf": "", "inter": "", "leaf_end": "", "inter_end": "",
                   "verdict": "目录式老格式安装包，待核：在 Mac 上 pkgutil --check-signature 看", "level": "INFO"}
        else:
            row = judge_pkg(fp, rep.now)
        rep.pkgs.append(row)
        if row["level"] in ("CRIT", "WARN"):
            rep.add(row["level"], ".pkg", fp, row["verdict"],
                    "productsign --sign \"Developer ID Installer: 你的名字 (TEAMID)\" 旧.pkg 新.pkg，再 xcrun notarytool submit 公证")


# ---------------------------------------------------------------- 报告
def md_escape(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def render_markdown(rep, title="证书续期自检报告", what="scan"):
    crit = sum(1 for f in rep.findings if f["level"] == "CRIT")
    warn = sum(1 for f in rep.findings if f["level"] == "WARN")
    L = ["# %s" % title, ""]
    L.append("- 生成时间：%s（UTC）  工具版本：cert-renew-audit %s" % (rep.now.strftime("%Y-%m-%d %H:%M"), VERSION))
    if what in ("scan",):
        L.append("- 判断口径：按 %d 天证书算（Let's Encrypt 2027-02-10 起的默认值）；官方建议在有效期约 2/3 处续，或交给 ARI" % rep.lifetime)
    concl = "有 %d 项严重、%d 项需要注意" % (crit, warn) if (crit or warn) else "没发现问题"
    L.append("- 结论：**%s**（退出码 %d）" % (concl, rep.exit_code()))
    L.append("- 本工具只读：没有修改、删除、新建任何配置文件或证书")
    L.append("")
    probs = sorted([f for f in rep.findings if f["level"] in ("CRIT", "WARN")], key=lambda f: LEVELS[f["level"]])
    L.append("## 要处理的问题")
    L.append("")
    if probs:
        L.append("| 级别 | 来源 | 位置 | 问题 | 建议 |")
        L.append("|---|---|---|---|---|")
        for f in probs:
            L.append("| %s | %s | `%s` | %s | %s |" % (LEVEL_CN[f["level"]], f["source"], md_escape(f["where"]),
                                                    md_escape(f["msg"]), md_escape(f["advice"])))
    else:
        L.append("没有。")
    L.append("")
    if rep.clients:
        L.append("## 客户端版本与 ARI 支持")
        L.append("")
        L.append("| 客户端 | 位置 | 版本 | ARI | 说明 |")
        L.append("|---|---|---|---|---|")
        for c in rep.clients:
            L.append("| %s | `%s` | %s | %s | %s |" % tuple(md_escape(x) for x in c))
        L.append("")
    if rep.domains:
        L.append("## 域名实测")
        L.append("")
        L.append("| 域名 | 剩余天数 | 到期日 | 签发方 | 证书总有效期 | 备注 |")
        L.append("|---|---|---|---|---|---|")
        for d in rep.domains:
            if d.get("days") is None:
                L.append("| %s | - | - | - | - | %s |" % (d["target"], md_escape(d.get("error", ""))))
            else:
                L.append("| %s | %.0f | %s | %s | %s 天 | %s |" % (d["target"], d["days"], d["not_after"],
                                                                md_escape(d["issuer"]), d["life"], md_escape(d["error"])))
        L.append("")
    if rep.pkgs:
        L.append("## macOS .pkg 签名链")
        L.append("")
        L.append("| 文件 | 签名证书 | 证书到期 | 中间证书 | 结论 |")
        L.append("|---|---|---|---|---|")
        for p in rep.pkgs:
            L.append("| `%s` | %s | %s | %s | %s |" % (md_escape(p["file"]), md_escape(p["leaf"]), p["leaf_end"],
                                                     md_escape(p["inter"]), md_escape(p["verdict"])))
        L.append("")
    infos = [f for f in rep.findings if f["level"] in ("INFO", "OK")]
    if infos:
        L.append("## 其他记录（不用处理）")
        L.append("")
        for f in infos:
            L.append("- [%s] `%s`：%s%s" % (f["source"], f["where"], f["msg"], ("。" + f["advice"]) if f["advice"] else ""))
        L.append("")
    if what == "eku":
        L.append("## 关键日期（公网证书去掉 clientAuth）")
        L.append("")
        L.append("| 日期 | 事件 | 来源 |")
        L.append("|---|---|---|")
        for d, e, s in EKU_DATES:
            L.append("| %s | %s | %s |" % (d, e, s))
        L.append("")
        L.append("只有“拿公网证书当客户端证书”的那一跳会断；网站 HTTPS 本身不受影响。")
        L.append("")
    if what == "scan":
        L.append("## 关键日期")
        L.append("")
        L.append("| 日期 | 事件 | 来源 |")
        L.append("|---|---|---|")
        for d, e, s in KEY_DATES:
            L.append("| %s | %s | %s |" % (d, e, s))
        L.append("")
    return "\n".join(L)


def render_json(rep):
    return json.dumps({"version": VERSION, "now": rep.now.isoformat(), "exit_code": rep.exit_code(),
                       "findings": rep.findings, "clients": rep.clients, "domains": rep.domains, "pkgs": rep.pkgs},
                      ensure_ascii=False, indent=2)


# ---------------------------------------------------------------- 命令行
def parse_now(s):
    if not s:
        return dt.datetime.now(UTC)
    return dt.datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=UTC)


def default_root():
    if os.name == "nt":
        return os.environ.get("SystemDrive", "C:") + "\\"
    return "/"


def read_targets(args):
    t = list(getattr(args, "domains", None) or [])
    f = getattr(args, "domains_file", None)
    if f:
        t += (read_text(f) or "").splitlines()
    return t


def run_scan(rep, args):
    root = args.root or default_root()
    scan_cron(rep, root)
    scan_systemd(rep, root)
    scan_win_tasks(rep, root)
    scan_acmesh(rep, root, args.acme_home)
    scan_certbot(rep, root, args.certbot_dir)
    scan_baota(rep, root, args.bt_panel)
    scan_winacme(rep, root, args.win_acme)
    cross_check(rep)
    if not rep.installed and not rep.jobs:
        rep.add("INFO", "扫描", root, "没找到 acme.sh、certbot、宝塔、win-acme 的配置，也没找到续期定时任务",
                "如果装在别处，用 --acme-home / --certbot-dir / --bt-panel / --win-acme 指定")


def emit(rep, args, title, what):
    out = render_json(rep) if args.json else render_markdown(rep, title, what)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out + "\n")
        print("报告已写到 %s；退出码 %d" % (args.output, rep.exit_code()))
    else:
        try:
            sys.stdout.write(out + "\n")
        except UnicodeEncodeError:
            sys.stdout.buffer.write((out + "\n").encode("utf-8"))
    return rep.exit_code()


def build_parser():
    p = argparse.ArgumentParser(prog="cert_renew_audit.py", description="证书续期自检（只读，不改任何文件）")
    p.add_argument("--version", action="version", version="cert-renew-audit " + VERSION)
    sub = p.add_subparsers(dest="cmd")

    def common(sp):
        sp.add_argument("-o", "--output", help="报告写到这个文件（默认打印到屏幕）")
        sp.add_argument("--json", action="store_true", help="输出 JSON 而不是 Markdown")
        sp.add_argument("--now", help="按这个日期判断（YYYY-MM-DD，默认今天），便于演练")

    s = sub.add_parser("scan", help="扫本机续期配置；可顺带 --domain 检查域名")
    common(s)
    s.add_argument("--root", help="从这个目录当根开始找（默认 / 或系统盘），可指向备份或容器文件系统")
    s.add_argument("--lifetime", type=int, default=64, help="按多少天的证书判断（默认 64；想看 2028 年的情况填 45）")
    s.add_argument("--acme-home", action="append", help="acme.sh 目录（可多次）")
    s.add_argument("--certbot-dir", action="append", help="certbot 配置目录，默认 /etc/letsencrypt")
    s.add_argument("--bt-panel", help="宝塔面板目录，默认 /www/server/panel")
    s.add_argument("--win-acme", action="append", help="win-acme 的 settings.json 或所在目录")
    s.add_argument("--domain", dest="domains", action="append", help="顺带检查的域名（可多次，host 或 host:port）")
    s.add_argument("--domains-file", help="域名列表文件，一行一个")
    s.add_argument("--warn-days", type=int, default=14)
    s.add_argument("--crit-days", type=int, default=7)
    s.add_argument("--timeout", type=float, default=8.0)

    c = sub.add_parser("check", help="连一遍域名，报剩余天数和签发方")
    common(c)
    c.add_argument("domains", nargs="*", help="域名，host 或 host:port")
    c.add_argument("--domains-file", help="域名列表文件，一行一个")
    c.add_argument("--warn-days", type=int, default=14)
    c.add_argument("--crit-days", type=int, default=7)
    c.add_argument("--timeout", type=float, default=8.0)

    a = sub.add_parser("ari", help="查客户端版本是否支持 ARI，例如：ari certbot 3.0.1")
    a.add_argument("client", nargs="?", help="certbot / acme.sh / win-acme / lego / caddy / baota；不填列出全表")
    a.add_argument("ver", nargs="?")

    e = sub.add_parser("eku-scan", help="查双向认证里拿公网证书当客户端证书的配置（公网 CA 已停发 clientAuth）")
    common(e)
    e.add_argument("--root", help="从这个目录当根开始找（默认 / 或系统盘）")
    e.add_argument("--path", action="append", help="额外要扫的配置目录或文件（可多次，比如代码仓库、脚本目录）")
    e.add_argument("--cert", action="append", help="单独查这张证书的用途（PEM/DER，可多次）")

    k = sub.add_parser("pkg-scan", help="查 macOS .pkg 的签名中间证书是不是 Developer ID G2")
    common(k)
    k.add_argument("paths", nargs="+", help=".pkg 文件或目录（递归找 .pkg）")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "ari":
            if not args.client:
                print("| 客户端 | 支持 ARI 的最低版本 | 发布日期 | 说明 | 来源 |")
                print("|---|---|---|---|---|")
                for k, v in ARI_TABLE.items():
                    print("| %s | %s | %s | %s | %s |" % (k, v["min"] or "待核", v["date"], v["note"], v["src"]))
                return 0
            st, note = ari_status(args.client, args.ver)
            print("%s %s：%s。%s" % (args.client, args.ver or "", st, note))
            return {"支持": 0, "不支持": 1}.get(st, 3)
        if args.cmd == "scan":
            rep = Report(parse_now(args.now), args.lifetime)
            run_scan(rep, args)
            t = read_targets(args)
            if t:
                check_domains(rep, t, args.warn_days, args.crit_days, args.timeout)
            return emit(rep, args, "证书续期自检报告", "scan")
        if args.cmd == "check":
            rep = Report(parse_now(args.now), 64)
            t = read_targets(args)
            if not t:
                print("没给域名", file=sys.stderr)
                return 3
            check_domains(rep, t, args.warn_days, args.crit_days, args.timeout)
            return emit(rep, args, "域名证书检查", "check")
        if args.cmd == "eku-scan":
            rep = Report(parse_now(args.now), 64)
            scan_eku(rep, args.root or default_root(), args.path, args.cert)
            return emit(rep, args, "双向认证客户端证书用途检查（clientAuth）", "eku")
        if args.cmd == "pkg-scan":
            rep = Report(parse_now(args.now), 64)
            scan_pkgs(rep, args.paths)
            return emit(rep, args, "macOS 安装包签名中间证书检查", "pkg")
        build_parser().print_help()
        return 3
    except KeyboardInterrupt:
        return 3
    except Exception as ex:  # 工具自身出错用 3，和“发现问题”区分开
        print("cert-renew-audit 出错：%s" % ex, file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
