# -*- coding: utf-8 -*-
"""cert-renew-audit 测试：全部用临时目录里的合成假配置和合成假证书，不读本机真实配置，不联网。"""
import base64
import datetime as dt
import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cert_renew_audit as cra  # noqa: E402

UTC = dt.timezone.utc
NOW = dt.datetime(2027, 1, 20, tzinfo=UTC)


# ---------------- 合成 DER 证书（不签名，只给解析器用）
def tlv(tag, content):
    n = len(content)
    if n < 128:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


OID = {"C": b"\x55\x04\x06", "O": b"\x55\x04\x0a", "OU": b"\x55\x04\x0b", "CN": b"\x55\x04\x03"}


def name(*pairs):
    body = b""
    for k, v in pairs:
        body += tlv(0x31, tlv(0x30, tlv(0x06, OID[k]) + tlv(0x0C, v.encode("utf-8"))))
    return tlv(0x30, body)


def asn_time(t):
    if t.year < 2050:
        return tlv(0x17, t.strftime("%y%m%d%H%M%SZ").encode())
    return tlv(0x18, t.strftime("%Y%m%d%H%M%SZ").encode())


def make_cert(subject, issuer, nb, na):
    alg = tlv(0x30, tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b") + tlv(0x05, b""))
    tbs = tlv(0x30, tlv(0xA0, tlv(0x02, b"\x02")) + tlv(0x02, b"\x01") + alg + name(*issuer)
              + tlv(0x30, asn_time(nb) + asn_time(na)) + name(*subject) + tlv(0x30, b""))
    return tlv(0x30, tbs + alg + tlv(0x03, b"\x00"))


def pem(der):
    b = base64.b64encode(der).decode()
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + "\n-----END CERTIFICATE-----\n"


def d(y, m, day):
    return dt.datetime(y, m, day, tzinfo=UTC)


# 测试用假证书主题（只用来测解析逻辑，与任何真实证书无关）
ROOT = [("C", "US"), ("O", "Apple Inc."), ("OU", "Apple Certification Authority"), ("CN", "Apple Root CA")]
OLD_SUB = [("C", "US"), ("O", "Apple Inc."), ("OU", "Apple Certification Authority"), ("CN", "Developer ID Certification Authority")]
G2_SUB = [("C", "US"), ("O", "Apple Inc."), ("OU", "G2"), ("CN", "Developer ID Certification Authority")]
LEAF = [("C", "US"), ("O", "Test Co"), ("OU", "TEAM123"), ("CN", "Developer ID Installer: Test Co (TEAM123)")]


def make_xar(path, chain_ders, style="RSA"):
    kis = "".join("<X509Certificate>%s</X509Certificate>" % base64.b64encode(x).decode() for x in chain_ders)
    sig = ('<signature style="%s"><offset>0</offset><size>256</size>'
           '<KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data>%s</X509Data></KeyInfo></signature>' % (style, kis)
           ) if chain_ders else ""
    toc = ('<?xml version="1.0" encoding="UTF-8"?><xar><toc><creation-time>2026-01-01T00:00:00</creation-time>'
           '%s<file id="1"><name>Distribution</name></file></toc></xar>' % sig).encode()
    comp = zlib.compress(toc)
    with open(path, "wb") as f:
        f.write(struct.pack(">4sHHQQI", b"xar!", 28, 1, len(comp), len(toc), 1) + comp + b"\x00" * 300)


class FakeFS:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def w(self, rel, text, binary=False):
        p = os.path.join(self.root, rel.lstrip("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb" if binary else "w", encoding=None if binary else "utf-8") as f:
            f.write(text)
        return p

    def mkdir(self, rel):
        os.makedirs(os.path.join(self.root, rel.lstrip("/")), exist_ok=True)

    def close(self):
        self.tmp.cleanup()


def run(fs, lifetime=64, **kw):
    rep = cra.Report(NOW, lifetime)
    ns = type("A", (), dict(root=fs.root, acme_home=None, certbot_dir=None, bt_panel=None, win_acme=None))()
    for k, v in kw.items():
        setattr(ns, k, v)
    cra.run_scan(rep, ns)
    return rep


def has(rep, level, *words):
    for f in rep.findings:
        if f["level"] == level and all(w in f["msg"] for w in words):
            return True
    return False


class T(unittest.TestCase):
    def setUp(self):
        self.fs = FakeFS()

    def tearDown(self):
        self.fs.close()

    # 1
    def test_ari_versions(self):
        self.assertEqual(cra.ari_status("certbot", "4.0.0")[0], "不支持")
        self.assertEqual(cra.ari_status("certbot", "4.1.0")[0], "支持")
        self.assertEqual(cra.ari_status("acme.sh", "3.1.3")[0], "不支持")
        self.assertEqual(cra.ari_status("acme.sh", "v3.1.7")[0], "支持")
        self.assertEqual(cra.ari_status("win-acme", "2.2.8.1")[0], "不支持")
        self.assertEqual(cra.ari_status("win-acme", "2.2.9.1")[0], "支持")
        self.assertEqual(cra.ari_status("baota", "9.2.0")[0], "待核")
        self.assertEqual(cra.ari_status("certbot", None)[0], "待核")

    # 2
    def test_judge_after_issue(self):
        self.assertEqual(cra.judge_after_issue(83, 64)[0], "CRIT")
        self.assertEqual(cra.judge_after_issue(60, 64)[0], "CRIT")
        self.assertEqual(cra.judge_after_issue(55, 64)[0], "WARN")
        self.assertEqual(cra.judge_after_issue(40, 64)[0], "OK")
        self.assertEqual(cra.judge_after_issue(60, 90)[0], "OK")  # 今天的 90 天证书没事，这正是隐患

    # 3
    def test_judge_before_expiry(self):
        self.assertEqual(cra.judge_before_expiry(70, 64)[0], "WARN")
        self.assertEqual(cra.judge_before_expiry(2, 64)[0], "CRIT")
        self.assertEqual(cra.judge_before_expiry(10, 64)[0], "WARN")
        self.assertEqual(cra.judge_before_expiry(30, 64)[0], "OK")

    # 4
    def test_cron_gap(self):
        self.assertEqual(cra.cron_gap("0 0 1 * *"), 31)
        self.assertEqual(cra.cron_gap("15 3 * * *"), 1)
        self.assertEqual(cra.cron_gap("0 3 * * 1"), 7)
        self.assertEqual(cra.cron_gap("0 3 */2 * *"), 2)
        self.assertEqual(cra.cron_gap("@monthly"), 31)
        self.assertIsNone(cra.cron_gap("@reboot"))
        self.assertGreaterEqual(cra.cron_gap("0 0 1 */2 *"), 60)
        self.assertEqual(cra.cron_gap("0 0 * * mon-sun"), 1)

    # 5
    def test_cron_monthly_and_hard_days(self):
        self.fs.w("/var/spool/cron/crontabs/root",
                  "SHELL=/bin/sh\n"
                  "0 0 1 * * /root/.acme.sh/acme.sh --cron --home /root/.acme.sh > /dev/null\n"
                  "20 2 * * * /root/.acme.sh/acme.sh --issue -d a.test -w /var/www --days 80 > /dev/null 2>&1\n")
        rep = run(self.fs)
        self.assertTrue(has(rep, "CRIT", "31 天"))
        self.assertTrue(has(rep, "CRIT", "--days 80"))

    # 6
    def test_cron_script_hardcoded(self):
        self.fs.w("/usr/local/bin/renew-certs.sh",
                  "#!/bin/sh\n# 每 60 天续一次\nfind /etc/ssl -mtime +60 -name '*.pem' | xargs -r certbot renew --cert-name x\nsleep 60\n")
        self.fs.w("/etc/cron.d/certs", "MAILTO=\"\"\n30 4 * * * root /usr/local/bin/renew-certs.sh\n")
        rep = run(self.fs)
        self.assertTrue(any(f["level"] == "WARN" and "renew-certs.sh:3" in f["where"] for f in rep.findings))
        self.assertFalse(any("renew-certs.sh:4" in f["where"] for f in rep.findings))  # sleep 60 不报

    # 7
    def test_cron_force_renewal_and_reboot(self):
        self.fs.w("/etc/crontab", "0 5 * * * root certbot renew --force-renewal --quiet\n@reboot root certbot renew\n")
        rep = run(self.fs)
        self.assertTrue(has(rep, "WARN", "--force-renewal"))
        self.assertTrue(has(rep, "WARN", "开机"))

    # 8
    def test_cron_weekly_dir(self):
        self.fs.w("/etc/cron.weekly/le", "#!/bin/sh\n/usr/bin/certbot renew -q\n")
        self.fs.w("/etc/cron.monthly/acme", "#!/bin/sh\n/root/.acme.sh/acme.sh --cron\n")
        rep = run(self.fs)
        self.assertTrue(has(rep, "WARN", "cron.weekly"))
        self.assertTrue(has(rep, "CRIT", "cron.monthly"))

    # 9
    def test_systemd_timer(self):
        self.fs.w("/lib/systemd/system/certbot.timer", "[Timer]\nOnCalendar=weekly\nPersistent=true\n")
        self.fs.w("/lib/systemd/system/certbot.service", "[Service]\nType=oneshot\nExecStart=/usr/bin/certbot -q renew\n")
        self.fs.w("/etc/systemd/system/acme.timer", "[Timer]\nOnCalendar=*-*-* 00,12:00:00\n")
        self.fs.w("/etc/systemd/system/acme.service", "[Service]\nExecStart=/root/.acme.sh/acme.sh --cron\n")
        self.fs.w("/etc/systemd/system/timers.target.wants/acme.timer", "")
        rep = run(self.fs)
        self.assertTrue(has(rep, "WARN", "certbot.timer", "7"))
        self.assertTrue(has(rep, "WARN", "certbot.timer", "没启用"))
        self.assertFalse(any(f["level"] in ("WARN", "CRIT") and "acme.timer" in f["msg"] for f in rep.findings))

    # 10
    def test_oncalendar_and_timespan(self):
        self.assertEqual(cra.oncalendar_gap("*-*-01 03:00:00"), 31)
        self.assertEqual(cra.oncalendar_gap("Mon *-*-* 00:00:00"), 7)
        self.assertEqual(cra.oncalendar_gap("daily"), 1)
        self.assertAlmostEqual(cra.timespan_days("30d"), 30)
        self.assertAlmostEqual(cra.timespan_days("12h"), 0.5)

    # 11
    def test_acmesh_old_version_hardcoded_and_overdue(self):
        home = "/root/.acme.sh"
        self.fs.w(home + "/acme.sh", "#!/usr/bin/env sh\nVER=3.0.7\n")
        self.fs.w(home + "/account.conf", "LOG_FILE='/root/.acme.sh/acme.sh.log'\n")
        past = int(d(2027, 1, 1).timestamp())
        self.fs.w(home + "/a.test_ecc/a.test.conf",
                  "Le_Domain='a.test'\nLe_API='https://acme-v02.api.letsencrypt.org/directory'\n"
                  "Le_RenewalDays='60'\nLe_NextRenewTime='%d'\n" % past)
        self.fs.w(home + "/b.test/b.test.conf", "Le_Domain='b.test'\nLe_API='https://acme-v02.api.letsencrypt.org/directory'\n")
        self.fs.w("/var/spool/cron/crontabs/root", "7 0 * * * \"/root/.acme.sh\"/acme.sh --cron --home \"/root/.acme.sh\" > /dev/null\n")
        rep = run(self.fs)
        self.assertTrue(has(rep, "CRIT", "a.test", "Le_RenewalDays=60"))
        self.assertTrue(has(rep, "CRIT", "a.test", "已过"))
        self.assertTrue(has(rep, "CRIT", "b.test", "默认第 60 天"))
        self.assertTrue(has(rep, "WARN", "不支持 ARI"))
        self.assertEqual(rep.clients[0][3], "不支持")

    # 12
    def test_acmesh_new_version_negative_days_and_no_ari(self):
        home = "/home/web/.acme.sh"
        self.fs.w(home + "/acme.sh", "VER=3.1.7\n")
        self.fs.w(home + "/account.conf", "NO_ARI='1'\n")
        self.fs.w(home + "/c.test/c.test.conf", "Le_Domain='c.test'\nLe_RenewalDays='-25'\n")
        rep = run(self.fs)
        self.assertTrue(has(rep, "WARN", "NO_ARI"))
        self.assertFalse(any("c.test" in f["msg"] and f["level"] in ("WARN", "CRIT") for f in rep.findings))
        self.assertTrue(has(rep, "WARN", "没找到它的续期任务"))

    # 13
    def test_acmesh_local_cert_expiring(self):
        home = "/root/.acme.sh"
        self.fs.w(home + "/acme.sh", "VER=3.1.7\n")
        self.fs.w(home + "/e.test/e.test.conf", "Le_Domain='e.test'\n")
        der = make_cert([("CN", "e.test")], [("O", "Test CA"), ("CN", "Test R1")], d(2026, 11, 25), d(2027, 1, 23))
        self.fs.w(home + "/e.test/e.test.cer", pem(der))
        rep = run(self.fs)
        self.assertTrue(has(rep, "CRIT", "e.test", "剩 3 天"))

    # 14
    def test_certbot_conf(self):
        self.fs.w("/etc/letsencrypt/renewal/x.test.conf",
                  "# renew_before_expiry = 30 days\nversion = 2.9.0\nrenew_before_expiry = 70 days\n"
                  "cert = /etc/letsencrypt/live/x.test/cert.pem\n[renewalparams]\nserver = https://acme-v02.api.letsencrypt.org/directory\n")
        self.fs.w("/etc/letsencrypt/renewal/y.test.conf", "version = 2.9.0\nautorenew = False\n")
        self.fs.w("/etc/letsencrypt/renewal/z.test.conf", "version = 5.1.0\nrenew_before_expiry = 30 days\n")
        rep = run(self.fs)
        self.assertTrue(has(rep, "WARN", "x.test", "撞频率限制"))
        self.assertTrue(has(rep, "WARN", "y.test", "autorenew"))
        self.assertFalse(any("z.test" in f["msg"] for f in rep.findings))
        self.assertEqual(rep.clients[0][2].split("（")[0], "5.1.0")
        self.assertEqual(rep.clients[0][3], "支持")

    # 15
    def test_baota_residual_domain(self):
        panel = "/www/server/panel"
        self.fs.w(panel + "/class/common.py", "g.version = '9.2.0'\n")
        self.fs.w(panel + "/vhost/nginx/site1.conf", "server {\n  server_name site1.test www.site1.test;\n}\n")
        self.fs.mkdir("/www/wwwroot/site1.test")
        exp = int(d(2027, 3, 1).timestamp())
        orders = {"orders": {
            "o1": {"domains": ["site1.test", "www.site1.test"], "auth_type": "http", "auth_to": "/www/wwwroot/site1.test", "cert_timeout": exp},
            "o2": {"domains": ["site1.test", "old.test"], "auth_type": "http", "auth_to": "/www/wwwroot/old.test", "cert_timeout": exp},
        }}
        self.fs.w(panel + "/config/letsencrypt_v2.json", json.dumps(orders))
        rep = run(self.fs)
        self.assertTrue(has(rep, "WARN", "old.test", "不在任何站点配置"))
        self.assertTrue(has(rep, "WARN", "/www/wwwroot/old.test", "不存在"))
        self.assertFalse(any(f["level"] == "WARN" and "www.site1.test" in f["msg"] and "不在" in f["msg"] for f in rep.findings))
        self.assertEqual(rep.clients[0][3], "待核")

    # 16
    def test_winacme_settings_and_task(self):
        self.fs.w("/ProgramData/win-acme/settings.json",
                  json.dumps({"ScheduledTask": {"RenewalDays": 60, "RenewalDisableServerSchedule": True}}))
        task = ('<?xml version="1.0" encoding="UTF-16"?><Task><Settings><Enabled>false</Enabled></Settings>'
                '<Triggers><CalendarTrigger><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers>'
                '<Actions><Exec><Command>C:\\tools\\win-acme\\wacs.exe</Command><Arguments>--renew</Arguments></Exec></Actions></Task>')
        self.fs.w("/Windows/System32/Tasks/win-acme renew (acme-v02.api.letsencrypt.org)",
                  b"\xff\xfe" + task.encode("utf-16-le"), binary=True)
        rep = run(self.fs)
        self.assertTrue(has(rep, "CRIT", "RenewalDays = 60", "关掉了 ARI"))
        self.assertTrue(has(rep, "CRIT", "被禁用"))

    # 17
    def test_winacme_default_is_warn(self):
        self.fs.w("/ProgramData/win-acme/settings.json", "// comment\n{\"ScheduledTask\": {}}\n")
        rep = run(self.fs)
        self.assertTrue(has(rep, "WARN", "默认值 55"))

    # 18
    def test_der_parser(self):
        der = make_cert(LEAF, G2_SUB, d(2026, 5, 1), d(2027, 5, 1))
        c = cra.parse_cert(der)
        self.assertEqual(c["subject"]["CN"][0], "Developer ID Installer: Test Co (TEAM123)")
        self.assertEqual(c["issuer"]["OU"], ["G2"])
        self.assertEqual(c["not_after"], d(2027, 5, 1))
        far = make_cert([("CN", "x")], [("CN", "x")], d(2026, 1, 1), d(2055, 1, 1))
        self.assertEqual(cra.parse_cert(far)["not_after"].year, 2055)
        with self.assertRaises(ValueError):
            cra.parse_cert(b"\x30\x05\x01")

    # 19
    def test_pkg_scan(self):
        root = make_cert(ROOT, ROOT, d(2006, 1, 1), d(2035, 1, 1))
        old = make_cert(OLD_SUB, ROOT, d(2012, 2, 1), d(2027, 2, 1))
        g2 = make_cert(G2_SUB, ROOT, d(2019, 9, 1), d(2031, 9, 17))
        leaf_old = make_cert(LEAF, OLD_SUB, d(2022, 3, 1), d(2027, 2, 1))
        leaf_g2 = make_cert(LEAF, G2_SUB, d(2026, 3, 1), d(2031, 3, 1))
        dist = os.path.join(self.fs.root, "dist")
        os.makedirs(os.path.join(dist, "old-bundle.pkg", "Contents"))
        make_xar(os.path.join(dist, "old.pkg"), [leaf_old, old, root])
        make_xar(os.path.join(dist, "new.pkg"), [g2, leaf_g2, root])   # 顺序打乱也要认对
        make_xar(os.path.join(dist, "unsigned.pkg"), [])
        with open(os.path.join(dist, "broken.pkg"), "wb") as f:
            f.write(b"PK\x03\x04notxar")
        rep = cra.Report(NOW, 64)
        cra.scan_pkgs(rep, [dist])
        by = {os.path.basename(p["file"]): p for p in rep.pkgs}
        self.assertEqual(by["old.pkg"]["level"], "CRIT")
        self.assertIn("2027-02-01", by["old.pkg"]["verdict"])
        self.assertEqual(by["new.pkg"]["level"], "OK")
        self.assertIn("未签名", by["unsigned.pkg"]["verdict"])
        self.assertIn("不是 xar", by["broken.pkg"]["verdict"])
        self.assertIn("目录式", by["old-bundle.pkg"]["verdict"])
        self.assertEqual(rep.exit_code(), 2)
        rep2 = cra.Report(d(2027, 3, 1), 64)
        cra.scan_pkgs(rep2, [os.path.join(dist, "old.pkg")])
        self.assertIn("现在就装不上", rep2.pkgs[0]["verdict"])

    # 20
    def test_check_domains_with_fake_fetch(self):
        good = make_cert([("CN", "ok.test")], [("C", "US"), ("O", "Let's Encrypt"), ("CN", "R12")], d(2027, 1, 10), d(2027, 3, 15))
        soon = make_cert([("CN", "soon.test")], [("O", "Test CA")], d(2026, 10, 26), d(2027, 1, 24))

        def fake(host, port, timeout):
            if host == "down.test":
                raise OSError("connection refused")
            if host == "bad.test":
                return good, "certificate has expired"
            return (good if host == "ok.test" else soon), None
        rep = cra.Report(NOW, 64)
        cra.check_domains(rep, ["ok.test", "https://soon.test/path", "bad.test:8443", "down.test", "# 注释"], fetch=fake)
        rows = {r["target"]: r for r in rep.domains}
        self.assertEqual(rows["ok.test:443"]["life"], 64)
        self.assertIn("Let's Encrypt", rows["ok.test:443"]["issuer"])
        self.assertTrue(has(rep, "CRIT", "只剩 4 天"))
        self.assertTrue(has(rep, "CRIT", "校验失败"))
        self.assertTrue(has(rep, "CRIT", "连不上"))
        self.assertEqual(len(rep.domains), 4)
        rep2 = cra.Report(NOW, 64)
        cra.check_domains(rep2, ["x.test"], fetch=lambda h, p, t: (good, "unable to get local issuer certificate"))
        self.assertEqual(rep2.exit_code(), 1)  # 本机根证书库不全只算注意

    # 21
    def test_parse_target(self):
        self.assertEqual(cra.parse_target("example.com"), ("example.com", 443))
        self.assertEqual(cra.parse_target("https://a.test:8443/x"), ("a.test", 8443))
        self.assertEqual(cra.parse_target("[::1]:9443"), ("::1", 9443))

    # 22
    def test_read_only_and_report(self):
        self.fs.w("/etc/crontab", "0 0 1 * * root certbot renew\n")
        self.fs.w("/etc/letsencrypt/renewal/x.test.conf", "version = 1.21.0\n")

        def snapshot():
            out = {}
            for dp, _dn, fns in os.walk(self.fs.root):
                for fn in fns:
                    p = os.path.join(dp, fn)
                    with open(p, "rb") as f:
                        out[p] = (hashlib.sha256(f.read()).hexdigest(), os.stat(p).st_mtime_ns)
            return out
        before = snapshot()
        rep = run(self.fs)
        md = cra.render_markdown(rep)
        self.assertEqual(before, snapshot())
        self.assertIn("## 要处理的问题", md)
        self.assertIn("## 客户端版本与 ARI 支持", md)
        self.assertIn("2027-02-10", md)
        self.assertIn("只读", md)
        self.assertEqual(rep.exit_code(), 2)
        self.assertEqual(json.loads(cra.render_json(rep))["exit_code"], 2)

    # 23
    def test_cli_exit_codes(self):
        out = os.path.join(self.fs.root, "..", os.path.basename(self.fs.root) + "-report.md")
        try:
            self.assertEqual(cra.main(["scan", "--root", self.fs.root, "-o", out, "--now", "2027-01-20"]), 0)
            self.fs.w("/etc/systemd/system/certbot.timer", "[Timer]\nOnCalendar=daily\n")
            self.fs.w("/etc/systemd/system/certbot.service", "[Service]\nExecStart=/usr/bin/certbot renew\n")
            self.assertEqual(cra.main(["scan", "--root", self.fs.root, "-o", out]), 1)  # 定时器没启用
            with open(out, encoding="utf-8") as f:
                self.assertIn("证书续期自检报告", f.read())
        finally:
            if os.path.exists(out):
                os.remove(out)
        self.assertEqual(cra.main(["ari", "certbot", "4.1.0"]), 0)
        self.assertEqual(cra.main(["ari", "baota", "9.0"]), 3)

    # 25
    def test_cron_indirect_script_counts_as_job(self):
        self.fs.w("/www/server/panel/class/common.py", "g.version = '9.0.0'\n")
        self.fs.w("/www/server/cron/6d1f0a", "#!/bin/bash\nbtpython /www/server/panel/class/acme_v2.py --renew=1\n")
        self.fs.w("/etc/letsencrypt/renewal/x.test.conf", "version = 5.0.0\n")
        self.fs.w("/usr/local/bin/nightly.sh", "#!/bin/sh\ncertbot renew -q\n")
        self.fs.w("/var/spool/cron/root",
                  "30 1 * * * /www/server/cron/6d1f0a >> /www/server/cron/6d1f0a.log 2>&1\n"
                  "0 3 * * * /usr/local/bin/nightly.sh\n"
                  "0 4 * * * /usr/bin/backup-db\n")
        rep = run(self.fs)
        self.assertIn("baota", rep.jobs)
        self.assertIn("certbot", rep.jobs)
        self.assertFalse(has(rep, "WARN", "没找到它的续期任务"))
        self.assertFalse(any("backup-db" in f["msg"] for f in rep.findings))

    # 24
    def test_lifetime_45(self):
        self.assertEqual(cra.judge_after_issue(40, 45)[0], "CRIT")
        self.fs.w("/etc/letsencrypt/renewal/x.test.conf", "version = 5.0.0\nrenew_before_expiry = 50 days\n")
        rep = run(self.fs, lifetime=45)
        self.assertTrue(has(rep, "WARN", "x.test", "撞频率限制"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
