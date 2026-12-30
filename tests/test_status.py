import os, sys, unittest
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.status import BadStatus, chart, duration, is_online, parse_status, sort_services, status_token
from tools.install_status import install_script

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)


def doc(**kw):
    return {"os": "Rocky Linux 9.9", "uptime": 100, "cores": 2, "cpu": 12.34, "mem": 41, "mem_total_mb": 3622,
            "disk": 13, "disk_total_gb": 45, "disk_mount": "/",
            "services": [{"kind": "web", "name": "app", "port": 8080, "ok": True},
                         {"kind": "db", "name": "db", "port": None, "ok": False}], **kw}


class T(unittest.TestCase):
    def test_parse(self):
        d = parse_status({**doc(), "extra": "x"})
        self.assertEqual(d["cpu"], 12.3)
        self.assertNotIn("extra", d)
        self.assertEqual(len(d["services"]), 2)
        self.assertEqual(parse_status(doc(services=[]))["services"], [])

    def test_rejects(self):
        svc = {"kind": "web", "name": "a", "port": 80, "ok": True}
        for d in ([], {}, doc(cpu=101), doc(cpu=-1), doc(cpu=True), doc(cpu="1"), doc(cpu=float("nan")), doc(mem=None),
                  doc(uptime=-1), doc(uptime=1.5), doc(uptime=10**12), doc(os=""), doc(os="x" * 101), doc(disk_mount="var"),
                  doc(services=None), doc(services=[1]), doc(services=[svc] * 61),
                  *(doc(services=[{**svc, **c}]) for c in ({"kind": "x"}, {"kind": []}, {"name": "<b>"}, {"name": 1}, {"port": 0},
                                                           {"port": 65536}, {"port": True}, {"port": "80"}, {"ok": 1}))):
            with self.assertRaises(BadStatus, msg=str(d)):
                parse_status(d)

    def test_token(self):
        a = status_token("k" * 40, "lab1")
        self.assertEqual(len(a), 64)
        self.assertNotEqual(a, status_token("k" * 40, "lab2"))
        self.assertNotEqual(a, status_token("j" * 40, "lab1"))

    def test_online(self):
        self.assertTrue(is_online(NOW - timedelta(seconds=180), NOW))
        self.assertFalse(is_online(NOW - timedelta(seconds=181), NOW))

    def test_duration(self):
        for sec, want in ((0, "0초"), (59, "59초"), (60, "1분"), (3599, "59분"), (3600, "1시간"), (86399, "23시간"), (86400 * 3, "3일"), (-5, "0초")):
            self.assertEqual(duration(sec), want)

    def test_sort_services(self):
        s = [{"kind": k, "name": "a", "port": p, "ok": o} for k, p, o in (("other", 9, True), ("web", 80, True), ("ssh", 22, True), ("db", None, False))]
        self.assertEqual([x["kind"] for x in sort_services(s)], ["db", "web", "ssh", "other"])

    def test_chart(self):
        rows = [{"at": NOW - timedelta(minutes=m), "cpu": c, "mem": 50.0} for m, c in ((1, 10.0), (2, 30.0), (12, 40.0), (180, 5.0), (60 * 30, 99.0))]
        c = chart(rows, NOW)
        self.assertEqual(len(c["points"]), 3)                       # 24시간 밖은 버림, 같은 10분 칸은 평균
        self.assertEqual(c["points"][-1]["cpu"], 20.0)
        self.assertEqual(len(c["lines"]["cpu"]), 2)                 # 소식이 없던 구간은 잇지 않는다
        self.assertEqual(chart([], NOW)["points"], [])

    def test_install_script(self):
        s = install_script("http://127.0.0.1:8081", "lab1", "t" * 64)
        self.assertIn("SERVER=lab1", s)
        self.assertNotIn("\r", s)
        for url, name in (("http://a/$(id)", "lab1"), ("ftp://a", "lab1"), ("http://a", "a b"), ("http://a", "x\nKISA_EOF")):
            with self.assertRaises(ValueError):
                install_script(url, name, "t")


if __name__ == "__main__":
    unittest.main()
