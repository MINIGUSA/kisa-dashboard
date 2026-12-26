import json, os, sys, unittest
from datetime import date
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.cve import BadCve, by_package, monthly, parse_epss, parse_kev, parse_upload, risers
from tools.push_scan import DONE, parse_dnf

AT = "2026-12-26T10:00:00+09:00"


def up(**kw):
    return {"id": "CVE-2026-1234", "severity": "Low", "packages": ["a"], **kw}


class T(unittest.TestCase):
    def test_upload(self):
        _, rows, counts = parse_upload({"collected_at": AT, "cves": [up(packages=["b", "a", "b"])]})
        self.assertEqual(rows[0]["packages"], ["a", "b"])
        self.assertEqual(counts["Low"], 1)
        self.assertEqual(parse_upload({"collected_at": AT, "cves": []})[1], [])

    def test_upload_rejects(self):
        for d in ([], {}, {"collected_at": AT}, {"collected_at": "2026-12-26T10:00:00", "cves": []}, {"cves": []},
                  *({"collected_at": AT, "cves": c} for c in (
                      [1], [up(id="CVE-1")], [up(severity="상")], [up(packages=["<b>"])], [up(packages=None)], [up(), up()]))):
            with self.assertRaises(BadCve, msg=str(d)):
                parse_upload(d)

    def test_dnf(self):
        text = ("CVE-2026-10805   Moderate/Sec.  NetworkManager-libnm-1:1.54.3-5.el9_8.x86_64\n"
                "CVE-2026-10805   Important/Sec. kernel-5.14.0-741.35.1.el9_9.x86_64\n"
                "RLSA-2026:58572  Moderate/Sec.  NetworkManager-1:1.54.3-5.el9_8.x86_64\n"
                "CVE-2026-20000   None/Sec.      x-1-1.x86_64\n")
        got = parse_dnf(text + DONE + "\n")
        self.assertEqual(got[0], {"id": "CVE-2026-10805", "severity": "Important", "packages": ["NetworkManager-libnm", "kernel"]})
        self.assertEqual(got[1]["severity"], "Unknown")
        self.assertEqual(parse_dnf(DONE), [])
        for bad in ("", text):                      # 끝 표시가 없으면 0건이 아니라 오류
            with self.assertRaises(ValueError):
                parse_dnf(bad)

    def test_feeds(self):
        v = {"cveID": "CVE-2026-1234", "vendorProject": "V", "product": "P", "vulnerabilityName": "N",
             "dateAdded": "2026-12-01", "knownRansomwareCampaignUse": "Known"}
        self.assertTrue(parse_kev(json.dumps({"vulnerabilities": [v]}))[0]["ransomware"])
        head = "#model_version:v1,score_date:2026-12-25T12:00:20Z\ncve,epss,percentile\n"
        self.assertEqual(parse_epss(head + "CVE-2026-1234,0.5,0.9\n"), ("v1", date(2026, 12, 25), {"CVE-2026-1234": (0.5, 0.9)}))
        for fn, bad in ((parse_kev, '{"vulnerabilities": []}'), (parse_epss, head), (parse_epss, "<html>")):
            with self.assertRaises(BadCve):
                fn(bad)

    def test_calc(self):
        self.assertEqual(risers({"a": (.1, 0), "b": (.5, 0), "c": (.9, 0)}, {"a": (.2, 0), "b": (.9, 0), "c": (.1, 0), "d": (1, 0)}),
                         [("b", .5, .9), ("a", .1, .2)])
        m = monthly({(2026, 1): 3, (2025, 12): 2}, date(2026, 2, 1), 3)
        self.assertEqual(m, [{"label": "2025-12", "n": 2}, {"label": "2026-01", "n": 3}, {"label": "2026-02", "n": 0}])
        rows = [{"cve": "1", "packages": ["low-core", "low"], "added": date(2026, 1, 1), "score": None},
                {"cve": "2", "packages": ["hi"], "added": None, "score": .9}]
        got = by_package(rows)
        self.assertEqual([p["packages"] for p in got], [["low", "low-core"], ["hi"]])
        self.assertEqual((got[0]["kev"], got[0]["n"], got[1]["epss"]), (1, 1, .9))


if __name__ == "__main__":
    unittest.main()
