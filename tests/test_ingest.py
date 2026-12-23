import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.ingest import parse_scan, diff, BadScan


def doc(**kw):
    d = {"tool": "kisa-unix", "version": "0.5.0", "host": "h", "os": "Rocky",
         "started_at": "2026-12-20T10:36:10+0900", "finished_at": "2026-12-20T10:36:21+0900",
         "items": [{"id": "U-01", "title": "t", "category": "c", "severity": "상", "result": "취약",
                    "reason": "r", "fixable": True, "evidence": [{"cmd": "x", "exit": 0}]},
                   {"id": "U-02", "result": "양호"}]}
    d.update(kw)
    return d


class T(unittest.TestCase):
    def test_ok(self):
        scan, rows = parse_scan(doc())
        self.assertEqual(scan["total"], 2)
        self.assertEqual(scan["counts"]["취약"], 1)
        self.assertEqual(scan["counts"]["양호"], 1)
        self.assertEqual(scan["started_at"].utcoffset().total_seconds(), 9 * 3600)
        self.assertEqual(rows[1]["evidence"], [])
        self.assertFalse(rows[1]["fixable"])

    def test_rejects(self):
        for bad in ([], doc(tool="other"), doc(items=[]), doc(started_at="어제"),
                    doc(started_at="2026-12-20T10:36:10"),
                    doc(items=[{"id": "U-01", "result": "좋음"}]),
                    doc(items=[{"id": "U-01", "result": "양호"}, {"id": "U-01", "result": "양호"}]),
                    doc(items=[{"result": "양호"}]), doc(items=["x"])):
            with self.assertRaises(BadScan):
                parse_scan(bad)

    def test_truncates(self):
        d = doc()
        d["items"][0]["reason"] = "가" * 50000
        self.assertEqual(len(parse_scan(d)[1][0]["reason"]), 20000)

    def test_diff(self):
        self.assertEqual(diff({"U-01": "취약", "U-02": "양호"}, {"U-01": "양호", "U-02": "양호", "U-10": "취약"}),
                         [("U-01", "취약", "양호"), ("U-10", None, "취약")])


if __name__ == "__main__":
    unittest.main()
