import sqlite3, unittest
from analyze import parse, run

def log(status=403,path="/login"):
    return f'192.0.2.10 - - [01/Jan/2026:12:00:00 +0000] "GET {path} HTTP/1.1" {status} 42 "-" "Demo"'

class Tests(unittest.TestCase):
    def test_query_elided(self):
        self.assertEqual(parse(log(path="/login?secret=demo"))[3],"/login")
    def test_invalid(self):
        with self.assertRaises(ValueError): parse("junk")
    def test_report(self):
        with sqlite3.connect(":memory:") as db:
            r=run([log(),log(),log(),log(200),"malformed"],db)
            self.assertEqual(r["accepted"],4)
            self.assertEqual(r["rejected"],1)
            self.assertEqual(r["repeated_access_denials"][0]["failures"],3)
    def test_parameterization(self):
        with sqlite3.connect(":memory:") as db:
            self.assertEqual(run([log(200,"/x');DROP")],db)["accepted"],1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0],1)
if __name__=="__main__": unittest.main()
