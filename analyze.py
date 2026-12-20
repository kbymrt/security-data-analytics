"""Parse combined access logs into a local SQLite analytics report."""
import argparse, json, re, sqlite3
from collections import Counter
from datetime import datetime
from pathlib import Path

LINE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) (\S+) HTTP/[\d.]+" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$')

def parse(line):
    m=LINE.fullmatch(line.strip())
    if not m:
        raise ValueError("malformed combined log line")
    ip, ts, method, path, status, size, _, _ = m.groups()
    return ip, datetime.strptime(ts,"%d/%b/%Y:%H:%M:%S %z").isoformat(),method,path.split("?",1)[0],int(status),int(size) if size!="-" else 0

def run(lines, db, threshold=3):
    if threshold<1: raise ValueError("threshold must be positive")
    db.execute("CREATE TABLE IF NOT EXISTS events (ip TEXT, ts TEXT, method TEXT, path TEXT, status INTEGER, bytes INTEGER)")
    accepted=rejected=0
    with db:
        db.execute("DELETE FROM events")
        for line in lines:
            try: row=parse(line)
            except ValueError:
                rejected+=1
                continue
            db.execute("INSERT INTO events VALUES (?,?,?,?,?,?)",row)
            accepted+=1
    counts=dict(db.execute("SELECT status, COUNT(*) FROM events GROUP BY status"))
    failures=[dict(ip=ip, failures=n) for ip,n in db.execute("SELECT ip, COUNT(*) FROM events WHERE status IN (401,403) GROUP BY ip HAVING COUNT(*) >= ? ORDER BY COUNT(*) DESC, ip",(threshold,))]
    return {"accepted":accepted,"rejected":rejected,"status_counts":counts,"repeated_access_denials":failures}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("log",type=Path)
    p.add_argument("--db",default=":memory:",help="Dedicated output database; events table is replaced each run.")
    p.add_argument("--threshold",type=int,default=3)
    a=p.parse_args()
    with sqlite3.connect(a.db) as db, a.log.open(encoding="utf-8") as f:
        print(json.dumps(run(f,db,a.threshold),indent=2))
if __name__=="__main__": main()
