"""Summarise the DFI_FW_Report workbook (task 10).

Usage: python tools/analyze_fw_report.py path/to/dfi-fw-report.xlsx   (needs openpyxl)
"""
import collections
import sys

import openpyxl

ws = openpyxl.load_workbook(sys.argv[1]).active
rows = list(ws.iter_rows(values_only=True))
head, data = rows[0], [dict(zip(rows[0], r)) for r in rows[1:] if any(r)]
print("rows:", len(data))
for col in ("Threat/Content Name", "Application", "Destination Port", "thr_category"):
    print(col, collections.Counter(r[col] for r in data).most_common(3))

attempts = collections.Counter()
for r in data:
    attempts[(r["Source address"], r["Source Country"])] += r["Repeat Count"] or 0
total = sum(attempts.values())
print("total attempts:", total, "| sources:", len(attempts),
      "| countries:", len({c for _, c in attempts}),
      "| destinations:", len({r["Destination address"] for r in data}))
for (ip, country), n in attempts.most_common(6):
    print(f"{ip:16} {country:15} {n:5}  {n / total:.1%}")
print("rows per destination:", collections.Counter(r["Destination address"] for r in data).most_common(4))
