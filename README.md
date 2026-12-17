# Monitoring and Securing the DFI Environment

Project 2 of the Udacity **Introduction to Cybersecurity** Nanodegree (nd545, course
“Defending and Securing Systems”).

Douglas Financials Inc (DFI) hires its first Security Analyst. Over a simulated two weeks the
analyst reviews a Windows Server 2025 file server, writes Cisco firewall rules and Snort IDS
rules, recommends VPN encryption, verifies a file hash, audits failed RDP logons, sets up Linux
department folders, responds to a firewall alert report and writes a status report for
management.

**Report (PDF):** [`report/davisdsuess_DFI_Security_Report.pdf`](report/davisdsuess_DFI_Security_Report.pdf)

## Highlights

| Task | Result |
|---|---|
| Windows server analysis (DFI-FILE-001) | `BUILTIN\Users` can read and create files in `C:\Departments\HR`; the file server also runs AD DS, IIS, Print Services and RDS; Remote Registry, Print Spooler and W3SVC are running |
| Firewall rule | Cisco ASA objects + two `access-list DFI-Ingress extended permit tcp … eq 9082` lines, one per partner/server pair |
| VPN | IKEv2/IPsec with Cisco Next Generation Encryption: AES-256-GCM, SHA-384, ECDH group 20, PFS |
| IDS | `sid:1000001` ICMP flood to 172.21.30.44 (rate-based), `sid:1000002` TFTP (udp/69) to 172.21.30.55 |
| File hash | `DFI_App.exe` SHA256 = `7805EC43…A81FF6` – matches the vendor value |
| Event ID 4625 | 4 failed network logons: 3 × user `hacker` from 64.238.204.131, 1 × `cyberadmin` from 64.238.204.125 |
| Firewall report | 615 alerts / 4,930 SSH brute-force attempts from 30 IPs; 82 % from 213.91.162.133 and 45.35.0.252 |

## Status

- Windows tasks, written answers and the firewall report analysis are complete.
- **Linux task (9):** pending. The Red Hat lab server is only reachable with an SSH password,
  which the student has to enter. The commands are prepared in the report; screenshots
  `20-linux-tree-home.png`, `21-linux-getent-group.png` and `22-linux-ls-ld-departments.png`
  switch the report to the finished version automatically.
- **File encryption (12):** done at submission time with 7-Zip (AES-256); the password goes only
  into the reviewer notes, never into this repository.

## Layout

```
report/       PDF and the HTML it is printed from
screenshots/  evidence from the lab VMs
tools/        build_report.py (report generator), analyze_fw_report.py (firewall report summary)
```

```bash
python3 tools/build_report.py
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new --no-pdf-header-footer \
  --print-to-pdf=report/davisdsuess_DFI_Security_Report.pdf "file://$PWD/report/report.html"
```

The Udacity template and the DFI_FW_Report workbook are not included in this repository.
