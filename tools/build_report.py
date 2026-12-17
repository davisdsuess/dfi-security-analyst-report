"""Build the DFI security analyst report (HTML) following the Udacity project template.

Usage:  python tools/build_report.py  ->  report/report.html (print to PDF with headless Chrome)
"""
from __future__ import annotations

import html
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHOTS = "../screenshots"
OUT = ROOT / "report" / "report.html"
STUDENT = "davisdsuess"
DATE = "December 17, 2026"

# Linux section is filled only when the screenshots exist (see README).
LINUX_DONE = (ROOT / "screenshots" / "20-linux-tree-home.png").exists()


def esc(s: str) -> str:
    return html.escape(s)


def img(name: str, caption: str) -> str:
    return (f'<figure><img src="{SHOTS}/{name}" alt="{esc(caption)}">'
            f'<figcaption>{esc(caption)}</figcaption></figure>')


def task(text: str) -> str:
    return f'<div class="task">{text}</div>'


def code(text: str) -> str:
    return f"<pre>{esc(text)}</pre>"


def table(head: list[str], rows: list[list[str]]) -> str:
    th = "".join(f"<th>{esc(h)}</th>" for h in head)
    trs = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>"


TIGHT: set[str] = {"2. Security Analysis: HR and Roles", "2. Security Analysis: Services", "8. Logging RDP Attempts"}


def page(title: str, *parts: str) -> str:
    cls = "page tight" if title in TIGHT else "page"
    return f'<section class="{cls}"><h2>{esc(title)}</h2>{"".join(parts)}</section>'


P: list[str] = []
P.append("""<section class="page cover">
<div class="kicker">Udacity – Introduction to Cybersecurity – Project 2 (Defending and Securing Systems)</div>
<h1>Monitoring and Securing the DFI Environment</h1>
<p class="sub">Two-week assignment of DFI's first Information Security Analyst</p>
</section>""")

P.append(page("Securing a Computer System",
    f"<p><b>Student:</b> {STUDENT} &nbsp;·&nbsp; <b>Date:</b> {DATE}</p>",
    task("Douglas Financials Inc (DFI) has grown and hires its first Security Analyst. Week 1: "
         "analyse the Windows server (Defense in Depth, least privilege) and write firewall rules, "
         "a VPN recommendation, IDS rules and a hash verification. Week 2: automation, RDP logon "
         "auditing, Linux permissions, firewall alert response and a status report."),
    "<p><b>Environment:</b> Udacity Cloud Lab <i>CYBERND0201</i> – Windows Server 2025, host name "
    "<b>DFI-FILE-001</b>, signed in as <code>cyberadmin</code> (screenshots taken December 17, 2026) – "
    "and the Red Hat 9.4 server <i>CYBERND0203</i> for the Linux task. DFI is PCI DSS compliant and "
    "expects Sarbanes-Oxley (SOX) requirements soon, so the recommendations are mapped to those "
    "obligations where it matters.</p>"))

P.append('<section class="page divider"><h1>Week 1</h1></section>')

# 1 connect
P.append(page("1. Connect – Evidence Windows",
    task("Use Cloud Lab CYBERND0201 to connect to the Windows server and provide a screenshot of a successful connection."),
    img("01-rdp-connected-server-manager.png", "RDP session (Cloud Lab CYBERND0201-V2) to DFI-FILE-001 – Server Manager dashboard"),
    "<p>Server Manager lists five installed roles: <b>AD DS, File and Storage Services, IIS, Print "
    "Services and Remote Desktop Services</b>.</p>"))

# 2 analysis
P.append(page("2. Security Analysis – Findings overview",
    task("Analyse the Windows server and report security configuration issues with a justification "
         "(NIST SP 800-123, Defense in Depth, Microsoft guidance, least privilege): HR folder "
         "permissions, roles, services."),
    img("02-ps-roles-hr-acl.png", "Installed roles, ACL of C:\\Departments\\HR and the department folders"),
    "<p><b>Summary.</b> DFI-FILE-001 is a file server, but it also runs a domain controller (AD DS), "
    "a web server (IIS), a print server and Remote Desktop Services. NIST SP 800-123 (§4.1) asks for "
    "one primary function per server and the removal of every service that is not needed, because "
    "each extra role adds code, open ports and privileged accounts that an attacker can abuse. The HR "
    "share gives every local user read access to confidential personnel data, which breaks the "
    "principle of least privilege and would be a finding in any PCI DSS (Req. 7) or SOX access "
    "review. Several high-risk services (Remote Registry, Print Spooler, IIS) are running without a "
    "business need. Removing them and tightening the HR permissions reduces the attack surface and "
    "adds layers to DFI's defense in depth.</p>"))

P.append(page("2. Security Analysis: HR and Roles",
    table(["C:\\Departments\\HR Folder Permissions", ""], [
        ["Permission Problem:", "Besides SYSTEM, Administrators and the <b>HR</b> group (Full control), "
         "the built-in <b>Users</b> group has <b>Read &amp; execute / List folder contents / Read</b> "
         "(OI)(CI)(RX) on the folder and all files, plus the special right to <b>create files and "
         "folders</b> (S,WD,AD) in sub-folders. Every authenticated account on the server – including "
         "service accounts and other departments – can read HR data and drop files into it. The HR "
         "group itself has <b>Full control</b>, so HR members can also change permissions and take "
         "ownership."],
        ["Recommendation:", "Disable inheritance on C:\\Departments\\HR, remove <b>BUILTIN\\Users</b> "
         "completely, give the <b>HR</b> group <b>Modify</b> (not Full control), keep SYSTEM and "
         "Administrators (Full) for backup and administration. Commands: <code>icacls "
         "C:\\Departments\\HR /inheritance:r /remove:g Users /grant:r \"HR:(OI)(CI)M\"</code>. Grant "
         "access through AD security groups (role-based access control) and enable access-based "
         "enumeration on the share so other users do not even see the folder."],
        ["Why it helps:", "Least privilege / need to know: only HR staff can read or change "
         "personnel records, so a compromised user account or a curious employee cannot exfiltrate "
         "salaries, SSNs or reviews. Modify instead of Full control stops users from changing ACLs. "
         "Fewer people with access means a smaller impact of phishing and insider threats and makes "
         "PCI DSS 7 / SOX access reviews pass."],
    ]),
    table(["Server Roles evaluation", ""], [
        ["Roles:", "Installed: AD DS, File and Storage Services, Web Server (IIS), Print and Document "
         "Services, Remote Desktop Services."],
        ["Recommendation:", "<b>Disable/remove Web Server (IIS)</b> and <b>Print and Document "
         "Services</b>; move <b>AD DS</b> to a dedicated, hardened domain controller; keep <b>File and "
         "Storage Services</b>; keep Remote Desktop only for administration (RD Session Host is not "
         "needed – Windows' built-in admin RDP is enough) and restrict it to the admin network/VPN. "
         "Example: <code>Uninstall-WindowsFeature Web-Server,Print-Services -IncludeManagementTools</code>."],
        ["How it helps:", "A file server does not need to host websites or printers. IIS listens on "
         "port 80/443 and the print spooler has a long history of critical bugs (PrintNightmare, "
         "CVE-2021-34527). Running a DC on the same box means a file-server compromise is a domain "
         "compromise. One role per server (NIST 800-123 §4.1) shrinks the attack surface and limits "
         "the blast radius."],
    ]),
    img("02a-hr-folder-security-users.png", "HR Properties > Security: Users have Read & execute, List, Read")))

P.append(page("2. Security Analysis: Services",
    table(["Services that should run", "Reason"], [
        ["<b>Microsoft Defender Antivirus Service</b> (WinDefend)", "Real-time malware protection is a core control (PCI DSS Req. 5) and must not be turned off."],
        ["<b>Windows Defender Firewall</b> (mpssvc)", "Host firewall – the last network layer of defense in depth; filters inbound traffic to the server."],
        ["<b>Windows Event Log</b> (EventLog)", "Needed for security auditing such as the 4625 failed-logon review (PCI DSS Req. 10, SOX audit trails)."],
        ["<b>Server</b> (LanmanServer)", "Provides SMB file sharing – the primary business function of a file server."],
        ["<b>Windows Update</b> (wuauserv)", "Keeps the OS patched (PCI DSS Req. 6)."],
    ]),
    table(["Services that should NOT run", "Reason"], [
        ["<b>Remote Registry</b> (RemoteRegistry)", "Lets remote users read and change the registry; attackers use it for reconnaissance and lateral movement. Not needed – disable."],
        ["<b>Print Spooler</b> (Spooler)", "No printing on a file server; spooler vulnerabilities (PrintNightmare) give SYSTEM-level remote code execution. Disable (Microsoft also recommends this for DCs)."],
        ["<b>World Wide Web Publishing Service</b> (W3SVC, with WAS and IISADMIN)", "Web server not required on a file server; exposes HTTP to the network. Stop, disable and remove the role."],
        ["<b>Windows Audio</b> (Audiosrv, AudioEndpointBuilder)", "No business purpose on a server; unnecessary code running. Disable."],
        ["<b>Connected User Experiences and Telemetry</b> (DiagTrack)", "Sends diagnostic data to Microsoft; not needed for a financial file server. Disable or limit via policy."],
    ]),
    "<p>How to apply: Services console &gt; service &gt; Stop &gt; Startup type <i>Disabled</i>, or "
    "<code>Set-Service RemoteRegistry,Spooler,W3SVC -StartupType Disabled; Stop-Service "
    "RemoteRegistry,Spooler,W3SVC -Force</code>. Better: enforce it for all servers with a Group "
    "Policy / security baseline (Microsoft Security Compliance Toolkit) so the settings cannot "
    "drift.</p>",
    img("03-ps-running-services.png", "Running services on DFI-FILE-001 (Spooler, RemoteRegistry, W3SVC, Audiosrv, DiagTrack … are running)")))

# 3 firewall rules
FW_RULE = """object network WBC-Partner-01
 host 21.19.241.63
object network WBC-Partner-02
 host 21.19.241.64
object network DFI-File-001
 host 172.21.30.44
object network DFI-File-002
 host 172.21.30.45
!
access-list DFI-Ingress extended permit tcp object WBC-Partner-01 object DFI-File-001 eq 9082
access-list DFI-Ingress extended permit tcp object WBC-Partner-02 object DFI-File-002 eq 9082
!
access-group DFI-Ingress in interface DFI-Ingress"""
P.append(page("3. Firewall Rules",
    task("Using Cisco syntax, allow the new partner WBC International (21.19.241.63 → DFI-File-001 "
         "172.21.30.44 and 21.19.241.64 → DFI-File-002 172.21.30.45) on tcp-9082. The objects do not "
         "exist yet; use DFI-Ingress as the interface. Explain the rule in 2–3 sentences."),
    "<h3>Firewall Rule (Cisco ASA)</h3>", code(FW_RULE),
    "<p>The four <code>object network</code> commands create named objects for the two partner "
    "addresses and the two DFI file servers. Each <code>access-list … extended permit tcp … eq 9082</code> "
    "line allows only one partner address to reach only its own file server on TCP port 9082 – nothing "
    "else; the implicit “deny any” at the end of every ACL blocks all other traffic. "
    "<code>access-group … in interface DFI-Ingress</code> applies the list to traffic entering the "
    "DFI-Ingress interface (if an ACL is already bound to that interface, the two lines are simply "
    "added to it).</p>",
    "<h3>Explanation for the change control board</h3>",
    "<p>We are opening one narrow door for our new partner WBC International: each of their two "
    "servers may talk only to its matching DFI file server, and only through the single "
    "application port 9082. Everything else from those addresses – and from anyone else – stays "
    "blocked, so the partnership adds the minimum possible exposure.</p>"))

# 4 VPN
P.append(page("4. VPN Encryption Recommendation",
    task("Recommend and justify (3–5 sentences) an encryption solution for the VPN between DFI and "
         "Payroll-USA, using the latest encryption available for Cisco (Cisco documentation)."),
    table(["Chosen encryption:", "IKEv2 site-to-site IPsec VPN with Cisco <b>Next Generation Encryption "
           "(NGE)</b>: ESP <b>AES-256-GCM</b>, IKEv2 PRF/integrity <b>SHA-384</b> (or SHA-512), "
           "Diffie-Hellman <b>group 20 (ECDH P-384)</b> with Perfect Forward Secrecy, certificate "
           "(ECDSA P-384) authentication."], []),
    "<p>Cisco's “Next Generation Encryption” guidance lists AES-GCM with 256-bit keys, SHA-2 (SHA-384/"
    "512), elliptic-curve Diffie-Hellman groups 19/20/21 and ECDSA as the recommended algorithms, while "
    "DES, 3DES, MD5, SHA-1 and DH groups 1, 2 and 5 are marked as legacy/avoid. AES-256-GCM is an "
    "authenticated cipher: it encrypts and integrity-protects the payroll data in one step and is "
    "hardware-accelerated on current Cisco ASA/Firepower devices, so security does not cost "
    "throughput. IKEv2 is more robust than IKEv1 (built-in DoS protection, fewer messages) and ECDH "
    "group 20 with PFS ensures a stolen key cannot decrypt past sessions. This combination meets the "
    "“strong cryptography” requirement of PCI DSS 4.0 (Req. 4) for transmitting personal and "
    "financial data and corresponds to the NSA CNSA / Suite B Top-Secret profile, so it will stay "
    "acceptable for years.</p>",
    code("""crypto ikev2 policy 10
 encryption aes-gcm-256
 integrity null
 prf sha384
 group 20
crypto ipsec ikev2 ipsec-proposal PAYROLL-USA
 protocol esp encryption aes-gcm-256
 protocol esp integrity null
crypto map OUTSIDE-MAP 10 set pfs group20""")))

# 5 IDS
R1 = 'alert icmp any any -> 172.21.30.44 any (msg:"ICMP traffic to DFI-File-001 - possible DDoS"; itype:8; detection_filter:track by_dst, count 100, seconds 10; classtype:attempted-dos; sid:1000001; rev:1;)'
R2 = 'alert udp any any -> 172.21.30.55 69 (msg:"TFTP connection attempt to VoIP server"; classtype:attempted-recon; sid:1000002; rev:1;)'
P.append(page("5. IDS Rule",
    task("DFI-File-001 (172.21.30.44) receives a high volume of ICMP traffic (possible DDoS); an attacker "
         "may try to reach the VoIP server 172.21.30.55 via TFTP. Write Snort rules and explain them in "
         "3–5 sentences for non-technical management."),
    table(["System Admin Rule #1", ""], [
        ["Rule:", f"<code>{esc(R1)}</code>"],
        ["Explanation:", "This rule tells the intrusion detection system to raise an alert when ping "
         "(ICMP echo request) traffic from anywhere floods the file server DFI-File-001. To avoid "
         "thousands of alerts for normal pings, it only fires when one server receives more than 100 "
         "pings within 10 seconds – the pattern of a denial-of-service attack. The message text tells "
         "the analyst what happened, and the unique number 1000001 (local rules start at 1,000,000) "
         "lets us track and tune the rule."],
    ]),
    table(["System Admin Rule #2", ""], [
        ["Rule:", f"<code>{esc(R2)}</code>"],
        ["Explanation:", "This rule raises an alert whenever any computer tries to use TFTP – a simple "
         "file-transfer protocol without passwords that runs on UDP port 69 – to reach the VoIP server "
         "at 172.21.30.55. Attackers use TFTP to download phone configuration files that can contain "
         "credentials, so every attempt should be seen and investigated. It has its own ID (1000002) "
         "and can later be switched from “alert” to “drop” in inline (IPS) mode to block the "
         "traffic automatically."],
    ]),
    "<p><b>Syntax:</b> <i>action</i> (alert) · <i>protocol</i> (icmp / udp) · <i>source IP and "
    "port</i> (any any) · <i>direction</i> (-&gt;) · <i>destination IP and port</i> · options in "
    "parentheses: <code>msg</code> (alert text), <code>itype</code> (ICMP type 8 = echo request), "
    "<code>detection_filter</code> (rate threshold), <code>classtype</code> (category), "
    "<code>sid</code> (unique rule ID ≥ 1000000) and <code>rev</code> (rule revision).</p>"))

# 6 hash
P.append(page("6. File Hash Verification",
    task("Verify the SHA256 hash 7805EC4395F258517DFCEEED2B011801FE68C9E2AE9DB155C3F9A64DD8A81FF6 of the "
         "vendor file in C:\\DFI-Download and provide a screenshot of the command and output."),
    img("04-file-hash-verification.png", "Get-FileHash, comparison with the vendor hash (True) and certutil"),
    "<p>The folder on the server is named <code>C:\\DFI-Downloads</code> and contains one file, "
    "<b>DFI_App.exe</b> (1,007,352 bytes). <code>Get-FileHash … -Algorithm SHA256</code> returns "
    "<b>7805EC4395F258517DFCEEED2B011801FE68C9E2AE9DB155C3F9A64DD8A81FF6</b>; the PowerShell "
    "comparison with the e-mailed value returns <b>True</b> and <code>certutil -hashfile</code> "
    "gives the same value. The file was not altered in transit (integrity). Note: a hash sent by "
    "e-mail only proves authenticity if the e-mail itself is trustworthy; a code-signing signature "
    "(<code>Get-AuthenticodeSignature</code>) should be checked as well before installation.</p>"))

P.append('<section class="page divider"><h1>Week 2</h1></section>')

# 7 automation
P.append(page("7. Automation",
    task("Recommend at least three areas/technologies within DFI that could be improved via "
         "automation (SOAR, automated mitigation for IDS and firewall alerts, others) with justification."),
    table(["DFI Area/Technology", "Solution", "Justification for Recommendation"], [
        ["Security operations / incident response (SOAR)",
         "SOAR platform integrated with the SIEM, e.g. Splunk SOAR, Microsoft Sentinel playbooks (Logic Apps) or Palo Alto Cortex XSOAR",
         "Playbooks enrich alerts automatically (IP reputation, geo, user context), open tickets and run approved containment steps. A one-person security team can then handle far more alerts with consistent, documented responses – useful as SOX/PCI evidence."],
        ["Firewall alerts (e.g. the SSH brute-force report)",
         "Automatic blocking: SOAR or Cisco FMC/ASA dynamic object groups / Threat Intelligence Director that add an attacking IP to a block list after N failed attempts, with automatic expiry",
         "The firewall report shows 4,930 SSH brute-force attempts from 30 addresses; blocking a source within seconds instead of hours stops the attack before a password is guessed."],
        ["IDS / IPS",
         "Run Snort/Firepower inline (IPS) and let high-confidence rules drop traffic; SOAR quarantines the affected host via NAC/EDR",
         "Detection alone does not stop an attack; automated prevention for known-bad signatures (e.g. the ICMP flood and TFTP rules) reduces dwell time without waiting for an analyst."],
        ["Log management",
         "Central SIEM / Syslog collection (Windows Event Forwarding, rsyslog) with automatic correlation rules, e.g. ≥5 Event ID 4625 in 10 minutes → alert",
         "Failed RDP logons were only found by manually searching one server. Centralized, automated log review is required by PCI DSS Req. 10 and keeps logs safe from attackers who clear local logs."],
        ["Patch &amp; configuration management",
         "WSUS / Microsoft Intune / Azure Update Manager for Windows, Red Hat Satellite or Ansible for Linux; Group Policy security baselines; scheduled vulnerability scans (Nessus/Qualys)",
         "Automated patching and baseline enforcement fix the drift found on DFI-FILE-001 (unneeded roles and services) on all servers and prove compliance continuously."],
        ["User / access lifecycle (IAM)",
         "Automated joiner-mover-leaver provisioning from the HR system into Active Directory/Entra ID groups, plus quarterly automated access reviews",
         "Permissions like those on the HR share are granted and removed through groups automatically, so accounts of leavers do not linger – a typical SOX finding."],
    ])))

# 8 RDP logging
P.append(page("8. Logging RDP Attempts",
    task("Filter the Windows Security log for Event ID 4625, take a screenshot and explain the findings, "
         "recommendations and justification in 3–5 sentences."),
    img("05-event-viewer-4625-filtered.png", "Event Viewer – Security log filtered for Event ID 4625: 4 events"),
    img("06-ps-4625-summary.png", "PowerShell summary of the same events: source IP, account, logon type"),
    "<p><b>Findings.</b> The Security log contains <b>4 failed logons (Event ID 4625)</b>, all network "
    "logons (logon type 3, as used by RDP with Network Level Authentication) on April 16–17, 2025: "
    "<b>three attempts for the account “hacker” from 64.238.204.131</b> within one minute "
    "(7:19:59–7:20:06 AM) and one attempt for “cyberadmin” from 64.238.204.125 the next morning. "
    "An attempt to log on with a non-existent, suspicious user name from an external address is a "
    "sign of password guessing against the internet-facing RDP service. <b>Recommendations:</b> do "
    "not expose RDP directly – allow it only through the VPN or an RD Gateway with MFA; block the two "
    "source addresses at the perimeter; enforce an account lockout policy (e.g. 5 attempts / 15 "
    "minutes) and Network Level Authentication; and forward Security logs to a SIEM/Syslog server "
    "with an alert rule for repeated 4625 events. <b>Justification:</b> RDP brute force is one of the "
    "most common ransomware entry points; centralised alerting finds attacks in minutes instead of "
    "during a manual review, protects the logs from tampering and fulfils PCI DSS Req. 10.</p>"))

# 9 Linux
LINUX_CMDS_DIR = "sudo mkdir -p /home/Departments/{HR,Accounting,Public,IT,Operations}"
LINUX_CMDS_GRP = """sudo groupadd HR
sudo groupadd Accounting
sudo groupadd Public
sudo groupadd IT
sudo groupadd Operations
sudo useradd -m -G IT AmyIT
sudo useradd -m -G Operations PamOps
sudo useradd -m -G Accounting MandyAcct
sudo useradd -m -G HR TimHR"""
LINUX_CMDS_PERM = """for d in HR Accounting IT Operations Public; do sudo chgrp $d /home/Departments/$d; done
sudo chmod 2770 /home/Departments/{HR,Accounting,IT,Operations}
sudo chmod 2775 /home/Departments/Public"""
if LINUX_DONE:
    P.append(page("9. Linux Data Management",
        task("On the Linux server create /home/Departments with HR, Accounting, Public, IT and Operations; "
             "create the groups; give each group ownership of its folder; create AmyIT, PamOps, "
             "MandyAcct and TimHR so they can read/write/execute in their departmental folder; "
             "document the commands for non-technical management."),
        "<p>All commands were run on the Red Hat 9.4 server (CYBERND0203) over SSH.</p>"))
    P.append(page("9. Linux Directories",
        img("20-linux-tree-home.png", "tree /home"),
        "<p><b>Command used:</b></p>", code(LINUX_CMDS_DIR),
        "<p><b>Syntax explanation:</b> <code>sudo</code> runs the command with administrator rights; "
        "<code>mkdir</code> makes directories; <code>-p</code> also creates the parent folder "
        "/home/Departments if it does not exist; the braces <code>{HR,Accounting,…}</code> are expanded "
        "by the shell, so one command creates all five department folders.</p>"))
    P.append(page("9. Linux Groups",
        img("21-linux-getent-group.png", "getent group HR Accounting IT Operations (and Public)"),
        "<p><b>Commands used:</b></p>", code(LINUX_CMDS_GRP),
        "<p><b>Syntax explanation:</b> <code>groupadd NAME</code> creates a group. <code>useradd -m -G "
        "GROUP USER</code> creates the user account, <code>-m</code> creates its home directory and "
        "<code>-G</code> adds the user to the department group. <code>getent group …</code> lists the "
        "groups with their members to verify the result.</p>"))
    P.append(page("9. Linux Folder Permissions",
        img("22-linux-ls-ld-departments.png", "ls -ld /home/Departments/*"),
        "<p><b>Commands used:</b></p>", code(LINUX_CMDS_PERM),
        "<p><b>Syntax explanation:</b> <code>chgrp GROUP DIR</code> makes the department group the "
        "group owner of its folder. <code>chmod 2770</code> sets the permissions as numbers: owner "
        "(root) 7 = read+write+execute, group 7 = read+write+execute, others 0 = no access; the leading "
        "2 (setgid) makes new files inherit the department group, so colleagues can keep working on "
        "each other's files. Public gets 2775 so everyone can read it but only its group can write.</p>"))
else:
    P.append(page("9. Linux Data Management",
        task("On the Linux server create /home/Departments with HR, Accounting, Public, IT and Operations; "
             "groups, users AmyIT, PamOps, MandyAcct, TimHR and group-owned folders with rwx for the group."),
        "<p class='todo'><b>Pending:</b> the Linux server CYBERND0203 is reached with an SSH password "
        "from the lab's Environment Details, which has to be entered by the student. The prepared "
        "commands are below; screenshots of <code>tree /home</code>, <code>getent group</code> and "
        "<code>ls -ld /home/Departments/*</code> will be added once they have been run.</p>",
        "<h3>Directories</h3>", code(LINUX_CMDS_DIR),
        "<h3>Groups and users</h3>", code(LINUX_CMDS_GRP),
        "<h3>Ownership and permissions</h3>", code(LINUX_CMDS_PERM)))

# 10 firewall alert response
P.append(page("10. Firewall Alert Response",
    task("Review DFI_FW_Report and provide a mitigation response; justify the strategy in 3–5 sentences."),
    "<p><b>What the report shows</b> (615 rows, analysed with Python/openpyxl): every entry is a "
    "<b>THREAT / vulnerability</b> event “SSH User Authentication Brute Force Attempt (40015)” to "
    "<b>TCP port 22</b>, category brute-force – <b>4,930 attempts</b> (sum of repeat count) from "
    "<b>30 source addresses in 12 countries</b> against <b>15 DFI public addresses</b> "
    "(most targeted: 222.51.64.12, .14, .10, 222.51.65.53).</p>",
    table(["Top source", "Country", "Attempts"], [
        ["213.91.162.133", "Bulgaria", "2,368"], ["45.35.0.252", "United States", "1,699"],
        ["139.199.170.238", "China", "257"], ["39.116.31.62", "Korea", "155"],
        ["198.12.32.123", "Argentina", "139"], ["104.50.90.145", "United States", "72"],
    ]),
    "<p><b>Mitigation.</b> (1) <b>Verify the source IPs</b> against threat intelligence (AbuseIPDB, "
    "Cisco Talos) and make sure none belongs to a partner or employee, then <b>block</b> the "
    "confirmed attackers – starting with 213.91.162.133 and 45.35.0.252, which cause 82 % of the "
    "attempts – with a deny ACL / dynamic block list and a geo-block for countries DFI does not do "
    "business with. (2) <b>Protect the destinations:</b> SSH should not be reachable from the "
    "internet at all – restrict port 22 on the 15 servers to the VPN/management network or a "
    "bastion host, disable password authentication in favour of SSH keys + MFA, disable root login "
    "and add fail2ban/rate limiting. (3) Turn the firewall's vulnerability-protection profile from "
    "alert to <b>block/reset</b> for signature 40015 and forward these events to the SIEM. "
    "<b>Justification:</b> blocking a few noisy sources stops most of the current attack immediately, "
    "but new addresses appear daily, so the lasting fix is to remove internet exposure and the "
    "ability to guess passwords – defense in depth instead of relying on one control. These steps "
    "protect DFI's servers and customer financial data and are expected by PCI DSS Req. 1 and 8.</p>"))

# 11 status
P.append(page("11. Status Report",
    "<p>In my first two weeks I reviewed DFI's main Windows file server and found that it does more "
    "jobs than it should (website, printing and user directory on the same machine) and that every "
    "employee can open the HR folder; I recommended removing the extra roles and services and "
    "limiting HR files to the HR team. I prepared a tightly scoped firewall rule so our new partner "
    "WBC International can reach exactly two file servers on one port, and recommended the strongest "
    "current Cisco encryption for the new payroll VPN with Payroll-USA. I wrote two intrusion-"
    "detection rules that warn us about a possible ping flood against DFI-File-001 and about TFTP "
    "probing of the VoIP server, and I confirmed with a cryptographic fingerprint that the vendor's "
    "new application was not tampered with. The firewall report and the Windows logs show that "
    "attackers are actively trying to guess passwords for SSH and Remote Desktop, so remote "
    "administration must move behind the VPN with multi-factor authentication. I also proposed "
    "automation – central logging, automatic blocking and security playbooks – so a small team can "
    "react in minutes, and set up structured, least-privilege folders for departments on the Linux "
    "server. Together these measures form layers – network edge, servers, accounts and individual "
    "files – so a single mistake no longer exposes customer or employee data. As next steps DFI should "
    "approve the products and policies below, fix the HR permissions and RDP exposure first because "
    "they carry the highest risk, and review progress against PCI DSS and the upcoming SOX "
    "requirements every quarter.</p>"))

P.append(page("11. Next Steps",
    table(["Security Product Recommendations", "Justification"], [
        ["<b>SIEM</b> – Microsoft Sentinel (or Splunk Enterprise Security)", "Collects logs from firewalls, servers and the IDS in one place, correlates them and alerts on brute-force and other attacks; required for PCI DSS logging and gives auditors evidence."],
        ["<b>Multi-factor authentication + VPN / RD Gateway</b> – Cisco Secure Client (AnyConnect) with Duo MFA", "Removes direct internet exposure of RDP and SSH and makes stolen passwords useless – directly addresses the attacks seen in the logs."],
        ["<b>EDR</b> – Microsoft Defender for Endpoint / CrowdStrike Falcon", "Detects and automatically isolates compromised servers and laptops; integrates with SOAR playbooks."],
    ]),
    table(["Security Policy Recommendations", "Justification"], [
        ["<b>Access Control &amp; Least Privilege Policy</b> (role-based groups, quarterly access reviews)", "Ensures folders like HR are only open to the people who need them and that leavers lose access; core PCI DSS 7 and SOX control."],
        ["<b>Password &amp; Remote Access Policy</b> (MFA for all remote/admin access, lockout after 5 failures, no internet-exposed RDP/SSH)", "Stops the brute-force attempts found in the firewall report and Event Viewer."],
        ["<b>Logging, Monitoring &amp; Incident Response Policy</b>", "Defines which logs are kept centrally and for how long, who reviews alerts and how incidents are escalated – required by PCI DSS Req. 10/12."],
        ["<b>Configuration &amp; Patch Management Policy</b> (server baselines, monthly patching, change control board)", "Prevents unneeded roles and services from being installed and keeps systems patched."],
    ])))

# 12 encryption
P.append(page("12. File Encryption",
    task("Encrypt the PDF with 7-Zip using a strong password (15+ characters, alphanumerics and special "
         "characters) and give the password to the reviewer in the submission notes."),
    "<p>This deliverable is created at submission time: the final PDF is packed with 7-Zip "
    "(format 7z, <b>AES-256</b>, encrypted file names) and a randomly generated password of at "
    "least 20 characters, the encrypted archive is placed in a folder <i>Defending and Securing "
    "Systems Project</i>, which is zipped without a password, and the password is entered only in "
    "the reviewer notes. The password is deliberately <b>not</b> stored in this public repository.</p>",
    code("7z a -t7z -mhe=on -p \"Defending and Securing Systems Project/report.7z\" davisdsuess_DFI_Security_Report.pdf")))

CSS = """
@page { size: Letter; margin: 0; }
* { box-sizing: border-box; }
body { margin: 0; font-family: Arial, Helvetica, sans-serif; color: #1d2433; font-size: 10pt; line-height: 1.36; }
.page { width: 8.5in; min-height: 11in; padding: 0.5in 0.6in 0.45in; page-break-after: always; }
.page:last-child { page-break-after: auto; }
h1 { font-size: 28pt; margin: 0 0 12pt; color: #02b3e4; }
h2 { font-size: 16pt; margin: 0 0 9pt; color: #2e3d49; border-bottom: 3px solid #02b3e4; padding-bottom: 4pt; }
h3 { font-size: 11.5pt; margin: 9pt 0 5pt; }
.cover, .divider { display: flex; flex-direction: column; justify-content: center; background: #2e3d49; color: #fff; }
.divider h1 { color: #fff; font-size: 40pt; }
.cover .kicker { font-size: 11pt; text-transform: uppercase; color: #9fe6f8; margin-bottom: 14pt; }
.cover .sub { font-size: 14pt; }
.task { background: #eef7fb; border-left: 4px solid #02b3e4; padding: 6pt 9pt; margin: 0 0 9pt; font-size: 9pt; color: #33475b; }
.todo { background: #fff4e5; border-left: 4px solid #f0a020; padding: 6pt 9pt; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0 10pt; font-size: 9pt; }
th, td { border: 1px solid #c9d3dc; padding: 4pt 6pt; vertical-align: top; text-align: left; }
th { background: #2e3d49; color: #fff; }
td:first-child { width: 24%; }
figure { margin: 6pt 0 8pt; text-align: center; }
figure img { max-width: 100%; max-height: 3.9in; border: 1px solid #c9d3dc; }
.tight figure img { max-height: 2.6in; }
figcaption { font-size: 8pt; color: #5a6b7b; margin-top: 3pt; }
code { font-family: Menlo, Consolas, monospace; font-size: 8pt; background: #f1f3f5; padding: 0 2pt; word-break: break-all; }
pre { font-family: Menlo, Consolas, monospace; font-size: 8.3pt; background: #1d2433; color: #e8eef3; padding: 7pt 9pt; border-radius: 3pt; white-space: pre-wrap; }
ul, ol { margin: 4pt 0 8pt 16pt; padding: 0; }
"""

OUT.parent.mkdir(exist_ok=True)
OUT.write_text(f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Monitoring and Securing the DFI Environment – {STUDENT}</title><style>{CSS}</style></head>
<body>{''.join(P)}</body></html>""", encoding="utf-8")
print(f"wrote {OUT} ({len(P)} pages, linux={'done' if LINUX_DONE else 'pending'})")
