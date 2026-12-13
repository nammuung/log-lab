"""
보안 로그 분석기 (탐지 룰 기반)
입력: data/auth.log, data/access.log
출력: out/findings.json, out/report.md

탐지 룰 (임계치는 RULES 에서 조정)
  SSH-01  SSH 무차별 대입      : 동일 IP, 5분 내 실패 >= 10회              -> T1110.001
  SSH-02  SSH 패스워드 스프레이 : 동일 IP, 10분 내 서로 다른 계정 >= 5개    -> T1110.003
  SSH-03  실패 후 로그인 성공   : 직전 실패 >= 5회인 IP에서 Accepted        -> T1078 (Critical)
  WEB-01  디렉터리/민감파일 스캔 : 동일 IP, 2분 내 403/404 >= 15회 또는 민감경로 >= 5개 -> T1595.003
  WEB-02  공격 페이로드         : SQLi / Path Traversal / XSS / JNDI 패턴     -> T1190
  WEB-03  로그인 무차별 대입     : 동일 IP, 5분 내 POST /login 401 >= 10회    -> T1110.001
  WEB-04  대입 후 로그인 성공    : WEB-03 IP 에서 로그인 성공(302/200)        -> T1078 (Critical)
  WEB-05  공개 취약점 공격 시도  : Log4Shell, MOVEit 등 CVE 8종 요청 패턴      -> T1190 (2xx/3xx 응답 시 High)
"""
import json
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import unquote_plus

ROOT = Path(__file__).parent
DATA, OUT = ROOT / "data", ROOT / "out"
YEAR = 2026  # syslog 에는 연도가 없으므로 수집 연도를 지정

RULES = {
    "ssh_bf_window": timedelta(minutes=5), "ssh_bf_count": 10,
    "ssh_spray_window": timedelta(minutes=10), "ssh_spray_users": 5,
    "ssh_success_after": 5,
    "web_scan_window": timedelta(minutes=2), "web_scan_4xx": 15, "web_scan_sensitive": 5,
    "web_login_window": timedelta(minutes=5), "web_login_fail": 10,
}

AUTH_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+ \d{2}:\d{2}:\d{2}) (?P<host>\S+) sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.]+) port \d+")
WEB_RE = re.compile(
    r'^(?P<ip>[\d.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<size>\d+|-) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"')

SENSITIVE = re.compile(r"(/\.env|/\.git|/\.aws|/\.htpasswd|phpmyadmin|wp-login|/backup|\.sql$|\.bak$|"
                       r"server-status|actuator|/manager/html|web\.config|/console|swagger)", re.I)
PAYLOADS = {
    "SQL Injection": re.compile(r"(\bunion\b.+\bselect\b|'\s*or\s*'?\d*'?\s*=|waitfor\s+delay|sleep\(|--\s*$)", re.I),
    "Path Traversal": re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini)", re.I),
    "XSS": re.compile(r"(<script|onerror\s*=|javascript:)", re.I),
}

# 해외 대형 사고에 쓰인 공개 취약점의 대표 요청 패턴 (URL 디코딩한 경로 + User-Agent 에서 검사)
# (CVE, 이름, 패턴, 2xx/3xx 응답일 때 확인할 것)
CVES = [
    ("CVE-2021-44228", "Log4Shell (Apache Log4j)", r"\$\{jndi:",
     "응답코드로 성공 판단 불가. 서버에서 공격자 IP로 나간 LDAP/DNS 연결 여부 확인"),
    ("CVE-2021-41773", "Apache HTTP Server 경로 조작", r"/(cgi-bin|icons)/(\.\./|\.%2e/|%2e%2e/)",
     "200 응답이면 파일 노출 가능성. 응답 크기와 Apache 버전(2.4.49) 확인"),
    ("CVE-2019-19781", "Citrix ADC 경로 조작", r"/vpn/\.\./vpns/", "Citrix 장비 사용 여부 확인"),
    ("CVE-2022-1388", "F5 BIG-IP 인증 우회", r"/mgmt/tm/util/bash", "F5 장비 사용 여부 확인"),
    ("CVE-2021-34473", "Exchange ProxyShell", r"/autodiscover/autodiscover\.json\?@", "Exchange 사용 여부 확인"),
    ("CVE-2023-34362", "MOVEit Transfer SQLi", r"(/moveitisapi/moveitisapi\.dll|/human2\.aspx|/guestaccess\.aspx)",
     "MOVEit 사용 여부, human2.aspx 웹셸 파일 존재 확인"),
    ("CVE-2022-26134", "Confluence OGNL 인젝션", r"/\$\{.*(Runtime|exec|@java)", "Confluence 사용 여부 확인"),
    ("CVE-2022-22965", "Spring4Shell", r"class\.module\.classLoader", "Spring 기반 앱 여부, JDK 9+ / Tomcat 확인"),
]
CVES = [(c, n, re.compile(rx, re.I), chk) for c, n, rx, chk in CVES]


def detect_cve(rows):
    """WEB-05 공개 취약점 공격 시도: CVE 별로 묶어서 출발지와 응답을 정리"""
    hits = defaultdict(list)
    for e in rows:
        target = unquote_plus(e["path"]) + " " + e["ua"]
        for c, n, rx, chk in CVES:
            if rx.search(target):
                hits[c].append(e)
                e["cve"] = c
    out = []
    for c, n, rx, chk in CVES:
        hs = hits.get(c)
        if not hs:
            continue
        ok = [h for h in hs if h["status"] < 400]
        sev = "High" if ok else "Low"
        ips = sorted({h["ip"] for h in hs})
        detail = f"{n}. {len(hs)}건 중 2xx/3xx {len(ok)}건" + (f" → {chk}" if ok else " (차단 또는 해당 제품 없음)")
        out.append(finding(f"WEB-05 {c}", sev, "T1190", ", ".join(ips), hs[0]["ts"], hs[-1]["ts"], len(hs), detail,
                           hs))
    return out


def parse_auth(path):
    rows = []
    for ln, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = AUTH_RE.match(line)
        if not m:
            continue
        ts = datetime.strptime(f"{YEAR} {' '.join(m['ts'].split())}", "%Y %b %d %H:%M:%S")
        rows.append({"ts": ts, "ip": m["ip"], "user": m["user"], "ok": m["result"] == "Accepted",
                     "method": m["method"], "src": f"{path.name}:{ln}", "raw": line})
    return rows


def parse_web(path):
    rows = []
    for ln, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        m = WEB_RE.match(line)
        if not m:
            continue
        ts = datetime.strptime(m["ts"].split()[0], "%d/%b/%Y:%H:%M:%S")
        rows.append({"ts": ts, "ip": m["ip"], "method": m["method"], "path": m["path"],
                     "status": int(m["status"]), "ua": m["ua"], "src": f"{path.name}:{ln}", "raw": line})
    return rows


def evidence(evs, head=1, tail=3):
    """근거 로그 원문: 파일:줄번호와 원문. 많으면 앞 head건 + 뒤 tail건만 남기고 생략 건수 표시"""
    rows = [{"src": e["src"], "raw": e["raw"]} for e in evs]
    if len(rows) <= head + tail + 1:
        return rows
    return rows[:head] + [{"src": "", "raw": f"... {len(rows) - head - tail}건 생략 ..."}] + rows[-tail:]


def finding(rule, sev, mitre, ip, first, last, count, detail, evs):
    return {"rule": rule, "severity": sev, "mitre": mitre, "src_ip": ip,
            "first_seen": first.strftime("%Y-%m-%d %H:%M:%S"), "last_seen": last.strftime("%Y-%m-%d %H:%M:%S"),
            "count": count, "detail": detail, "evidence": evidence(evs)}


def sliding_max(times, window):
    """정렬된 시각 목록에서 window 안에 들어오는 최대 건수"""
    q, best = deque(), 0
    for t in times:
        q.append(t)
        while t - q[0] > window:
            q.popleft()
        best = max(best, len(q))
    return best


def detect_ssh(rows):
    out = []
    by_ip = defaultdict(list)
    for r in sorted(rows, key=lambda r: r["ts"]):
        by_ip[r["ip"]].append(r)
    for ip, evs in by_ip.items():
        fails = [e for e in evs if not e["ok"]]
        if not fails:
            continue
        # SSH-01 (계정이 여러 개면 SSH-02 스프레이로 분류해 중복 알림을 막는다)
        peak = sliding_max([e["ts"] for e in fails], RULES["ssh_bf_window"])
        users = sorted({e["user"] for e in fails})
        if peak >= RULES["ssh_bf_count"] and len(users) < RULES["ssh_spray_users"]:
            out.append(finding("SSH-01 SSH 무차별 대입", "High", "T1110.001", ip, fails[0]["ts"], fails[-1]["ts"],
                               len(fails), f"5분 내 최대 {peak}회 실패, 대상 계정: {', '.join(users)}",
                               fails))
        # SSH-02
        q, best = deque(), 0
        for e in fails:
            q.append(e)
            while e["ts"] - q[0]["ts"] > RULES["ssh_spray_window"]:
                q.popleft()
            best = max(best, len({x["user"] for x in q}))
        if best >= RULES["ssh_spray_users"]:
            users = sorted({e["user"] for e in fails})
            out.append(finding("SSH-02 패스워드 스프레이", "High", "T1110.003", ip, fails[0]["ts"], fails[-1]["ts"],
                               len(fails), f"10분 내 서로 다른 계정 {best}개 시도 ({', '.join(users)})",
                               fails))
        # SSH-03
        nfail = 0
        for e in evs:
            if not e["ok"]:
                nfail += 1
            elif nfail >= RULES["ssh_success_after"]:
                out.append(finding("SSH-03 실패 후 로그인 성공", "Critical", "T1078", ip, evs[0]["ts"], e["ts"],
                                   nfail, f"실패 {nfail}회 후 '{e['user']}' 계정 {e['method']} 로그인 성공 → 계정 탈취 의심",
                                   [x for x in evs if x["ts"] <= e["ts"]]))
                nfail = 0
    return out


def detect_web(rows):
    out = []
    by_ip = defaultdict(list)
    for r in sorted(rows, key=lambda r: r["ts"]):
        by_ip[r["ip"]].append(r)
    for ip, evs in by_ip.items():
        # WEB-01
        # 401(인증 실패)은 로그인 대입 룰(WEB-03)에서 다루므로 스캔 판단에서는 403/404만 센다 (오탐 방지)
        e4 = [e for e in evs if e["status"] in (403, 404)]
        peak = sliding_max([e["ts"] for e in e4], RULES["web_scan_window"])
        sens = [e for e in evs if SENSITIVE.search(e["path"])]
        if peak >= RULES["web_scan_4xx"] or len({e["path"] for e in sens}) >= RULES["web_scan_sensitive"]:
            exposed = [e["path"] for e in sens if e["status"] == 200]
            out.append(finding("WEB-01 디렉터리/민감파일 스캔", "Medium", "T1595.003", ip, evs[0]["ts"], evs[-1]["ts"],
                               len(evs), f"2분 내 403/404 최대 {peak}회, 민감경로 {len({e['path'] for e in sens})}종"
                               + (f" / 200 응답(노출 확인 필요): {', '.join(sorted(set(exposed)))}" if exposed else ""),
                               sens))
        # WEB-02
        hits = defaultdict(list)
        for e in evs:
            if "cve" in e:  # WEB-05 에서 이미 CVE 로 분류한 요청은 제외 (중복 방지)
                continue
            target = unquote_plus(e["path"]) + " " + e["ua"]
            for name, rx in PAYLOADS.items():
                if rx.search(target):
                    hits[name].append(e)
        for name, hs in hits.items():
            sev = "High" if name.startswith("SQL") else "Medium"
            ok = [h for h in hs if h["status"] < 400]
            out.append(finding(f"WEB-02 {name}", sev, "T1190", ip, hs[0]["ts"], hs[-1]["ts"], len(hs),
                               f"{len(hs)}건 중 서버 2xx/3xx 응답 {len(ok)}건 (실제 성공 여부 점검 필요)",
                               hs))
        # WEB-03 / WEB-04
        logins = [e for e in evs if e["method"] == "POST" and e["path"].startswith("/login")]
        lf = [e for e in logins if e["status"] == 401]
        peak = sliding_max([e["ts"] for e in lf], RULES["web_login_window"])
        if peak >= RULES["web_login_fail"]:
            out.append(finding("WEB-03 로그인 무차별 대입", "High", "T1110.001", ip, lf[0]["ts"], lf[-1]["ts"], len(lf),
                               f"5분 내 최대 {peak}회 로그인 실패(401)",
                               lf))
            succ = [e for e in logins if e["status"] in (200, 302) and e["ts"] > lf[0]["ts"]]
            if succ:
                after = [e for e in evs if e["ts"] >= succ[0]["ts"] and e["method"] == "GET"]
                out.append(finding("WEB-04 대입 후 로그인 성공", "Critical", "T1078", ip, lf[0]["ts"], succ[0]["ts"],
                                   len(lf), f"실패 {len(lf)}회 후 로그인 성공 → 이후 접근: "
                                   + (", ".join(f"{a['path']}({a['status']})" for a in after) or "없음"),
                                   lf[-2:] + [succ[0]]
                                   + after))
    return out


SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def main():
    auth, web = parse_auth(DATA / "auth.log"), parse_web(DATA / "access.log")
    cve = detect_cve(web)  # 먼저 실행해서 CVE 요청에 표시를 남김
    findings = detect_ssh(auth) + detect_web(web) + cve
    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["first_seen"]))
    summary = {
        "auth_lines": len(auth), "web_lines": len(web),
        "unique_src_ip": len({r["ip"] for r in auth} | {r["ip"] for r in web}),
        "findings": len(findings),
        "by_severity": {s: sum(f["severity"] == s for f in findings) for s in SEV_ORDER if any(f["severity"] == s for f in findings)},
        "attacker_ips": sorted({ip for f in findings for ip in f["src_ip"].split(", ")}),
    }
    OUT.mkdir(exist_ok=True)
    (OUT / "findings.json").write_text(json.dumps({"summary": summary, "findings": findings},
                                                  ensure_ascii=False, indent=2), encoding="utf-8")

    md = ["# 로그 분석 결과 보고서", "",
          f"- 분석 대상: auth.log {summary['auth_lines']}건, access.log {summary['web_lines']}건",
          f"- 출발지 IP {summary['unique_src_ip']}개 중 공격 의심 IP {len(summary['attacker_ips'])}개",
          f"- 탐지 {summary['findings']}건: " + ", ".join(f"{k} {v}" for k, v in summary["by_severity"].items()), "",
          "| 심각도 | 룰 | ATT&CK | 출발지 | 최초 | 최종 | 건수 | 내용 |", "|---|---|---|---|---|---|---|---|"]
    for f in findings:
        md.append(f"| {f['severity']} | {f['rule']} | {f['mitre']} | {f['src_ip']} | {f['first_seen'][11:]} | "
                  f"{f['last_seen'][11:]} | {f['count']} | {f['detail']} |")
    (OUT / "report.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
