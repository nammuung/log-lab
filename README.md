<div align="center">

# log-lab

**SSH 인증 로그와 웹 접근 로그에서 공격을 찾아내는 Python 탐지 스크립트**

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-2ea44f?style=flat-square)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-E4002B?style=flat-square)
![Rules](https://img.shields.io/badge/rules-8-1f6feb?style=flat-square)
![CVE](https://img.shields.io/badge/CVE%20signatures-8-8957e5?style=flat-square)

[탐지 결과](#탐지-결과) · [탐지 룰](#탐지-룰) · [CVE 시그니처](#cve-시그니처) · [실행](#실행) · [근거 로그](#근거-로그)

</div>

<br>

무차별 대입, 패스워드 스프레이, 웹 공격, 그리고 Log4Shell, MOVEit처럼 해외 대형 사고에 쓰인 CVE 8종의 공격 요청을 탐지합니다. 탐지마다 MITRE ATT&CK 기법 번호와 **근거가 된 로그 원문(파일:줄번호)** 을 남깁니다.

> 로그는 `generate_logs.py`로 만든 테스트 데이터입니다. IP는 문서용 대역(RFC 5737)과 사설 대역만 사용했습니다.

<br>

## 동작 흐름

```mermaid
flowchart LR
    A[auth.log<br>SSH 인증] --> P[파싱<br>정규식]
    B[access.log<br>웹 접근] --> P
    P --> C{탐지 룰}
    C --> C1[SSH-01~03<br>계정 공격]
    C --> C2[WEB-01~04<br>스캔, 웹 공격, 로그인 대입]
    C --> C3[WEB-05<br>공개 CVE 8종]
    C1 & C2 & C3 --> R[findings.json<br>report.md]
```

<br>

## 탐지 결과

| 분석 로그 | 출발지 IP | 공격 IP | 탐지 |
|:---:|:---:|:---:|:---:|
| **2,668건**<br>auth 152 / web 2,516 | **73개** | **9개** | **17건** |

```mermaid
%%{init: {"theme": "base", "themeVariables": {"pie1": "#b60205", "pie2": "#d93f0b", "pie3": "#fbca04", "pie4": "#8c959f", "pieStrokeColor": "#ffffff", "pieOuterStrokeWidth": "0px", "pieSectionTextColor": "#ffffff", "pieTitleTextSize": "18px"}}}%%
pie showData
    title 심각도별 탐지 건수
    "Critical" : 2
    "High" : 6
    "Medium" : 3
    "Low" : 6
```

### 주요 탐지

| 심각도 | 내용 | 출발지 |
|:---:|---|---|
| ![Critical](https://img.shields.io/badge/-Critical-b60205?style=flat-square) | SSH 계정 9개 스프레이 후 `backup` 계정 **로그인 성공** | `198.51.100.23` |
| ![Critical](https://img.shields.io/badge/-Critical-b60205?style=flat-square) | 웹 로그인 35회 실패 후 성공, 직후 `/admin/users/export` 접근 | `198.51.100.61` |
| ![High](https://img.shields.io/badge/-High-d93f0b?style=flat-square) | Apache 경로 조작(CVE-2021-41773) 요청에 **200 응답** | `192.0.2.140` |
| ![High](https://img.shields.io/badge/-High-d93f0b?style=flat-square) | Log4Shell(CVE-2021-44228) 요청 2건, 응답코드로 성공 판단 불가 | `192.0.2.201` 외 1 |
| ![High](https://img.shields.io/badge/-High-d93f0b?style=flat-square) | root 계정 무차별 대입 120회 | `203.0.113.45` |
| ![Low](https://img.shields.io/badge/-Low-6e7781?style=flat-square) | MOVEit, ProxyShell 등 CVE 6종 시도, 모두 404 (해당 제품 없음) | 3개 IP |

전체 결과: [`sample/report.md`](sample/report.md), [`sample/findings.json`](sample/findings.json)

<br>

## 탐지 룰

| 룰 | 조건 | ATT&CK | 심각도 |
|---|---|:---:|:---:|
| **SSH-01** 무차별 대입 | 동일 IP 5분 내 실패 10회 이상 (계정 5개 미만) | `T1110.001` | High |
| **SSH-02** 패스워드 스프레이 | 동일 IP 10분 내 서로 다른 계정 5개 이상 | `T1110.003` | High |
| **SSH-03** 실패 후 성공 | 실패 5회 이상 후 같은 IP에서 로그인 성공 | `T1078` | Critical |
| **WEB-01** 스캔 | 동일 IP 2분 내 403/404 15회 이상 또는 민감 경로 5종 이상 | `T1595.003` | Medium |
| **WEB-02** 공격 페이로드 | SQLi, Path Traversal, XSS 문자열 (CVE 요청 제외) | `T1190` | High / Medium |
| **WEB-03** 로그인 대입 | 동일 IP 5분 내 `POST /login` 401 10회 이상 | `T1110.001` | High |
| **WEB-04** 대입 후 성공 | WEB-03 IP의 로그인 성공 및 이후 접근 경로 | `T1078` | Critical |
| **WEB-05** 공개 CVE | 아래 CVE 8종 요청 패턴 | `T1190` | 2xx/3xx면 High, 아니면 Low |

임계치는 `analyze.py`의 `RULES`, CVE 패턴은 `CVES`에서 바꿀 수 있습니다.

<br>

## CVE 시그니처

| CVE | 대상 | 탐지 패턴 | 결과 |
|---|---|---|:---:|
| CVE-2021-44228 | Log4Shell (Log4j) | `${jndi:` | 확인 필요 |
| CVE-2021-41773 | Apache HTTP Server 2.4.49 | `/cgi-bin/.%2e/` 등 | 확인 필요 |
| CVE-2023-34362 | MOVEit Transfer | `moveitisapi.dll`, `human2.aspx` | 404 |
| CVE-2021-34473 | Exchange ProxyShell | `autodiscover.json?@` | 404 |
| CVE-2019-19781 | Citrix ADC | `/vpn/../vpns/` | 404 |
| CVE-2022-1388 | F5 BIG-IP | `/mgmt/tm/util/bash` | 404 |
| CVE-2022-26134 | Confluence | 경로 안의 `${...Runtime...}` | 404 |
| CVE-2022-22965 | Spring4Shell | `class.module.classLoader` | 404 |

공격 요청이 왔다고 모두 위험한 건 아니어서, **응답 코드와 해당 제품 사용 여부**로 우선순위를 나눴습니다. 8종 중 실제 확인이 필요한 건 2종입니다.

<br>

## 실행

```bash
python generate_logs.py   # data/auth.log, data/access.log 생성
python analyze.py         # out/findings.json, out/report.md 생성
```

Python 3.10 이상, 표준 라이브러리만 사용합니다.

```
log-lab/
├── analyze.py          탐지 로직
├── generate_logs.py    테스트 로그 생성 (seed 고정)
└── sample/
    ├── report.md       실행 결과 표
    └── findings.json   실행 결과 + 근거 로그
```

<br>

## 근거 로그

탐지마다 판단에 쓴 로그 원문을 줄번호와 함께 저장합니다. 로그가 많으면 앞 1줄과 뒤 3줄만 남기고 생략 건수를 표시합니다.

<details>
<summary><b>예시: CVE-2021-41773 탐지 결과 펼치기</b></summary>

```json
{
  "rule": "WEB-05 CVE-2021-41773",
  "severity": "High",
  "mitre": "T1190",
  "src_ip": "192.0.2.140",
  "first_seen": "2026-12-01 01:15:41",
  "last_seen": "2026-12-01 01:16:42",
  "count": 2,
  "detail": "Apache HTTP Server 경로 조작. 2건 중 2xx/3xx 1건 → 200 응답이면 파일 노출 가능성. 응답 크기와 Apache 버전(2.4.49) 확인",
  "evidence": [
    {
      "src": "access.log:118",
      "raw": "192.0.2.140 - - [01/Dec/2026:01:15:41 +0900] \"GET /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd HTTP/1.1\" 200 1834 \"-\" \"curl/8.5.0\""
    },
    {
      "src": "access.log:119",
      "raw": "192.0.2.140 - - [01/Dec/2026:01:16:42 +0900] \"GET /icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd HTTP/1.1\" 403 199 \"-\" \"curl/8.5.0\""
    }
  ]
}
```

</details>

<br>

## 수정 내역

- 로그인 실패(401)가 스캔 룰에도 잡히는 오탐 → 스캔 룰은 403/404만 세도록 변경
- 여러 계정을 시도한 IP가 SSH-01, SSH-02에 중복 탐지 → 계정 5개 이상이면 SSH-02로만 분류
- CVE로 분류된 요청이 WEB-02에도 잡힘 → WEB-02에서 제외

## 한계와 TODO

- [ ] 시간 창 기준이라 저속 공격, 여러 IP로 분산한 공격은 놓침
- [ ] `${${lower:j}ndi:` 같은 인코딩 우회 페이로드 탐지
- [ ] access.log에 없는 POST 본문, 헤더, 응답 시간은 판단 불가 → WAF, 방화벽 로그와 연계 필요
- [ ] Sigma 룰 변환 후 Splunk, Elastic에서 테스트
