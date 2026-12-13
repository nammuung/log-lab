# log-lab

SSH 인증 로그(auth.log)와 웹 접근 로그(access.log)에서 공격 패턴을 탐지하는 Python 스크립트입니다.

로그는 `generate_logs.py`로 만든 테스트 데이터입니다. IP는 문서용 대역(RFC 5737)과 사설 대역만 사용했습니다.

## 실행

```
python generate_logs.py
python analyze.py
```

- Python 3.10 이상, 외부 라이브러리 없음
- 결과: `out/findings.json`, `out/report.md`
- 탐지마다 근거 로그 원문을 `파일:줄번호`와 함께 `findings.json`의 `evidence`에 저장
- 실행하지 않고 결과만 보려면 [sample/report.md](sample/report.md), [sample/findings.json](sample/findings.json)

## 탐지 룰

| 룰 | 조건 | ATT&CK | 심각도 |
|---|---|---|---|
| SSH-01 무차별 대입 | 동일 IP 5분 내 실패 10회 이상 (계정 5개 미만) | T1110.001 | High |
| SSH-02 패스워드 스프레이 | 동일 IP 10분 내 서로 다른 계정 5개 이상 | T1110.003 | High |
| SSH-03 실패 후 성공 | 실패 5회 이상 후 같은 IP에서 로그인 성공 | T1078 | Critical |
| WEB-01 스캔 | 동일 IP 2분 내 403/404 15회 이상 또는 민감 경로 5종 이상 | T1595.003 | Medium |
| WEB-02 공격 페이로드 | SQLi, Path Traversal, XSS 문자열 (CVE로 분류된 요청 제외) | T1190 | High/Medium |
| WEB-03 로그인 대입 | 동일 IP 5분 내 POST /login 401 10회 이상 | T1110.001 | High |
| WEB-04 대입 후 성공 | WEB-03 IP의 로그인 성공 및 이후 접근 경로 | T1078 | Critical |
| WEB-05 공개 CVE 공격 | 아래 CVE 8종의 요청 패턴 | T1190 | 2xx/3xx 응답 시 High, 아니면 Low |

임계치는 `analyze.py`의 `RULES`, CVE 패턴은 `CVES`에서 바꿀 수 있습니다.

### WEB-05 대상 CVE

| CVE | 대상 | 탐지 패턴 |
|---|---|---|
| CVE-2021-44228 | Log4Shell (Log4j) | `${jndi:` |
| CVE-2021-41773 | Apache HTTP Server 2.4.49 | `/cgi-bin/.%2e/` 등 |
| CVE-2023-34362 | MOVEit Transfer | `moveitisapi.dll`, `human2.aspx` |
| CVE-2021-34473 | Exchange ProxyShell | `autodiscover.json?@` |
| CVE-2019-19781 | Citrix ADC | `/vpn/../vpns/` |
| CVE-2022-1388 | F5 BIG-IP | `/mgmt/tm/util/bash` |
| CVE-2022-26134 | Confluence | 경로 안의 `${...Runtime...}` |
| CVE-2022-22965 | Spring4Shell | `class.module.classLoader` |

## 결과

- auth.log 152건, access.log 2,516건, 출발지 IP 73개
- 탐지 17건 (Critical 2, High 6, Medium 3, Low 6), 공격 IP 9개
- CVE 8종 중 확인 필요 2종: Apache 경로 조작 요청에 200 응답, Log4Shell 요청 2건 (응답코드로 판단 불가)

## 수정 내역

- 로그인 실패(401)가 스캔 룰에도 잡혀서 스캔 룰은 403/404만 세도록 변경
- 여러 계정을 시도한 IP가 SSH-01, SSH-02에 중복 탐지되어 계정 5개 이상이면 SSH-02로만 분류
- CVE로 분류된 요청은 WEB-02(일반 페이로드)에서 제외해 중복 방지

## TODO

- Sigma 룰 변환 후 Splunk, Elastic에서 테스트
