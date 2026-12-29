# aegis 적용 가이드

aegis 는 API 서버에 붙이는 **자동화 공격·봇 탐지/차단 라이브러리**입니다.
이 문서만 보고 서비스에 적용할 수 있도록 썼습니다. 처음이라면 [2. 빠른 시작](#2-빠른-시작)부터 따라 하세요.
이미 쓰고 있고 버전을 올린다면 [CHANGELOG.md](CHANGELOG.md) 에서 지금 버전 다음부터 올릴 버전까지의 **업그레이드할 때** 항목을 먼저 확인하세요.

- 의존성: `kr.co.hectofinancial.common:aegis:1.4.1`
- 패키지: `kr.co.hectofinancial.common.detection`
- 설정 접두어: `aegis.*` (yml 최상위 키는 `aegis:`). 로거(`aegis.alert`)·메트릭(`aegis.*`)·요청 attribute(`aegis.encryptedCi`) 이름도 `aegis` 로 시작합니다.
- 요구 사항: **Java 21 이상**, **Spring Boot 3.5.x**, 서블릿 Spring MVC, Oracle 12c 이상, Lettuce Redis ([1.5 호환 버전](#15-호환-버전))

| 모듈 | 내용 |
|---|---|
| `aegis` | 라이브러리 본체 (Spring Boot 자동 구성) |
| `demo-app` | 실서비스와 같은 구조(WAR, Redis 연결 3개, 외부 인증 필터)로 aegis 를 붙인 예제 |

## 목차

1. [aegis 란](#1-aegis-란)
   - [1.1 왜 필요한가](#11-왜-필요한가)
   - [1.2 무엇을 탐지하나](#12-무엇을-탐지하나)
   - [1.3 어떻게 대응하나 (단계)](#13-어떻게-대응하나-단계)
   - [1.4 요청 흐름](#14-요청-흐름)
   - [1.5 호환 버전](#15-호환-버전)
2. [빠른 시작](#2-빠른-시작)
3. [설치](#3-설치)
   - [3.1 의존성](#31-의존성)
   - [3.2 테이블 생성 (DDL)](#32-테이블-생성-ddl)
   - [3.3 yml 설정 (전체 예시)](#33-yml-설정-전체-예시)
   - [3.4 Redis 연결](#34-redis-연결)
   - [3.5 기동 로그로 확인하기](#35-기동-로그로-확인하기)
   - [3.6 JEUS(WAR) 배포 시 확인](#36-jeuswar-배포-시-확인)
4. [설정 레퍼런스](#4-설정-레퍼런스)
   - [4.1 전체](#41-전체)
     - [`hmac-secret` 정하기](#hmac-secret-정하기)
   - [4.2 `aegis.redis.*`](#42-aegisredis)
   - [4.3 `aegis.jdbc.*`](#43-aegisjdbc)
   - [4.4 `aegis.identity.*`](#44-aegisidentity)
     - [채널마다 디바이스 헤더가 다를 때 (앱·웹뷰)](#채널마다-디바이스-헤더가-다를-때-앱웹뷰)
     - [신뢰 프록시(`trusted-proxies`) 정하기](#신뢰-프록시trusted-proxies-정하기)
   - [4.5 `aegis.escalation.*`](#45-aegisescalation)
   - [4.6 `aegis.exclusions.*`](#46-aegisexclusions)
   - [4.7 `aegis.rules.*` (룰 초기값)](#47-aegisrules-룰-초기값)
   - [4.8 `aegis.evidence.*`](#48-aegisevidence)
   - [4.9 `aegis.schedule.*`](#49-aegisschedule)
   - [4.10 `aegis.web.*`](#410-aegisweb)
   - [4.11 `aegis.admin.*`](#411-aegisadmin)
     - [`api-key` 정하기](#api-key-정하기)
   - [4.12 `aegis.alert.*`](#412-aegisalert)
5. [인증 연동](#5-인증-연동)
   - [5.1 방법 A — `EncryptedCiResolver` 빈 (권장)](#51-방법-a--encryptedciresolver-빈-권장)
   - [5.2 방법 B — 요청 attribute](#52-방법-b--요청-attribute)
   - [5.3 방법 C — 컨트롤러 안에서 직접 판정 (manual)](#53-방법-c--컨트롤러-안에서-직접-판정-manual)
     - [거절 응답 — 전용 예외로 aegis 형식 그대로 (권장)](#거절-응답--전용-예외로-aegis-형식-그대로-권장)
   - [5.4 `ClientIdentityResolver` 를 직접 구현할 때](#54-clientidentityresolver-를-직접-구현할-때)
6. [알림 연동](#6-알림-연동)
   - [6.1 동작 방식](#61-동작-방식)
   - [6.2 예시 — RestClient 로 사내 알림 API 호출](#62-예시--restclient-로-사내-알림-api-호출)
   - [6.3 대상 원문 표시 (`SubjectLabeler`)](#63-대상-원문-표시-subjectlabeler)
7. [운영](#7-운영)
   - [7.1 MONITOR → ENFORCE 전환](#71-monitor--enforce-전환)
   - [7.2 운영 API](#72-운영-api)
     - [룰 변경 본문](#룰-변경-본문)
     - [운영 API 실패 응답](#운영-api-실패-응답)
   - [7.3 비상 스위치](#73-비상-스위치)
   - [7.4 증적·보관·메트릭](#74-증적보관메트릭)
   - [7.5 Redis 메모리](#75-redis-메모리)
   - [7.6 DEVICE 제한 보류 (`defer-device-throttle`)](#76-device-제한-보류-defer-device-throttle)
   - [7.7 `Retry-After` 주의](#77-retry-after-주의)
8. [장애 시 동작](#8-장애-시-동작)
   - [8.1 Redis](#81-redis)
   - [8.2 DB (Oracle)](#82-db-oracle)
   - [8.3 테이블이 없을 때 (aegis 비활성)](#83-테이블이-없을-때-aegis-비활성)
   - [8.4 알림 구현 장애](#84-알림-구현-장애)
9. [문제 해결](#9-문제-해결)
   - [9.1 기동 실패 메시지](#91-기동-실패-메시지)
   - [9.2 기동·운영 로그 메시지](#92-기동운영-로그-메시지)
   - [9.3 자주 묻는 증상](#93-자주-묻는-증상)
10. [로컬 데모 실행](#10-로컬-데모-실행)
    - [10.1 공격 시나리오](#101-공격-시나리오)
    - [10.2 테스트 (라이브러리 개발자용)](#102-테스트-라이브러리-개발자용)
    - [10.3 Windows 한글 사용자 경로 문제 (라이브러리 개발자용)](#103-windows-한글-사용자-경로-문제-라이브러리-개발자용)
11. [라이브러리 배포](#11-라이브러리-배포)

---

## 1. aegis 란

### 1.1 왜 필요한가

금융권 보안 점검의 두 요건을 서비스마다 같은 방식으로 충족하기 위한 공통 모듈입니다.

1. 대량 조회·반복 호출 같은 자동화 공격을 탐지하고 차단한다.
2. 봇/AI 에이전트의 자동화·고속 요청을 탐지·대응하고, **그 이력(증적)을 남긴다.**

aegis 는 탐지 기준(룰)·탐지 이력·차단 이력·운영자 작업 기록을 모두 Oracle 테이블에 남깁니다.

### 1.2 무엇을 탐지하나

요청마다 세 가지 주체(차원)를 셉니다.

| 차원 | 기준 값 | 저장 형태 |
|---|---|---|
| USER | 암호화 CI (인증된 요청만) | HMAC-SHA256 해시 |
| DEVICE | 디바이스 ID 헤더 (`aegis.identity.device-id-header`) | HMAC-SHA256 해시 |
| IP | 클라이언트 IP (`trusted-proxies` 로 `X-Forwarded-For` 해석) | IP 문자열 |

원문 CI·디바이스 ID 와 `Authorization`/`Cookie` 값은 Redis·로그·DB·폴백 파일 어디에도 남지 않습니다.

| 룰 | 이름 | 차원 | 기본 조건 |
|---|---|---|---|
| R01 | 순간 고속 호출 | USER, DEVICE | 1초에 10회 초과 |
| R02 | 지속 반복 호출 | USER, DEVICE | 1분에 300회 초과 |
| R03 | IP 과다 호출 | IP | 1분에 600회 초과 |
| R04 | 대량 조회 | USER | 지정한 조회 경로를 하루 2,000회 초과 (**경로를 지정해야 동작**) |
| R05 | 순차 ID 열거 | USER, DEVICE | 지정 경로의 ID 를 10분에 서로 다른 값 100개 초과, 또는 ±1 연속 20회 (**경로를 지정해야 동작**) |
| R06 | 기계적 호출 간격 | USER, DEVICE | 최근 20개 호출 간격의 변동계수 < 0.1 이고 평균 간격 < 2초 |
| R07 | 비정상 클라이언트 | DEVICE, USER (IP 만 있으면 요청 단위) | 필수 헤더 누락, 또는 봇 User-Agent(`curl`, `python-requests`, `HeadlessChrome`, `Selenium` 등) |

룰은 모두 처음에 **MONITOR**(기록만, 차단 없음)입니다. 운영하면서 룰별로 **ENFORCE**(실제 제한)로 바꿉니다([7.1](#71-monitor--enforce-전환)).

### 1.3 어떻게 대응하나 (단계)

ENFORCE 룰 위반이 쌓이면 주체별로 단계가 올라갑니다.

| 단계 | 진입 조건 (기본값) | 응답 |
|---|---|---|
| WARN | 위반 1회 | 통과 + 이력 기록 |
| THROTTLE | 위반 2~3회 | **위반한 요청만** 429 `RATE_LIMITED` |
| TEMP_BLOCK | 위반 4회 이상 | 10분간 모든 요청 429 `TEMPORARILY_BLOCKED` |
| LONG_BLOCK | 24시간 안에 TEMP_BLOCK 3회 | 24시간 모든 요청 403 `BLOCKED` |
| MANUAL_BLOCK | 운영자 수동 차단 | 모든 요청 403 `BLOCKED` |

- "위반 1회"는 한 룰의 한 윈도우에서 **임계치를 처음 넘은 순간 1회**입니다. 같은 윈도우에서 계속 넘는 요청은 횟수를 더 올리지 않습니다.
- 위반 횟수는 첫 위반 때 만든 카운터에 쌓이고, 카운터는 그때부터 `violation-window-seconds`(기본 1시간) 뒤 사라집니다.
- **ENFORCE 룰 위반만 단계를 올립니다.** MONITOR 룰 위반은 별도 그림자 카운터에 쌓이고, "ENFORCE 였다면 받았을 조치"가 증적의 `WOULD_BE_ACTION` 에 남습니다.
- 차원별 자동 상승 상한: USER 는 LONG_BLOCK, IP 는 TEMP_BLOCK(통신사 NAT 보호), DEVICE 는 THROTTLE(디바이스 ID 는 위조 가능). 수동 차단은 모든 차원에 됩니다.
- R07 위반이 IP 만 있는 요청(디바이스 헤더·CI 없음)에서 나면 IP 단계를 올리지 않고 **그 요청만** 거절합니다(ENFORCE 일 때 403). 이 경우 증적은 서버마다 (IP, 사유) 조합당 윈도우에 1건만 남깁니다. 기존 인증이 401/403 으로 먼저 응답해 인터셉터까지 오지 않은 요청도 이 증적은 남깁니다(응답은 이미 나갔으므로 기록만).
- 응답 본문: `{"code": "RATE_LIMITED" | "TEMPORARILY_BLOCKED" | "BLOCKED", "message": "...", "retryAfterSeconds": n}`. 429 에는 `Retry-After` 헤더가 붙습니다.

### 1.4 요청 흐름

```
요청
 → [PreAuthDetectionFilter]  서블릿 필터, 가장 앞 (aegis.web.filter-order)
      제외 경로·IP 확인 → IP·DEVICE 판정 (Redis 쓰기 노드 전부에 Lua 병렬 실행, 엄격한 쪽 채택)
      차단이면 여기서 응답
 → [서비스의 기존 인증]  토큰 검증. 여기서 401 로 끝나도 IP·DEVICE 카운트는 이미 반영됨
 → [PostAuthDetectionInterceptor]  MVC 인터셉터 (aegis.web.interceptor-order)
      EncryptedCiResolver 로 암호화 CI 를 얻어 USER 판정 (R01·R02·R04·R05·R06·R07)
      차단이면 여기서 응답
 → 컨트롤러
      (aegis.web.user-check=manual 이면 USER 판정은 인터셉터가 아니라 여기서:
       토큰 검증 직후 AegisUserCheck.check(ci) → 결과로 서비스가 직접 거절, 5.3)

증적 이벤트 → 메모리 큐 → 별도 스레드가 Oracle 배치 INSERT (실패하면 폴백 파일)
```

- Redis 는 서비스 공통 모듈의 **실 IP 쓰기 연결**만 씁니다. VIP 연결은 쓰지 않습니다. 실 IP Redis 끼리 동기화되지 않아도 되도록, 모든 판정을 모든 쓰기 노드에서 원자적으로 실행하고 더 엄격한 결과를 따릅니다. 증적은 룰 창마다 1건만 남도록, 첫 쓰기 노드(`write-connection-factories` 첫 항목)가 정한 첫 위반을 따릅니다. 그 노드가 실패했거나 이미 차단 중이라 세지 않은 요청이면 다음 노드를 따릅니다.
- 탐지 경로의 어떤 예외도 요청을 실패시키지 않습니다(fail-open).
- `aegis.web.defer-device-throttle`(기본 `true`)는 DEVICE 만의 THROTTLE 거절을 인증 후 단계까지 미룹니다. 자세한 장단점은 [7.6](#76-device-제한-보류-defer-device-throttle).

### 1.5 호환 버전

| 항목 | 최소 버전 | 테스트한 버전 |
|---|---|---|
| Java (빌드·실행 모두) | **21** | 21 |
| Spring Boot | **3.5.0** (3.5.x 지원) | 3.5.16 |
| Spring Framework | 6.2 (Spring Boot 3.5.x 에 포함) | 6.2.19 |
| Spring Data Redis | 3.5 (Spring Boot 3.5.x 에 포함) | 3.5.13 |
| Lettuce | 6.6 (Spring Boot 3.5.x 에 포함) | 6.6.0 |

Spring Framework 아래 항목은 Spring Boot 가 정해 주므로 따로 맞출 필요가 없습니다. 자동 테스트는 "테스트한 버전" 조합으로만 돌립니다. 같은 3.5.x 라도 다른 버전을 쓰면 적용 후 기동 로그([3.5](#35-기동-로그로-확인하기))와 탐지 동작을 한 번 확인하세요.

그 밖의 버전:

| 버전 | 사용 | 이유 |
|---|---|---|
| Java 17 이하 | 불가 | Java 21 바이트코드라 `UnsupportedClassVersionError` 가 납니다. Gradle 은 그 전에 의존성을 받는 단계에서 거절합니다 |
| Spring Boot 4.x | 불가 | aegis 가 쓰는 자동 구성 클래스의 패키지가 4.0 에서 바뀌었습니다 |
| Spring Boot 3.2 ~ 3.4 | 지원하지 않음 | 테스트하지 않았습니다 |
| Spring Boot 3.0, 3.1 | 불가 | 운영 API 가 Spring Framework 6.1(Spring Boot 3.2)에서 추가된 클래스를 씁니다 |
| Spring Boot 2.x | 불가 | `javax.servlet` 기반입니다. aegis 는 `jakarta.servlet` 을 씁니다 |

- WAR 를 올리는 서버(JEUS 등)도 Java 21 이상에서 돌고 `jakarta.servlet` 을 지원해야 합니다.
- Spring WebFlux 로만 만든 서비스는 지원하지 않습니다. 탐지가 서블릿 필터와 MVC 인터셉터에서 동작하기 때문입니다.
- 서비스의 Spring Boot 가 aegis 를 빌드한 버전보다 낮을 때 의존성 버전이 어떻게 정해지는지는 [3.1](#31-의존성) 에 있습니다.

---

## 2. 빠른 시작

다섯 단계입니다. 각 단계의 자세한 설명은 링크를 따라가세요.

1. **의존성 추가** — `kr.co.hectofinancial.common:aegis:1.4.1` ([3.1](#31-의존성))
2. **테이블 생성·권한 부여** — DDL 템플릿을 테이블 접두어로 치환해 DBA 에게 적용을 요청하고, 소유 스키마가 접속 계정과 다르면 접속 계정에 GRANT ([3.2](#32-테이블-생성-ddl))
3. **yml 설정** — Redis 쓰기 연결 빈 이름, 테이블 접두어, HMAC 비밀키, 헤더, 신뢰 프록시, 운영 API 키 ([3.3](#33-yml-설정-전체-예시))
4. **인증 연동** — `EncryptedCiResolver` 빈 1개, 또는 기존 인증 코드에서 요청 attribute 1줄 ([5](#5-인증-연동))
5. **기동 로그 확인 후 MONITOR 로 운영** — WARN/ERROR 가 없는지 확인하고, 이벤트를 보며 룰을 ENFORCE 로 전환 ([3.5](#35-기동-로그로-확인하기), [7.1](#71-monitor--enforce-전환))

체크리스트:

- [ ] 서비스 JVM 이 Java 21 이상이다 (JEUS 포함)
- [ ] 테이블 5개(`<접두어>EVENT`, `BLOCK`, `RULE`, `RULE_HIST`, `ADMIN_AUDIT`)가 있다
- [ ] 시퀀스 3개(`<접두어>BL_SQ`, `RH_SQ`, `AA_SQ`, 또는 `aegis.jdbc.id.tables.*.sequence` 로 지정한 이름)가 있다
- [ ] 테이블 소유자가 접속 계정과 다르면, 접속 계정이 5개 테이블 모두에 `SELECT, INSERT, UPDATE, DELETE`, 시퀀스 3개에 `SELECT` 권한을 받았다
- [ ] `aegis.redis.write-connection-factories` 에 **실 IP** 연결 팩토리 빈 이름 2개를 적었다 (VIP 아님)
- [ ] `aegis.hmac-secret`, `aegis.admin.api-key` 를 환경변수로 주입했다
- [ ] 기동 로그에 `aegis 비활성`, `Redis 노드 미설정` 이 없다

---

## 3. 설치

### 3.1 의존성

Gradle:

```groovy
repositories {
    mavenCentral()
    maven { url = '<사내 Nexus 저장소 URL>' }   // aegis 를 올린 releases 저장소 또는 public 그룹
}

dependencies {
    implementation 'kr.co.hectofinancial.common:aegis:1.4.1'
}
```

Maven:

```xml
<repositories>
  <repository>
    <id>internal</id>
    <url>사내 Nexus 저장소 URL</url>
  </repository>
</repositories>

<dependencies>
  <dependency>
    <groupId>kr.co.hectofinancial.common</groupId>
    <artifactId>aegis</artifactId>
    <version>1.4.1</version>
  </dependency>
</dependencies>
```

알아 둘 점:

- aegis 는 스타터를 끌어오지 않습니다. 의존성은 `spring-boot-autoconfigure`, `spring-webmvc`, `spring-jdbc`, `spring-data-redis`, `lettuce-core`, `micrometer-core`, `jackson-databind`, `slf4j-api`, 그리고 런타임 전용 `jackson-datatype-jsr310` 뿐입니다. 서블릿 API 는 `compileOnly` 입니다.
- 웹 서버, Actuator, JDBC 드라이버(`ojdbc11` 등)는 **서비스가** 가져옵니다.
- 배포된 POM 에는 aegis 를 빌드한 **Spring Boot 3.5.16 기준 구체 버전**이 들어 있습니다(BOM 섹션 없음). 서비스 쪽에서 실제로 쓰이는 버전은 빌드 방식에 따라 다릅니다.
  - Maven(`spring-boot-starter-parent` 또는 BOM import)과 Gradle `io.spring.dependency-management` 플러그인: 서비스의 Spring Boot BOM 버전이 이깁니다.
  - Gradle 네이티브 `platform(...)` 만 쓰는 경우: Gradle 은 더 높은 버전을 고르므로, 서비스가 3.5.16 보다 낮은 3.5.x 이면 Spring·Lettuce·Jackson 등이 aegis 의 버전으로 **올라갑니다**. 원치 않으면 서비스 Boot 를 3.5.16 이상으로 올리거나 `enforcedPlatform(...)` 을 씁니다.
- Actuator 가 없어도 동작합니다. 이때 메트릭은 내부 레지스트리에 쌓입니다.

### 3.2 테이블 생성 (DDL)

DDL 은 **템플릿**입니다. 레포의 `aegis/src/main/resources/detection/schema-oracle.sql` 또는 jar 안의 `detection/schema-oracle.sql` 입니다.

- 테이블 5개, 키용 **unique index** 5개(`<접두어>EV_PK`, `BL_PK`, `RU_PK`, `RH_PK`, `AA_PK`), **시퀀스** 3개(`<접두어>BL_SQ`, `RH_SQ`, `AA_SQ`)를 만듭니다. PK 제약은 쓰지 않습니다. 모든 컬럼에 한글 논리명 코멘트가 붙습니다.
- `BLOCK_ID`, `HIST_ID`, `AUDIT_ID` 는 `VARCHAR2(40)` 이고, aegis 가 시퀀스 번호로 `aegis.jdbc.id` 형식(접두어 + 날짜 + 0 채운 번호)의 값을 만들어 넣습니다([4.3](#43-aegisjdbc)). 시퀀스의 캐시는 기관 표준대로 바꿔도 됩니다(`CYCLE` 은 아래 주의).
- 기관 표준의 시퀀스 이름이 따로 있으면 그 이름으로 만들고 `aegis.jdbc.id.tables.<테이블>.sequence` 에 적습니다.

| 자리표시자 | 바꿀 값 | 대응 설정 |
|---|---|---|
| `${PREFIX}` | 테이블 접두어 (예: `TB_DTC_`) | `aegis.jdbc.table-prefix` (기본 `DTC_`) |
| `${SCHEMA}` | 소유 스키마 + `.` (예: `OWNER_NAME.`), 안 쓰면 빈 문자열 | `aegis.jdbc.schema` |

1. 템플릿을 꺼냅니다(jar 에서 꺼낼 때):

   ```bash
   jar xf aegis-1.4.1.jar detection/schema-oracle.sql
   ```

2. 치환합니다. 아래는 접두어 `TB_DTC_`, 스키마 없음입니다.

   PowerShell:

   ```powershell
   $ddl = [IO.File]::ReadAllText("$PWD\schema-oracle.sql") -replace '\$\{SCHEMA\}', '' -replace '\$\{PREFIX\}', 'TB_DTC_'
   [IO.File]::WriteAllText("$PWD\aegis-schema.sql", $ddl)
   ```

   sh:

   ```bash
   sed -e 's/${SCHEMA}//g' -e 's/${PREFIX}/TB_DTC_/g' schema-oracle.sql > aegis-schema.sql
   ```

   스키마를 쓰면 `''` 대신 `'OWNER_NAME.'`(PowerShell), `s/${SCHEMA}/OWNER_NAME./g`(sh) 로 바꿉니다.

3. DBA 에게 `aegis-schema.sql` 적용을 요청합니다. 직접 적용한다면:

   ```bash
   export NLS_LANG=KOREAN_KOREA.AL32UTF8   # PowerShell: $env:NLS_LANG = 'KOREAN_KOREA.AL32UTF8'
   sqlplus <계정>@//dbhost:1521/SERVICE @aegis-schema.sql
   ```

   파일은 UTF-8 이고 컬럼 코멘트가 한글입니다. `NLS_LANG` 이 다르면 코멘트가 깨져 저장됩니다(동작에는 영향 없음).

4. **테이블 소유자(스키마)가 서비스의 접속 계정과 다르면** 접속 계정에 권한을 줍니다. 5개 테이블 모두에 `SELECT, INSERT, UPDATE, DELETE` 가 필요합니다. 아래는 소유자 `OWNER_NAME`, 접두어 `TB_DTC_`, 접속 계정 `APP_USER` 의 예입니다(소유자 또는 DBA 가 실행).

   ```sql
   GRANT SELECT, INSERT, UPDATE, DELETE ON OWNER_NAME.TB_DTC_EVENT TO APP_USER;
   GRANT SELECT, INSERT, UPDATE, DELETE ON OWNER_NAME.TB_DTC_BLOCK TO APP_USER;
   GRANT SELECT, INSERT, UPDATE, DELETE ON OWNER_NAME.TB_DTC_RULE TO APP_USER;
   GRANT SELECT, INSERT, UPDATE, DELETE ON OWNER_NAME.TB_DTC_RULE_HIST TO APP_USER;
   GRANT SELECT, INSERT, UPDATE, DELETE ON OWNER_NAME.TB_DTC_ADMIN_AUDIT TO APP_USER;
   GRANT SELECT ON OWNER_NAME.TB_DTC_BL_SQ TO APP_USER;
   GRANT SELECT ON OWNER_NAME.TB_DTC_RH_SQ TO APP_USER;
   GRANT SELECT ON OWNER_NAME.TB_DTC_AA_SQ TO APP_USER;
   ```

   - 같은 문장이 템플릿 끝에 주석으로 들어 있습니다(`${SCHEMA}${PREFIX}` 치환 후 `<APP_ACCOUNT>` 를 바꾸고 주석 해제).
   - `aegis.jdbc.schema: OWNER_NAME` 을 지정하면 aegis 가 `OWNER_NAME.TB_DTC_EVENT` 처럼 스키마를 붙여 부르므로 **synonym 은 필요 없습니다.** `schema` 를 지정하지 않으려면 접속 계정에 같은 이름의 synonym 이 있어야 합니다.
   - `SELECT` 권한이 없으면 Oracle 이 테이블이 없을 때와 같은 ORA-00942 를 돌려주므로, aegis 는 "테이블 없음"으로 판단해 **스스로 꺼집니다**([8.3](#83-테이블이-없을-때-aegis-비활성)).
   - `INSERT/UPDATE/DELETE` 권한이 없으면 증적이 조용히 폴백 파일로만 쌓이고, 룰 시드·차단 해제·보관 기간 정리가 실패합니다.
   - 시퀀스가 없거나 시퀀스 `SELECT` 권한이 없으면 차단 이력·룰 변경 이력·운영 API 감사 행을 쓸 때 `cannot read sequence <이름> ...` 오류가 납니다. 기동 때 테이블 확인은 시퀀스를 보지 않으므로 기동은 성공합니다. 운영 API 의 수동 차단·룰 변경은 500 `INTERNAL_ERROR` 로 실패하고, 감사 행은 남지 않으며(ERROR 로그와 알림), 자동 차단의 이력 행은 폴백 파일로 갑니다(차단 자체는 Redis 에서 동작하고, 시퀀스를 만든 뒤 `POST /evidence/reimport` 로 재적재).

규칙:

- 접두어·스키마는 `[A-Za-z][A-Za-z0-9_$#]*` 이어야 합니다.
- 접두어는 최대 19자입니다(가장 긴 `<접두어>ADMIN_AUDIT` 가 Oracle 12.1 한도 30바이트 이내). 스키마는 최대 30자입니다.
- 어기면 기동이 실패합니다([9.1](#91-기동-실패-메시지)).
- 시퀀스 번호는 INSERT 가 롤백돼도 돌아오지 않으므로 키에 빈 번호가 생깁니다(정상). `CYCLE` 시퀀스는 날짜가 없는 형식이거나 하루 안에 한 바퀴를 돌면 키가 겹쳐 ORA-00001 이 나므로 쓰지 마세요.
- TIMESTAMP 컬럼에는 **UTC** 시각이 들어갑니다. 화면·리포트에서 KST 로 바꾸세요.
- 테스트는 H2(Oracle 모드)로만 했습니다. 운영 투입 전 실제 Oracle 에서 "기동 → 이벤트 발생 → `<접두어>EVENT` 확인"과 운영 API 조회를 한 번씩 확인하세요.

테이블이 없으면 서비스는 정상 기동하지만 **aegis 는 꺼집니다**([8.3](#83-테이블이-없을-때-aegis-비활성)).

**이전 템플릿(1.1.0 까지)으로 만든 테이블**은 `BLOCK_ID`, `HIST_ID`, `AUDIT_ID` 가 NUMBER 라 그대로 쓸 수 없습니다. 기동 때 이를 찾아 aegis 를 끄고 ERROR `... column BLOCK_ID is NUMBER, not VARCHAR2 ...` 를 남깁니다. 테이블(5개)을 지우고 현재 템플릿으로 테이블·인덱스·시퀀스를 다시 만드세요(이력 이전 SQL 은 제공하지 않음).

**EVENT 인덱스가 3개(`EV_IX1`~`EV_IX3`)인 테이블**은 그대로 써도 동작합니다. 현재 템플릿처럼 2개로 줄이려면 아래를 실행합니다(접두어 `TB_DTC_` 예). 컬럼 코멘트만 추가하려면 치환한 파일의 `COMMENT ON COLUMN` 줄만 실행하면 됩니다.

```sql
DROP INDEX TB_DTC_EV_IX1;
CREATE INDEX TB_DTC_EV_IX1 ON TB_DTC_EVENT (OCCURRED_AT, RULE_ID);
DROP INDEX TB_DTC_EV_IX3;
```

### 3.3 yml 설정 (전체 예시)

서비스 공통 모듈이 `redisConnectionFactory`(VIP), `redisConnectionFactory1`·`redisConnectionFactory2`(실 IP) 를 이미 만든다고 가정합니다.

```yaml
spring:
  application:
    name: payment-api          # Redis 키 접두어가 aegis:payment-api: 가 됩니다

aegis:
  # CI·디바이스 ID 해시 키. 파일에 쓰지 말고 환경변수/비밀 저장소로 주입합니다.
  # 값이 없으면 "aegis.hmac-secret must be set" 으로 기동 실패합니다.
  hmac-secret: ${AEGIS_HMAC_SECRET:}
  server-id: ${AEGIS_SERVER_ID:}       # 서버마다 다르게 (예: jeus1, jeus2). 비우면 호스트명

  redis:
    # 실 IP 쓰기 연결 팩토리의 "빈 이름". VIP(redisConnectionFactory)는 적지 않습니다.
    write-connection-factories: [redisConnectionFactory1, redisConnectionFactory2]

  jdbc:
    table-prefix: TB_DTC_                  # DDL 치환에 쓴 값과 같아야 합니다
    schema: OWNER_NAME                     # 선택. 테이블 소유자가 접속 계정과 다를 때 (접속 계정에 GRANT 필요, 3.2)
    data-source: dataSource                # 선택. DataSource 가 여러 개이고 @Primary 가 없을 때만

  identity:
    trusted-proxies: [10.10.1.11, 10.10.1.12, 10.20.5.0/24]   # WebtoB·L4 주소만 (4.4 참고). 비우면 전 고객이 프록시 IP 로 보입니다
    device-id-header: X-Device-Id          # 해시로만 저장. 채널마다 다르면 쉼표로 여러 개 (4.4 참고)
    required-headers: [X-App-Version, X-Device-Os, X-Device-Id]   # 하나라도 없으면 R07 위반
    evidence-headers: [X-App-Version, X-Device-Os, X-Os-Version]  # 값이 증적에 남는 헤더

  admin:
    api-key: ${AEGIS_ADMIN_API_KEY:}   # 32자 이상 랜덤. 비면 운영 API 가 전부 401
    allowed-ips: [10.20.30.0/24]           # 운영자 PC/관리망. 비우면 IP 제한 없음(키만으로 보호)

  evidence:
    fallback-file: /app/logs/detection/detection-evidence.log     # 절대 경로 권장

  rules:                                   # 룰 테이블에 행이 없을 때만 쓰이는 초기값
    R04:
      params:
        pathPatterns: ["/api/accounts", "/api/accounts/*", "/api/transactions"]
    R05:
      params:
        pathPatterns: ["/api/accounts/{id}"]
        idVariable: id
    R07:
      params:
        headerExemptPaths: ["/web/**"]     # 웹뷰처럼 앱 헤더가 없는 경로

management:
  health:
    redis:
      enabled: false    # 쓰기 노드 1대 장애로 /actuator/health 가 DOWN 이 되어 L4 가 서버를 빼는 것을 막음
```

같은 서비스의 서버들은 같은 WAR·같은 `spring.application.name` 이므로 Redis 키가 일치합니다.

### 3.4 Redis 연결

aegis 는 Redis 연결을 새로 만들지 않습니다. 이름으로 지정한 기존 `LettuceConnectionFactory` 빈을 그대로 씁니다(노드 이름 = 빈 이름).

- **실 IP 쓰기 연결만** 지정합니다. VIP 연결, `RedisTemplate`, `cacheManager` 는 쓰지 않습니다.
- 지정한 빈은 `LettuceConnectionFactory` 여야 합니다. 이름이 틀리거나, 없거나, 중복이면 기동이 실패합니다.
- 설정이 없거나 빈 목록이면 탐지가 꺼지고 WARN 을 남깁니다(서비스는 정상 기동).
- 1대만 지정하면 WARN 을 남깁니다(이중 쓰기가 아님).
- 권장: 쓰기 연결의 Lettuce `ClientOptions.disconnectedBehavior` 를 `REJECT_COMMANDS` 로. 그래야 노드가 죽었을 때 명령이 버퍼에 쌓이지 않고 바로 실패해, 노드당 타임아웃(`aegis.redis.node-timeout-ms`, 기본 50ms)과 fail-open 이 의도대로 동작합니다. 아니면 기동 시 빈마다 WARN 을 남깁니다. 공유 연결의 옵션을 바꾸는 일이므로 공통 모듈 담당자와 협의하세요.
- 서비스가 `DetectionRedisNodes` 빈을 직접 정의하면 그 빈이 이기고, `write-connection-factories` 는 무시됩니다(INFO 로그).
- Spring Boot Redis 자동 구성: `RedisConnectionFactory` 가 3개이고 `@Primary` 가 없으면 `RedisReactiveAutoConfiguration`·`RedisRepositoriesAutoConfiguration` 이 기동을 실패시킵니다. 공통 모듈이 이미 처리했는지 확인하세요. 데모는 두 자동 구성을 제외합니다(`DemoApplication`).

데모의 `demo-app/src/main/java/kr/co/hectofinancial/demo/config/RedisNodesConfig.java` 가 이 구성을 그대로 재현합니다.

### 3.5 기동 로그로 확인하기

기동 후 아래 로그를 확인하세요. 문구는 코드 그대로입니다.

정상이면 보이지 **않아야** 하는 로그:

| 수준 | 메시지 | 뜻 |
|---|---|---|
| WARN | `Redis 노드 미설정으로 탐지 비활성: aegis.redis.write-connection-factories 를 지정하거나 DetectionRedisNodes 빈을 정의하세요` | 탐지가 꺼져 있음 |
| ERROR | `aegis 비활성: 탐지용 테이블/컬럼이 없음 (...). 탐지·증적·스케줄 작업이 모두 꺼졌고 서비스는 그대로 동작함. 테이블을 만든 뒤 재기동하면 활성화됨` | 테이블·컬럼 없음 |
| WARN | `연결 팩토리 '<빈 이름>' 의 Lettuce ClientOptions.disconnectedBehavior 가 REJECT_COMMANDS 가 아니어서 노드 장애 시 명령이 버퍼에 쌓일 수 있음` | 권장 옵션 아님 |
| WARN | `탐지 쓰기 노드가 1대뿐이라 이중 쓰기 아님: <빈 이름> (노드 장애 시 해당 구간은 탐지 불가)` | 노드 1대 |
| WARN | `aegis.admin.enabled=true but aegis.admin.api-key is not set: every request to /internal/detection is refused with 401 ADMIN_KEY_NOT_CONFIGURED` | 운영 API 키 없음 |
| WARN | `aegis.admin.api-key is shorter than 32 characters; use a long random key` | 키가 짧음 |
| ERROR | `aegis.admin.allowed-ips is invalid (...); admin API refuses all clients until fixed` | 허용 IP 오타 |
| WARN | `aegis 테이블 확인 불가, 탐지는 활성 유지(fail-open)하고 60000 ms 후 다시 확인: ...` | 기동 때 DB 에 못 붙음 |
| WARN | `증적 DB 미설정: DataSource 빈이 없어 증적은 로그로만 남음(차단 이력·룰 테이블·운영 API·보관 정리 없음). DataSource 를 등록하세요(여러 개면 aegis.jdbc.data-source 로 지정)` | DataSource 가 없어 증적이 DB 에 남지 않음(탐지·차단은 동작) |
| WARN | `증적 DB 미설정: DataSource 빈 [<이름>] 이 DetectionJdbcAutoConfiguration 보다 늦게 등록되어 쓰지 못함, 증적은 로그로만 남음. 그 빈을 등록하는 자동 구성에 before = DetectionJdbcAutoConfiguration.class 를 지정하거나 일반 @Configuration 에서 등록하세요` | DataSource 가 aegis 보다 늦게 등록됨 |
| WARN | `증적 DB 미사용: DetectionJdbcAutoConfiguration 이 제외되어 증적은 로그로만 남음(차단 이력·룰 테이블·운영 API·보관 정리 없음). DB 에 남기려면 spring.autoconfigure.exclude 또는 @SpringBootApplication(exclude) 에서 DetectionJdbcAutoConfiguration 을 빼세요` | 서비스가 `DetectionJdbcAutoConfiguration` 을 자동 구성에서 제외함 |

상황에 따라 보이는 INFO:

| 메시지 | 뜻 |
|---|---|
| `aegis.identity.required-headers is empty: R07 checks the User-Agent only` | 필수 헤더 미설정. R07 은 User-Agent 만 검사 (`require-device-id: true` 면 `... User-Agent and the device-id header only`) |
| `호스트 DetectionRedisNodes 사용` / `호스트 DetectionRedisNodes 사용, aegis.redis.write-connection-factories 설정은 무시` | 서비스가 `DetectionRedisNodes` 빈을 직접 정의함 |
| `aegis 테이블 확인 완료: 필요한 테이블·컬럼이 모두 있음 (재확인 중단)` | 기동 때 못 한 테이블 확인이 나중에 성공 |

### 3.6 JEUS(WAR) 배포 시 확인

- JEUS 의 JVM 이 **Java 21 이상**이어야 합니다.
- 서버마다 `aegis.server-id` 를 다르게 지정합니다(증적·폴백 파일명에 쓰임). JEUS 에서는 JVM `-D` 옵션이나 서버 환경변수로 줍니다.
- DataSource 가 JNDI 이면 `spring.datasource.jndi-name` 을 씁니다.
- Oracle `oracle.jdbc.ReadTimeout` 과 커넥션 풀 대기 시간을 꼭 설정하세요. 기동 때 DB 에 못 붙으면 테이블 확인·룰 초기값 넣기·룰 읽기가 차례로 연결을 기다려 **풀의 연결 대기 시간의 약 3배**만큼 기동이 늦어집니다(Hikari 기본 30초면 약 90초 → 예: `spring.datasource.hikari.connection-timeout: 5000` 이면 약 15초).
- 탐지 필터는 `REQUEST` 디스패치에만 걸립니다. `ERROR` 디스패치로 다시 들어와도 중복 카운트하지 않습니다.
- `X-Forwarded-For` 에 포트가 붙은 값(`1.2.3.4:5678`)은 IP 로 인정하지 않습니다. 프록시가 IP 만 넣게 설정하세요.
- 데모의 `.\gradlew.bat :demo-app:war` 결과 `demo-app/build/libs/demo-app-1.4.1-plain.war` 가 JEUS 배포 형태의 예입니다(내장 톰캣·H2·임베디드 Redis 제외).

---

## 4. 설정 레퍼런스

모든 키는 IDE 자동완성(설정 메타데이터)에 설명과 함께 나옵니다. "기동 실패"는 값이 있는데 잘못된 경우에만 납니다.

### 4.1 전체

| 키 | 기본값 | 설명 |
|---|---|---|
| `aegis.enabled` | `true` | `false` 면 필터·인터셉터·스케줄 작업·운영 API 가 모두 등록되지 않음 (재기동 필요) |
| `aegis.force-monitor` | `false` | 모든 룰을 MONITOR 로 강제. 새 제한·차단만 막고 **이미 걸린 차단은 풀지 않음** |
| `aegis.server-id` | (빈 값 = 호스트명) | 증적의 서버 ID, 폴백 파일 이름에 쓰임 |
| `aegis.hmac-secret` | (없음) | CI·디바이스 ID HMAC 키. 탐지가 켜져 있으면 필수(없으면 기동 실패). 바꾸면 기존 이력과 해시가 이어지지 않음 |

#### `hmac-secret` 정하기

CI·디바이스 ID 를 `HMAC-SHA256(키, 값)` 으로 바꿔 Redis 키·증적·차단 이력에 씁니다. 값은 문자열 그대로(UTF-8 바이트) 키가 됩니다. 길이 검사는 없지만 **32바이트 이상 랜덤 값**을 쓰세요.

- 만들기 — PowerShell:

  ```powershell
  $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
  ```

  Linux: `openssl rand -base64 32`. 나온 44자 문자열을 그대로 넣습니다(Base64 를 풀지 않음).
- **한 서비스의 모든 서버(JEUS 1·2호기)는 같은 값**이어야 합니다. 다르면 같은 고객이 서버마다 다른 해시가 되어 카운트가 갈라지고, 차단이 다른 서버에서 안 맞습니다.
- 운영·개발은 다른 값을 씁니다. 서비스끼리 같은 값을 쓰면 서비스를 넘나들며 같은 고객의 해시를 대조할 수 있고, 다르게 쓰면 서로 대조할 수 없습니다. 필요에 맞게 정합니다.
- 한 번 정하면 바꾸지 않습니다. 바꾸면 진행 중인 차단(`DTC_BLOCK`)·제외 목록(`aegis.exclusions.subject-hashes`)·이력의 해시가 새 해시와 맞지 않습니다.
- 파일·레포에 쓰지 않습니다. 환경변수 `AEGIS_HMAC_SECRET` 이나 사내 비밀 저장소로 주입합니다. JVM `-D` 옵션은 프로세스 목록(`ps`)에 보이므로 환경변수를 권장합니다.

### 4.2 `aegis.redis.*`

| 키 | 기본값 | 설명 |
|---|---|---|
| `aegis.redis.write-connection-factories` | `[]` | 실 IP 쓰기 `LettuceConnectionFactory` 빈 이름 목록. 비면 탐지 꺼짐(WARN). 없는 이름·Lettuce 아님·중복·빈 문자열이면 기동 실패 |
| `aegis.redis.key-prefix` | (없음 = `aegis:<spring.application.name>:`) | Redis 키 접두어(구분자 포함). 앱 이름의 `[A-Za-z0-9._-]` 밖 문자는 `_` 로 바뀜. 앱 이름이 없으면 `aegis:` |
| `aegis.redis.node-timeout-ms` | `50` | 노드당 판정 타임아웃(ms). 넘으면 그 노드는 건너뜀 |

### 4.3 `aegis.jdbc.*`

| 키 | 기본값 | 설명 |
|---|---|---|
| `aegis.jdbc.table-prefix` | `DTC_` | 테이블 접두어. `[A-Za-z][A-Za-z0-9_$#]*`, 최대 19자 (위반 시 기동 실패) |
| `aegis.jdbc.schema` | (빈 값) | 테이블 소유 스키마. 빈 값이면 접속 계정 기본 스키마. 최대 30자. 소유자가 접속 계정과 다르면 접속 계정에 5개 테이블의 `SELECT, INSERT, UPDATE, DELETE` 권한 필요([3.2](#32-테이블-생성-ddl)) |
| `aegis.jdbc.data-source` | (빈 값) | 사용할 `DataSource` 빈 이름. 빈 값이면 유일한 것 또는 `@Primary`. 여러 개인데 `@Primary` 가 없으면 기동 실패. 지정한 이름의 빈이 없거나 aegis 자동 구성보다 늦게 등록되면 기동 실패 |
| `aegis.jdbc.schema-recheck-ms` | `60000` | 기동 때 테이블 확인을 못 했을 때(DB 접속 실패 등) 다시 확인하는 주기(ms). 1 미만이면 기동 실패 |
| `aegis.jdbc.id.prefix` | (빈 값) | BLOCK·RULE_HIST·ADMIN_AUDIT 키 앞의 고정 문자열. `[A-Za-z0-9_-]`, 최대 20자 |
| `aegis.jdbc.id.date-format` | (빈 값) | 접두어 뒤 날짜. `yyyy yy MM dd HH mm ss` 의 조합(예: `yyyyMMdd`), 앱 시계의 한국 시간. 빈 값이면 날짜 없음 |
| `aegis.jdbc.id.digits` | `10` | 시퀀스 번호 자리수(1~18), 왼쪽 0 채움. 번호가 자리수를 넘으면 그 INSERT 가 실패(잘라서 키가 겹치는 일은 없음) |
| `aegis.jdbc.id.tables.<block\|rule-hist\|admin-audit>.prefix` / `.date-format` / `.digits` | (공통값) | 테이블별 덮어쓰기. 적지 않은 항목은 위 공통값 |
| `aegis.jdbc.id.tables.<block\|rule-hist\|admin-audit>.sequence` | `<접두어>BL_SQ` / `RH_SQ` / `AA_SQ` | 그 테이블이 쓸 시퀀스 이름(스키마 없이). 스키마는 `aegis.jdbc.schema` 를 따름 |

키 형식 예(접두어 + 날짜 + 번호, 전체 40자 이하, 위반 시 기동 실패):

```yaml
aegis:
  jdbc:
    id:
      prefix: ABC              # 공통: ABC0000000123
      tables:
        block:       { prefix: BLK }                          # BLK0000000123
        admin-audit: { prefix: AUD, date-format: yyyyMMdd }   # AUD202612140000000042
        rule-hist:   { sequence: SQ_TB_DTC_RULE_HIST }        # 기관 표준 시퀀스 이름
```

- 앱에 이미 공통 채번기가 있으면 `DetectionIdGenerator` 빈(`String next(IdTable table)`, 테이블마다 유일, `[A-Za-z0-9_-]` 1~40자)을 등록하세요. 그러면 `aegis.jdbc.id` 는 쓰지 않습니다. 이 형식을 벗어난 값(`.`·`:`·공백·한글 등, 운영 API 의 해제 경로로 부를 수 없음)이나 채번기가 던진 예외는 그 INSERT 를 실패시킵니다(운영 API 는 500, 상세는 로그에만).
- 운영 API 의 `blockId` 는 문자열입니다.

- aegis 자동 구성은 기본 순서의 자동 구성(Spring Boot, 보통의 공통 모듈) **뒤에** 처리됩니다. 그래서 공통 모듈의 자동 구성이 등록한 `DataSource` 도 클래스 이름과 관계없이 찾습니다.
- `DataSource` 가 없으면 탐지·차단은 그대로 동작하지만 증적은 로그(INFO `detection event (no evidence DB) ...`)로만 남고, 차단 이력·룰 테이블·운영 API·보관 정리가 없습니다. 기동 때 WARN `증적 DB 미설정: ...` 이 나옵니다. `DetectionJdbcAutoConfiguration` 을 자동 구성에서 제외했다면 대신 WARN `증적 DB 미사용: ...` 이 나오고, 이때 `aegis.jdbc.data-source` 를 지정했으면 기동이 실패합니다.
- 서비스의 **자동 구성**이 aegis 빈 유무로 조건을 거는 경우(`@ConditionalOnBean(DetectionDatabase.class)` 등) 반드시 `@AutoConfiguration(after = <그 빈을 만드는 aegis 자동 구성>.class)` 를 지정하세요(예: `DetectionDatabase` 는 `DetectionJdbcAutoConfiguration`). aegis 자동 구성은 모두 늦게 처리되므로, 순서를 지정하지 않으면 aegis 가 빈을 등록하기 전에 조건이 평가되어 항상 거짓이 됩니다. 일반 `@Configuration` 은 자동 구성보다 먼저 처리되므로 이런 조건에 쓰지 마세요.

### 4.4 `aegis.identity.*`

| 키 | 기본값 | 설명 |
|---|---|---|
| `aegis.identity.encrypted-ci-attribute` | `aegis.encryptedCi` | 기본 `EncryptedCiResolver` 가 암호화 CI 를 읽는 요청 attribute 이름 |
| `aegis.identity.device-id-header` | `X-Device-Id` | DEVICE 차원 기준 헤더. 여러 개면 쉼표로(적은 순서대로 보고 값이 있는 첫 헤더 사용). 값은 해시로만 저장. 모두 없으면 DEVICE 차원을 건너뜀. 비우면 기동 실패 |
| `aegis.identity.require-device-id` | `false` | `true` 면 `device-id-header` 가 하나도 없는 요청을 R07 위반으로 봄(사유 `MISSING_HEADER:<헤더1>\|<헤더2>`). 채널마다 디바이스 헤더가 달라 `required-headers` 에 넣을 수 없을 때 사용 |
| `aegis.identity.required-headers` | `[]` | R07 필수 헤더. 하나라도 없거나 비면 위반(사유 `MISSING_HEADER:<이름>`). 값은 저장하지 않음. 비면 R07 은 User-Agent 만 검사(INFO) |
| `aegis.identity.evidence-headers` | `[]` | 값을 증적 `CLIENT_HEADERS`(JSON)에 남길 헤더. 값은 제어 문자·줄 구분 문자(U+2028 등)·서식 문자(방향 제어·폭 없는 문자 등) 제거, 64바이트로 자름. JSON 전체 1000바이트 초과 시 뒤 항목부터 버리고 `"_truncated":"true"` 추가. `Authorization`·`Cookie`·`Set-Cookie`·`Proxy-Authorization`·`device-id-header` 와 예약어 `_truncated` 는 넣을 수 없음(기동 실패) |
| `aegis.identity.trusted-proxies` | `[]` | 신뢰 프록시 IP 또는 CIDR. 이 대역에서 온 요청만 `X-Forwarded-For` 를 오른쪽부터 읽어 신뢰 프록시가 아닌 첫 IP 를 클라이언트 IP 로 씀. 비면 소켓 주소 사용 |

헤더 이름은 HTTP 토큰 문자만 됩니다(공백 불가). 틀리면 기동 실패합니다.

#### 채널마다 디바이스 헤더가 다를 때 (앱·웹뷰)

앱과 웹뷰가 서로 다른 헤더로 디바이스 ID 를 보내면 둘 다 적고, `required-headers` 대신 `require-device-id` 로 디바이스 헤더를 필수로 합니다.

```yaml
aegis:
  identity:
    device-id-header: HF-App-Device-Id, X-Web-Device-Id   # 앞에서부터 보고 값이 있는 첫 헤더 사용
    require-device-id: true                               # 둘 다 없으면 R07 위반
    required-headers: []                                  # 두 채널이 공통으로 보내는 헤더만 (없으면 비움)
```

- **`require-device-id` 를 꼭 켜세요.** 디바이스 헤더가 없는 요청은 DEVICE 판정을 건너뜁니다. 필수 검사가 없으면 공격자가 디바이스 헤더만 빼고 보내 DEVICE 한도와 R07 을 모두 피합니다(IP·고객 한도만 남음).
- 디바이스 헤더를 `required-headers` 에 넣으면 그 헤더를 보내지 않는 다른 채널 요청이 전부 R07 에 걸립니다. 여러 헤더를 쓸 때는 넣지 마세요.
- 앱과 웹뷰가 같은 기기에서 서로 다른 ID 를 보내면 aegis 는 다른 디바이스로 셉니다. 같은 기기를 하나로 묶으려면 두 채널이 같은 ID 를 보내야 합니다.
- 요청에 두 헤더가 다 있으면 앞에 적은 헤더를 씁니다.
- 적은 디바이스 헤더는 모두 `evidence-headers` 에 넣을 수 없습니다(원문이 저장되므로 기동 실패).

#### 신뢰 프록시(`trusted-proxies`) 정하기

고객과 JEUS 사이에서 요청을 넘겨주는 장비의 주소를 적습니다. L4·로드밸런서(SNAT 를 쓰면 SNAT 주소), WebtoB, WAF·리버스 프록시입니다. 가장 확실한 방법은 JEUS 가 보는 접속 주소(`request.getRemoteAddr()` 또는 JEUS 접근 로그의 클라이언트 IP)를 확인해 그 주소를 넣는 것입니다.

```yaml
aegis:
  identity:
    trusted-proxies:
      - 10.10.1.11        # WebtoB 1호기 (IP 하나 = /32)
      - 10.10.1.12        # WebtoB 2호기
      - 10.20.5.0/24      # L4 SNAT 대역
```

- 한 줄로 `[10.10.1.11, 10.10.1.12, 10.20.5.0/24]`, JVM 옵션으로 `-Daegis.identity.trusted-proxies=10.10.1.11,10.10.1.12,10.20.5.0/24` 도 됩니다.
- IPv6 도 됩니다. IPv4 대역은 IPv6 주소와 맞지 않습니다(`10.0.0.0/8` 은 `::ffff:10.1.2.3` 과 다름).
- 형식이 틀리면 `Invalid trusted proxy CIDR: ...` 로 기동 실패합니다.

판정 방법:

1. 직접 접속한 주소가 목록에 없으면 `X-Forwarded-For` 를 무시하고 그 주소를 씁니다.
2. 목록에 있으면 `X-Forwarded-For` 를 **오른쪽부터** 읽어, 목록에 없는 첫 IP 를 고객 IP 로 씁니다. 예: WebtoB(10.10.1.11)가 `X-Forwarded-For: 203.0.113.7, 10.20.5.3` 을 보내면 `10.20.5.3`(L4)은 건너뛰고 `203.0.113.7` 이 고객 IP 입니다.

주의:

- 비워 두면 모든 고객이 WebtoB·L4 IP 하나로 보여 R03(IP 단위) 같은 룰에 전체가 함께 걸립니다.
- 너무 넓게 잡지 않습니다(`10.0.0.0/8`, `0.0.0.0/0` 등). 그 안의 누구든 `X-Forwarded-For` 를 위조해 다른 IP 로 위장할 수 있습니다. 실제 프록시 장비만 넣습니다.
- aegis 는 `X-Forwarded-For` 만 읽습니다(`X-Real-IP`, `Proxy-Client-IP` 등은 보지 않음). WebtoB·L4 가 `X-Forwarded-For` 에 포트 없이 IP 만 덧붙이게 설정합니다.
- 서비스나 JEUS 가 이미 접속 주소를 고객 IP 로 바꿔 준다면(Spring `ForwardedHeaderFilter`, `server.forward-headers-strategy` 등) 비워 둡니다. 이때 aegis 가 받는 접속 주소가 이미 고객 IP 입니다.
- 설정 후 탐지 로그나 `DTC_EVENT` 의 IP 가 실제 고객 IP 로 나오는지 확인합니다.

### 4.5 `aegis.escalation.*`

| 키 | 기본값 | 설명 |
|---|---|---|
| `aegis.escalation.throttle-at` | `2` | ENFORCE 위반 누적이 이 값 이상이면 THROTTLE |
| `aegis.escalation.temp-block-at` | `4` | ENFORCE 위반 누적이 이 값 이상이면 TEMP_BLOCK |
| `aegis.escalation.violation-window-seconds` | `3600` | 위반 카운터 유지 시간(초). 첫 위반 때 시작 |
| `aegis.escalation.temp-block-seconds` | `600` | TEMP_BLOCK 유지 시간(초) |
| `aegis.escalation.long-block-after-temps` | `3` | TEMP_BLOCK 이 이 횟수 이상이면 LONG_BLOCK (USER 만) |
| `aegis.escalation.temp-count-window-seconds` | `86400` | TEMP_BLOCK 횟수 카운터 유지 시간(초) |
| `aegis.escalation.long-block-seconds` | `86400` | LONG_BLOCK 유지 시간(초) |

### 4.6 `aegis.exclusions.*`

| 키 | 기본값 | 설명 |
|---|---|---|
| `aegis.exclusions.paths` | `[/actuator/**, /error]` | 탐지 제외 경로. **Spring `PathPattern`** 문법(`**` 는 패턴 끝에만). 목록을 지정하면 기본값을 대체하므로 필요하면 기본값도 함께 적음 |
| `aegis.exclusions.ips` | `[]` | 탐지 제외 IP(표기 무관, 정규화 비교) 또는 CIDR. 형식 오류면 기동 실패 |
| `aegis.exclusions.subject-hashes` | `[]` | 탐지 제외 주체 해시(CI/디바이스 HMAC) |

운영 API 경로(`aegis.admin.base-path`)는 자동으로 제외됩니다.

브라우저나 웹뷰로 여는 화면이 있는 서비스라면 정적 파일을 제외하세요. 브라우저가 스스로 요청하는 `/favicon.ico` 에는 앱 헤더가 없어서 R07(필수 헤더 누락)에 계속 걸리고, 화면 하나를 열 때 함께 받는 CSS·JS·이미지도 R01 횟수에 들어갑니다.

```yaml
aegis:
  exclusions:
    paths:
      - /actuator/**        # 기본값. 목록을 지정하면 기본값이 사라지므로 함께 적습니다
      - /error              # 기본값
      - /favicon.ico
      - /css/**             # 서비스의 정적 파일 경로에 맞게
      - /js/**
```

- 제외한 경로는 어떤 룰로도 세지 않고, 이미 차단된 대상의 요청도 통과합니다. 업무 API 경로는 넣지 마세요.
- 앱 헤더가 없는 웹뷰 화면처럼 **필수 헤더 검사만** 빼려면 제외 경로 대신 R07 의 `headerExemptPaths` 를 씁니다([4.7](#47-aegisrules-룰-초기값)).

### 4.7 `aegis.rules.*` (룰 초기값)

`aegis.rules` (키 형식 `aegis.rules.<R01~R07>.<항목>`, 기본값은 아래 표) 는 **룰 테이블에 그 룰의 행이 없을 때만** 넣는 초기값입니다. 행이 생긴 뒤에는 DB(운영 API)가 원본이고 yml 을 바꿔도 반영되지 않습니다. 일부 항목만 적으면 나머지는 기본값을 씁니다(파라미터 목록을 빈 목록으로 적어도 기본값 유지. 운영 API 는 반대로 빈 목록이 "비움"입니다, [7.2](#72-운영-api)).

| 항목 | 설명 |
|---|---|
| `enabled` | 사용 여부 (기본 `true`) |
| `mode` | `MONITOR` / `ENFORCE` (기본 `MONITOR`) |
| `threshold` | 임계치. **룰마다 의미가 다름** (아래 표) |
| `window-seconds` | 윈도우(초). **룰마다 의미가 다름** (아래 표) |
| `params.pathPatterns` | 대상 경로 (`PathPattern`). R04·R05 는 비어 있으면 동작하지 않음 |
| `params.idVariable` | R05: 경로 변수 이름 |
| `params.seqThreshold` | R05: ±1 연속 증감 횟수 임계 |
| `params.samples` | R06: 간격 표본 수 (2 이상) |
| `params.cvThreshold` | R06: 변동계수 임계 (0 초과) |
| `params.maxMeanMs` | R06: 평균 간격 상한(ms) |
| `params.userAgentPatterns` | R07: 차단 User-Agent (대소문자 무시, 포함 여부) |
| `params.headerExemptPaths` | R07: 필수 헤더 검사 제외 경로 (User-Agent 검사는 계속함) |

룰별 기본값과 의미:

| 룰 | threshold (기본) | window-seconds (기본) | 판정 |
|---|---|---|---|
| R01 | 요청 수 (10) | 고정 윈도우 (1) | 윈도우 안 요청 수 > threshold |
| R02 | 요청 수 (300) | 고정 윈도우 (60) | 위와 같음 |
| R03 | 요청 수 (600) | 고정 윈도우 (60) | 위와 같음 (IP) |
| R04 | 요청 수 (2000) | 고정 윈도우 (86400) | `pathPatterns` 에 맞는 요청 수 > threshold (USER) |
| R05 | **서로 다른 ID 수** (100) | 고정 윈도우 (600) | 서로 다른 ID 수 > threshold, 또는 ±1 연속 ≥ `seqThreshold`(20) |
| R06 | 쓰지 않음 (0) | **첫 위반 표식 유지 시간** (60) | 최근 `samples`(20)개 간격의 변동계수 < `cvThreshold`(0.1) 이고 평균 < `maxMeanMs`(2000) |
| R07 | 쓰지 않음 (0) | **첫 위반 표식 유지 시간** (60) | 필수 헤더 누락 또는 `userAgentPatterns` 일치 |

- `threshold` 0 이 "해당 없음"인 것은 R06·R07 뿐입니다. 요청 수 룰(R01~R04)에 0 을 주면 **모든 요청이 위반**입니다.
- 고정 윈도우는 epoch 기준입니다. R04 의 하루는 UTC 기준이라 **한국 시간 09:00 에 초기화**됩니다.
- R07 기본 `userAgentPatterns`: `curl`, `python-requests`, `python-urllib`, `Go-http-client`, `Java-http-client`, `Apache-HttpClient`, `HeadlessChrome`, `Selenium`, `Playwright`, `Puppeteer`, `PhantomJS`, `wget`, `Scrapy`.

### 4.8 `aegis.evidence.*`

| 키 | 기본값 | 설명 |
|---|---|---|
| `aegis.evidence.queue-capacity` | `10000` | 증적 메모리 큐 크기. 가득 차면 폴백 파일로 |
| `aegis.evidence.batch-size` | `500` | 배치 INSERT 크기 |
| `aegis.evidence.flush-interval-ms` | `1000` | 큐를 DB 로 비우는 주기(ms) |
| `aegis.evidence.fallback-file` | (빈 값 = `logs/detection-evidence-<serverId>.log`) | 폴백 파일(JSON Lines). 기본값은 JVM 작업 디렉터리 기준 상대 경로이므로 운영에서는 절대 경로 권장 |
| `aegis.evidence.query-timeout-seconds` | `10` | 증적 SQL 쿼리 타임아웃(초) |
| `aegis.evidence.retention-days` | `365` | 증적 보관 일수. 1 미만이면 기동 실패 |
| `aegis.evidence.reimport-ms` | `300000` | 각 서버가 자기 폴백 파일을 DB 로 재적재하는 주기(ms). 0 이하면 자동 재적재 끔 |
| `aegis.evidence.block-queue-capacity` | `1000` | 자동 차단 이력(SYSTEM 행)을 쓰는 전용 큐 크기 |

### 4.9 `aegis.schedule.*`

| 키 | 기본값 | 설명 |
|---|---|---|
| `aegis.schedule.rule-refresh-ms` | `30000` | DB 룰을 다시 읽는 주기(ms). 룰 변경이 모든 서버에 반영되는 시간 |
| `aegis.schedule.block-sync-ms` | `60000` | DB 의 유효 차단을 모든 Redis 노드에 다시 쓰는 주기(ms) |
| `aegis.schedule.purge-cron` | `0 30 3 * * *` | 보관 기간이 지난 증적 삭제(Spring cron 6필드, JVM 기본 시간대). Redis 락으로 한 서버만 실행 |

스케줄은 aegis 전용 스레드로 돌며 `@EnableScheduling` 을 쓰지 않습니다. 서비스의 스케줄러에 영향이 없습니다.

### 4.10 `aegis.web.*`

| 키 | 기본값 | 설명 |
|---|---|---|
| `aegis.web.filter-order` | `Ordered.HIGHEST_PRECEDENCE + 10` (-2147483638) | 탐지 필터 순서. 인증 필터보다 앞이어야 함. 운영 API 접근 필터는 이 값 -1 |
| `aegis.web.interceptor-order` | `Ordered.LOWEST_PRECEDENCE - 100` (2147483547) | 탐지 인터셉터 순서. attribute 방식이면 CI 를 넣는 서비스 인터셉터보다 뒤여야 함 |
| `aegis.web.defer-device-throttle` | `true` | DEVICE 만의 THROTTLE 거절을 인증 후 단계까지 미룸 ([7.6](#76-device-제한-보류-defer-device-throttle)) |
| `aegis.web.user-check` | `interceptor` | 고객(USER) 판정 위치. `interceptor`: 인증 뒤 인터셉터가 판정(방법 A·B). `manual`: 컨트롤러 안에서 `AegisUserCheck.check(ci)` 로 판정 ([5.3](#53-방법-c--컨트롤러-안에서-직접-판정-manual), 1.1.0) |

### 4.11 `aegis.admin.*`

| 키 | 기본값 | 설명 |
|---|---|---|
| `aegis.admin.enabled` | `true` | 운영 API 사용 여부. DataSource 가 있어야 등록됨 |
| `aegis.admin.base-path` | `/internal/detection` | 운영 API 경로. `/` 로 시작, `/` 로 끝나지 않음, `/` 자체·`//` 불가 (위반 시 기동 실패) |
| `aegis.admin.api-key` | (없음) | `X-Admin-Api-Key` 헤더 값. 허용 IP 검사가 먼저라 목록 밖 주소는 키와 무관하게 403. 없으면 허용 IP 를 통과한 모든 요청 401 `ADMIN_KEY_NOT_CONFIGURED`. 32자 미만이면 WARN |
| `aegis.admin.allowed-ips` | `[]` | 허용 IP/CIDR. **비면 모든 IP 허용(키만으로 보호)**. 잘못된 항목이 **하나라도** 있으면 ERROR 로그 후 **모든 요청 거절** |

#### `api-key` 정하기

운영 API 를 부를 때 `X-Admin-Api-Key` 헤더로 보내는 공유 비밀입니다. 설정값과 헤더값을 바이트 그대로(앞뒤 공백 포함) 비교하며, 32자보다 짧으면 WARN 을 남깁니다. **32바이트 랜덤 값을 hex 64자**로 쓰기를 권합니다(헤더·셸·환경변수 어디서도 특수문자 문제가 없음).

- 만들기 — PowerShell:

  ```powershell
  $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { $_.ToString('x2') })
  ```

  Linux: `openssl rand -hex 32`.
- `hmac-secret` 과 **다른 값**을 씁니다. 서비스마다, 운영·개발마다 다르게 둡니다.
- 한 서비스의 모든 서버(JEUS 1·2호기)는 같은 값이어야 합니다. 다르면 어느 서버로 가느냐에 따라 401 이 납니다.
- 환경변수 `AEGIS_ADMIN_API_KEY` 나 사내 비밀 저장소로 주입합니다. 값 끝에 공백·줄바꿈이 붙으면 키가 맞지 않습니다.
- `hmac-secret` 과 달리 언제든 바꿔도 데이터에 영향이 없습니다. 새 값으로 두 서버를 재기동하고, 운영 API 를 부르는 사람·도구에만 새 키를 알려 주면 됩니다(순차 재기동 중에는 한쪽만 새 키라 401 이 날 수 있음). 담당자가 바뀌거나 유출이 의심되면 바꿉니다.
- 키는 여러 운영자가 함께 쓰므로, 누가 했는지는 `X-Operator-Id` 와 `DTC_ADMIN_AUDIT` 로 남습니다. `allowed-ips` 로 운영자 PC·관리망만 열어 두는 것을 함께 권합니다.

### 4.12 `aegis.alert.*`

| 키 | 기본값 | 설명 |
|---|---|---|
| `aegis.alert.queue-capacity` | `1000` | 서비스 알림 구현 호출 대기열(실행 중 포함). 가득 차면 새 알림을 버리고 건수를 WARN 으로 남김 |
| `aegis.alert.shutdown-wait-ms` | `5000` | 종료 시 남은 알림을 처리하며 기다리는 최대 시간(ms) |

---

## 5. 인증 연동

aegis 는 토큰을 검증하지 않습니다. 서비스의 기존 인증이 검증한 **암호화 CI** 를 받아 USER 차원에 씁니다.

연동 지점은 **토큰 발급 시점이 아니라, 매 API 요청에서 기존 코드가 토큰을 검증하는 지점**입니다. 로그인 요청 자체에는 CI 가 없으므로 IP·DEVICE 차원만 판정되며, 이는 의도된 동작입니다.

세 방법 중 하나를 고릅니다.

| 방법 | 기존 인증 코드 수정 | 순서 조정 | 맞는 구조 |
|---|---|---|---|
| A. `EncryptedCiResolver` 빈 1개 | 없음 | 필요 없음 (Spring Security 기준) | 필터·Spring Security 가 인증 |
| B. 요청 attribute 1줄 | 1줄 추가 | attribute 를 인터셉터에서 넣는다면 필요 | 필터·인터셉터가 인증 |
| C. `AegisUserCheck.check(ci)` 호출 (1.1.0) | 토큰 검증 직후 3줄 추가 + `user-check: manual` | 필요 없음 | **컨트롤러 메서드 안에서** 인증 |

### 5.1 방법 A — `EncryptedCiResolver` 빈 (권장)

`EncryptedCiResolver` 는 MVC 인터셉터(인증이 끝난 뒤)에서만 호출됩니다. 인증 전 필터에서는 절대 호출되지 않습니다. 그래서 위조된 토큰으로 남의 CI 를 대서 남을 차단시킬 수 없습니다.

- 검증된 출처의 값만 돌려주세요.
- CI 가 없으면 `null` 을 돌려줍니다.
- 예외를 던지면 그 요청의 USER 차원만 건너뜁니다(fail-open, WARN 은 클래스 이름만).
- **빈은 정확히 1개만** 정의하세요. 2개면 어느 것을 쓸지 모호해 기동이 실패합니다.

예 1) Spring Security principal 에서 꺼내기 (`LoginUser` 는 서비스의 principal 클래스 예시):

```java
import kr.co.hectofinancial.common.detection.identity.EncryptedCiResolver;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

@Configuration
public class DetectionIntegrationConfig {

    @Bean
    EncryptedCiResolver encryptedCiResolver() {
        return request -> {
            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth == null || !auth.isAuthenticated() || auth instanceof AnonymousAuthenticationToken) {
                return null;
            }
            return auth.getPrincipal() instanceof LoginUser user ? user.getEncryptedCi() : null;
        };
    }
}
```

예 2) Spring Security 리소스 서버의 JWT claim 에서 꺼내기 (claim 이름 `eci` 는 예시):

```java
@Bean
EncryptedCiResolver encryptedCiResolver() {
    return request -> SecurityContextHolder.getContext().getAuthentication()
            instanceof JwtAuthenticationToken jwt ? jwt.getToken().getClaimAsString("eci") : null;
}
```

Spring Security 필터는 MVC 인터셉터보다 먼저 끝나므로 순서 조정이 필요 없습니다.

### 5.2 방법 B — 요청 attribute

기존 JWT 필터(또는 인증 인터셉터)가 **토큰 검증에 성공한 직후** 한 줄을 넣습니다. 이때는 빈을 만들지 않습니다(기본 구현이 attribute 를 읽음).

```java
public class JwtAuthFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        Claims claims = tokenVerifier.verify(req.getHeader("Authorization"));   // 기존 검증 코드
        // ... 기존 처리 ...
        req.setAttribute("aegis.encryptedCi", claims.get("eci", String.class)); // 추가하는 한 줄
        chain.doFilter(req, res);
    }
}
```

- attribute 이름은 `aegis.identity.encrypted-ci-attribute`(기본 `aegis.encryptedCi`)로 바꿀 수 있습니다.
- 값은 **문자열**이어야 합니다. 다른 타입이면 없는 것으로 봅니다.
- **서블릿 필터·Spring Security 필터**에서 넣으면 순서 조정이 필요 없습니다(필터는 인터셉터보다 먼저 실행).
- **`HandlerInterceptor`** 에서 넣으면 그 인터셉터가 aegis 인터셉터(`aegis.web.interceptor-order`, 기본 `Ordered.LOWEST_PRECEDENCE - 100`)보다 **먼저** 실행되어야 합니다. 늦으면 attribute 가 비어 USER 차원이 평가되지 않습니다. 서비스 인터셉터의 order 와 비교해 조정하세요.
- 데모의 `FakeAuthFilter`(헤더 `X-Test-Encrypted-Ci` → attribute)가 이 방식의 예입니다. 실서비스에는 넣지 마세요.

### 5.3 방법 C — 컨트롤러 안에서 직접 판정 (manual)

토큰 검증이 필터·인터셉터가 아니라 **핸들러 메서드 본문 안**에서 일어나는 구조(예: 공통 부모 컨트롤러의 `preHandler(...)` 를 각 메서드가 부름)에서는 방법 A·B 가 맞지 않습니다. 인터셉터는 컨트롤러보다 먼저 돌기 때문에 그 시점에는 아직 고객을 모릅니다. 이때는 고객 판정을 서비스가 직접 부릅니다.

1. 설정:

   ```yaml
   aegis:
     web:
       user-check: manual
   ```

2. 토큰을 검증해 고객 정보를 얻은 **바로 다음 줄**에서 부릅니다. 공통 메서드 한 곳에 넣으면 모든 API 에 적용됩니다.

   ```java
   @Autowired
   private AegisUserCheck aegisUserCheck;   // kr.co.hectofinancial.common.detection.web

   protected CustInfo preHandler(ReqDto req, HttpHeaders headers, boolean checkToken) {
       CustInfo custInfo = verifyToken(headers);                     // 기존 검증 코드
       AegisResult r = aegisUserCheck.check(custInfo.getEncryptedCi()); // 추가
       if (r.rejected()) {                                           // 추가
           throw new ServiceException(r.httpStatus(), r.code());     // 추가: 서비스의 예외·응답 형식 그대로
       }
       return custInfo;
   }
   ```

`AegisResult`:

| 메서드 | 값 |
|---|---|
| `rejected()` | 거절해야 하면 `true` |
| `httpStatus()` | 거절이면 429(`RATE_LIMITED`, `TEMPORARILY_BLOCKED`) 또는 403(`BLOCKED`), 아니면 200 |
| `code()` | `RATE_LIMITED` / `TEMPORARILY_BLOCKED` / `BLOCKED`, 허용이면 `null` |
| `message()` | aegis 가 자기 429/403 본문에 쓰는 한글 문구(그대로 써도 되고 서비스 문구를 써도 됨) |
| `retryAfterSeconds()` | 0 보다 크면 `Retry-After` 헤더로 줄 초 ([7.7](#77-retry-after-주의)) |

동작:

- aegis 는 응답을 쓰지 않고 결과만 돌려줍니다. 거절은 서비스의 전역 예외 처리·응답 형식으로 합니다.
- **요청당 한 번만 셉니다.** 같은 요청에서 두 번 불러도 두 번째는 다시 평가하지 않고 첫 결과를 돌려줍니다.
- CI 가 `null`·빈 값이면 아무것도 하지 않습니다(허용). 제외 경로·제외 IP·운영 API, aegis 비활성(테이블 없음), `aegis.enabled=false`, Redis 없음일 때도 허용입니다. `aegis.enabled=false` 여도 빈은 있으므로 주입이 실패하지 않습니다.
- 오류가 나면 고객 판정만 건너뜁니다(fail-open, WARN 은 예외 클래스 이름만).
- 현재 요청은 `RequestContextHolder` 로 찾습니다. 요청 스레드가 아닌 곳(비동기 작업 등)에서 부르면 허용을 돌려주고 WARN 을 남깁니다. 요청 객체가 있으면 `check(request, ci)` 를 써도 됩니다.
- `user-check: interceptor`(기본)에서는 `check()` 가 아무것도 하지 않습니다. 고객 판정은 인터셉터가 합니다.
- manual 에서 인터셉터는 인증 전 단계가 미뤄 둔 DEVICE 제한([7.6](#76-device-제한-보류-defer-device-throttle))과, 디바이스 헤더가 없는 요청의 IP 기준 R07 만 처리합니다.

주의(트레이드오프):

- **검증 직후, 메서드 첫 줄에서** 부르세요. `check()` 앞에 있는 코드는 차단된 고객에게도 실행됩니다. `@RequestBody` 파싱·검증(`@Valid`)은 메서드보다 먼저 일어나므로 판정 전에 실행됩니다.
- 토큰을 검사하지 않는 API(`checkToken=false` 등, `check()` 를 부르지 않는 API)는 고객 판정이 없습니다. IP·DEVICE 판정은 그대로 됩니다.
- manual 에서는 인터셉터가 컨트롤러보다 먼저 돌므로, 보류된 DEVICE 제한이 고객 판정보다 **먼저** 적용됩니다. 그 요청은 고객으로 세지지 않으므로, 디바이스 하나로 같은 계정을 두드리는 공격이 계정 임시·장기 차단까지 올라가는 효과([7.6](#76-device-제한-보류-defer-device-throttle))는 인터셉터 방식보다 약합니다. 고객 한도(R01·R02·R04)는 디바이스 제한에 걸리지 않은 요청으로 계속 셉니다.
- 디바이스 헤더가 없는 요청의 R07 은 인터셉터가 IP 기준으로 한 번, `check()` 가 고객 기준으로 한 번 셉니다(인터셉터 방식은 고객 기준만).
- 웹뷰처럼 인증 헤더가 다른 공통 클래스가 따로 있으면 그쪽 검증 지점에도 같은 3줄을 넣으세요.

#### 거절 응답 — 전용 예외로 aegis 형식 그대로 (권장)

IP·DEVICE 거절은 aegis 필터가 직접 `429/403` 과 `{"code": ..., "message": ..., "retryAfterSeconds": n}`([1.3](#13-어떻게-대응하나-단계)) 으로 응답합니다. 고객(USER) 거절도 같은 형식으로 내보내면 앱은 차단 응답을 한 가지 방식으로만 처리하면 됩니다. 서비스 공통 예외에 메시지만 실으면 `code`·상태 코드가 빠져서, 앱이 "잠시 후 재시도(`RATE_LIMITED`)"와 "차단(`TEMPORARILY_BLOCKED`·`BLOCKED`)"을 구분할 수 없습니다.

서비스에 예외 하나와 예외 처리기 하나를 추가합니다.

```java
public class AegisRejectedException extends RuntimeException {
    private final AegisResult result;

    public AegisRejectedException(AegisResult result) {
        // 스택 트레이스 생략: 공격 트래픽에서 대량으로 던져져도 비용이 작게
        super(result.code(), null, false, false);
        this.result = result;
    }

    public AegisResult result() { return result; }
}
```

```java
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)   // 서비스의 공통 예외 처리기(Exception.class 등)보다 먼저
public class AegisRejectedHandler {

    @ExceptionHandler(AegisRejectedException.class)
    public ResponseEntity<Map<String, Object>> handle(AegisRejectedException e) {
        AegisResult r = e.result();
        ResponseEntity.BodyBuilder b = ResponseEntity.status(r.httpStatus())
                .contentType(MediaType.APPLICATION_JSON);
        if (r.retryAfterSeconds() > 0) {
            b.header(HttpHeaders.RETRY_AFTER, String.valueOf(r.retryAfterSeconds()));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", r.code());
        body.put("message", r.message());
        body.put("retryAfterSeconds", r.retryAfterSeconds());
        return b.body(body);
    }
}
```

검증 지점에서는 이렇게 던집니다.

```java
AegisResult r = aegisUserCheck.check(custInfo.getEncryptedCi());
if (r.rejected()) {
    throw new AegisRejectedException(r);
}
```

- `@ControllerAdvice` 가 여러 개면 다른 처리기가 `RuntimeException`·`Exception` 으로 먼저 잡아 서비스 형식으로 바꿀 수 있습니다. 위처럼 우선순위를 가장 높게 두세요.
- 앱이 필터 거절 응답(429 + `code`)을 이미 처리하는지 앱 담당과 확인하세요. 서비스 공통 응답 형식만 읽는 앱이라면 필터 거절까지 포함해 앱 쪽 처리가 필요합니다.
- `Retry-After` 는 R04 로 제한되면 `86400` 입니다([7.7](#77-retry-after-주의)). 앱이 그대로 대기 시간으로 보여 주지 않게 하세요.
- 서비스 형식을 꼭 지켜야 하면 위 2번 예시처럼 서비스 예외를 쓰되, `r.httpStatus()` 와 `r.code()` 는 반드시 응답에 실으세요.

### 5.4 `ClientIdentityResolver` 를 직접 구현할 때

보통은 필요 없습니다. IP·헤더·CI 해석 전체를 바꾸려고 `ClientIdentityResolver` 빈을 정의한다면 **`resolvePreAuth` 도 반드시 재정의**하세요.

- 기본 `resolvePreAuth` 는 서비스의 `resolve` 를 **인증 전에** 호출하고 USER 해시만 버립니다.
- 위조 차단은 생기지 않지만, 서비스 코드(CI 조회 등)가 인증 전에 실행됩니다.
- 알림에 대상 원문을 붙이려면([6.3](#63-대상-원문-표시-subjectlabeler)) `rawSubject(request, dimension)` 도 재정의하세요. 기본은 `null`(라벨 없음)입니다.

---

## 6. 알림 연동

탐지·차단·장애가 생기면 사내 알림 API 를 부르는 등 서비스가 직접 알림을 구현할 수 있습니다. **구현이 없으면 로그만 남깁니다.**

### 6.1 동작 방식

- `DetectionAlertNotifier` 인터페이스의 메서드는 모두 빈 `default` 구현입니다. 필요한 것만 재정의합니다.
- aegis 는 서비스 구현과 별개로 `aegis.alert` 로거에 WARN 을 남깁니다(장애성 알림 `redisUnavailable`·`evidenceFallback`·`adminAuditFailed` 는 60초에 1회로 줄임). `detected` 는 DEBUG 입니다(증적 자체가 DB·폴백 파일에 남으므로). `detectionInactive` 는 테이블 확인이 직접 ERROR 로 남깁니다.
- **60초에 1회로 줄이는 것은 aegis 로그뿐입니다.** 서비스 구현은 매번 호출됩니다. 예를 들어 Redis 쓰기 노드가 모두 죽으면 판정이 실패할 때마다(요청마다 1~2번) `redisUnavailable` 이 옵니다. 메신저로 보낼 때는 [6.2](#62-예시--restclient-로-사내-알림-api-호출) 처럼 구현에서 횟수를 줄이세요.
- 서비스 구현이 하나도 없으면 알림 스레드를 만들지 않고 로그만 남깁니다.
- 기동 중(테이블 확인 등)에 난 알림은 컨텍스트 기동이 끝나 구현 빈이 모두 만들어질 때까지(최대 30초) 기다렸다가 호출합니다. 구현 빈이 알림 스레드에서 만들어지는 일은 없습니다.
- 서비스 구현 빈은 **요청 스레드가 아닌** `aegis-alert` 데몬 스레드 1개에서 **비동기로** 호출됩니다.
- 대기열(`aegis.alert.queue-capacity`, 기본 1000)이 가득 차면 새 알림은 버리고 건수를 WARN 으로 남깁니다.
- 구현이 던진 예외는 잡아서 WARN(알림 종류별 60초에 1회, 예외 클래스 이름만)으로 남깁니다. 탐지·차단에는 영향이 없습니다.
- 종료 시 남은 알림은 `aegis.alert.shutdown-wait-ms`(기본 5초)까지 처리하고 나머지는 버립니다. 구현 빈은 이 처리가 끝난 뒤에 소멸됩니다.
- 구현 빈을 여러 개 두면 모두 호출됩니다.

| 메서드 | 언제 |
|---|---|
| `detected(DetectionEvent event)` | 증적 이벤트가 기록될 때마다 (MONITOR 포함, 양이 많을 수 있음) |
| `detected(DetectionEvent event, String subjectLabel)` | 위와 같음, 대상 표시 문자열 포함([6.3](#63-대상-원문-표시-subjectlabeler)). 기본 구현은 위 메서드를 부름 |
| `blockStarted(Dimension, String subjectHash, Stage, RuleId cause)` | 시스템 차단(TEMP_BLOCK·LONG_BLOCK) 시작 |
| `blockStarted(Dimension, String subjectHash, Stage, RuleId cause, String subjectLabel)` | 위와 같음, 대상 표시 문자열 포함. 기본 구현은 위 메서드를 부름 |
| `manualBlockChanged(BlockRecord record, boolean released, String operator)` | 운영 API 로 수동 차단(`released=false`)·해제(`true`) |
| `ruleChanged(RuleId, String operator)` | 운영 API 로 룰 변경 |
| `ruleChanged(RuleDefinition before, RuleDefinition after, String operator, String reason)` | 위와 같음, 변경 전후 룰과 변경 사유 포함(1.4.0부터). 값을 바꾸지 않고 저장하면 전후가 같음. 기본 구현은 위 메서드를 부름 |
| `redisUnavailable(String detail)` | Redis **쓰기 노드가 전부** 판정에 실패해 탐지 없이 통과시킴. 일부 노드만 실패하면 오지 않음([8.1](#81-redis)) |
| `evidenceFallback(int count, String reason)` | 증적이 DB 대신 폴백 파일로 감. `reason`: `DB_ERROR`(DB 저장 실패), `QUEUE_FULL`(큐가 가득 참), `SYSTEM_BLOCK`(자동 차단 이력 저장 실패), `WRITER_STOPPED`·`WORKER_INTERRUPTED`(종료 중) |
| `adminAuditFailed(String detail)` | 운영자 작업 기록 실패 |
| `detectionInactive(String reason)` | 테이블·컬럼이 없어 aegis 비활성 |

알림에 CI·디바이스는 해시로만 들어 있고 원문 CI·디바이스 ID 는 없습니다(`detected` 의 `DetectionEvent` 에는 클라이언트 IP·User-Agent·경로 등 요청 정보도 들어 있음). 예외는 서비스가 `SubjectLabeler` 로 직접 만든 `subjectLabel` 뿐입니다([6.3](#63-대상-원문-표시-subjectlabeler)).

주의:

- 서비스 코드에서 `DetectionAlertNotifier` 를 **인터페이스 타입으로 주입하지 마세요.** aegis 의 합성 알림 빈도 같은 타입이라 주입이 모호해집니다.
- 빈 이름을 **`detectionAlertNotifier` 로 짓지 마세요.** aegis 의 빈 이름입니다.

### 6.2 예시 — RestClient 로 사내 알림 API 호출

```java
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import kr.co.hectofinancial.common.detection.block.BlockRecord;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.rule.RuleDefinition;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

@Component  // 빈 이름 alertApiNotifier (detectionAlertNotifier 는 쓰지 말 것)
public class AlertApiNotifier implements DetectionAlertNotifier {

    private static final long FAILURE_INTERVAL_NS = Duration.ofMinutes(1).toNanos();

    private final RestClient client;
    private final Map<String, Long> lastSent = new HashMap<>();   // 알림 스레드는 1개라 동기화가 필요 없음

    public AlertApiNotifier(@Value("${alert-api.url}") String baseUrl) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(2));   // 연결 타임아웃
        factory.setReadTimeout(Duration.ofSeconds(3));      // 읽기 타임아웃
        this.client = RestClient.builder().baseUrl(baseUrl).requestFactory(factory).build();
    }

    @Override
    public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause) {
        send("[aegis] 자동 차단", d + " " + stage + " (원인 " + cause + ") " + subjectHash);
    }

    @Override
    public void manualBlockChanged(BlockRecord r, boolean released, String operator) {
        send("[aegis] 수동 " + (released ? "해제" : "차단"), r.dimension() + " block=" + r.blockId() + " by " + operator);
    }

    @Override
    public void ruleChanged(RuleDefinition before, RuleDefinition after, String operator, String reason) {
        send("[aegis] 룰 변경 " + after.id(), "모드 " + before.mode() + " → " + after.mode() + ", 임계치 "
                + before.threshold() + " → " + after.threshold() + " by " + operator + ", 사유: " + reason);
    }

    @Override
    public void redisUnavailable(String detail) {
        if (due("redis")) {
            send("[aegis] Redis 장애, 탐지 중단", detail);
        }
    }

    @Override
    public void evidenceFallback(int count, String reason) {
        if (due("evidence")) {
            send("[aegis] 증적 DB 저장 실패", reason);
        }
    }

    @Override
    public void detectionInactive(String reason) {
        send("[aegis] 비활성화됨", reason);
    }

    /** 장애 알림은 계속 호출되므로 종류마다 1분에 한 번만 보냄 */
    private boolean due(String type) {
        long now = System.nanoTime();
        Long last = lastSent.get(type);
        if (last != null && now - last < FAILURE_INTERVAL_NS) {
            return false;
        }
        lastSent.put(type, now);
        return true;
    }

    private void send(String title, String message) {
        Map<String, String> body = new HashMap<>();   // Map.of 는 값이 null 이면 NPE
        body.put("title", title);
        body.put("message", message);
        client.post().uri("/api/alerts")
                .contentType(MediaType.APPLICATION_JSON)
                .body(body)
                .retrieve()
                .toBodilessEntity();
    }
}
```

- 장애 알림(`redisUnavailable`·`evidenceFallback`·`adminAuditFailed`)은 위 `due` 처럼 횟수를 줄여 보내세요. 줄이지 않으면 장애 동안 같은 메시지가 쏟아지고, 대기열이 차서 차단 같은 다른 알림도 버려집니다.
- 타임아웃을 꼭 거세요. 응답이 늦으면 알림 스레드가 밀리고, 대기열이 차면 알림이 버려집니다.
- 예외 처리는 필요 없습니다. aegis 가 잡아서 로그로 남깁니다.
- `detected` 는 MONITOR 이벤트까지 모두 오므로, 메신저로 그대로 보내지 말고 필요한 룰·조치만 고르세요.

### 6.3 대상 원문 표시 (`SubjectLabeler`)

알림의 대상은 HMAC 해시라 되돌릴 수 없습니다. 운영자가 알림만 보고 "어느 고객·디바이스인지" 알아야 하면 `SubjectLabeler` 빈을 둡니다. 탐지 순간에는 요청 안에 원래 값이 있으므로, aegis 가 그때 이 빈을 불러 표시 문자열을 만들고 알림에만 실어 보냅니다.

```java
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.identity.SubjectLabeler;

@Component
public class CustSubjectLabeler implements SubjectLabeler {
    @Override
    public String label(Dimension dimension, String rawValue) {
        // USER: check() 에 넘긴 값(또는 EncryptedCiResolver 가 돌려준 값), DEVICE: 디바이스 ID 헤더 값
        return rawValue;                       // 원문 그대로. 마스킹하려면 여기서
    }
}
```

알림 구현체는 라벨이 붙은 메서드를 재정의합니다. 라벨 메서드를 재정의하면 aegis 는 그 메서드만 부르고 라벨 없는 메서드(`detected(event)` 등)는 부르지 않으므로, 두 메서드에 같은 내용을 나눠 넣지 마세요.

```java
@Override
public void detected(DetectionEvent e, String subjectLabel) {
    if (e.ruleMode() != RuleMode.ENFORCE) {       // MONITOR 까지 보내면 메신저가 넘침(6.2 참고). 룰로 골라도 됨
        return;
    }
    send("[aegis] 탐지", e.ruleId() + " " + e.dimension() + " 대상: "
            + (subjectLabel != null ? subjectLabel + " / " : "") + e.subjectHash());
}

@Override
public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause, String subjectLabel) {
    send("[aegis] 자동 차단", d + " " + stage + " (원인 " + cause + ") "
            + (subjectLabel != null ? subjectLabel + " / " : "") + subjectHash);
}
```

동작:

- USER·DEVICE 의 `detected`·`blockStarted` 에만 붙습니다. IP 는 원래 IP 가 그대로 나가므로 부르지 않습니다.
- 운영 API 수동 차단(`manualBlockChanged`)과 다른 서버에서 동기화된 차단에는 요청이 없어 라벨이 없습니다.
- 탐지·차단 알림이 날 때만, 요청 스레드에서 대상·요청당 한 번 부릅니다. 원래 값이 없거나 빈 값이면 부르지 않습니다. 원격 호출처럼 느린 일은 하지 마세요.
- 인터셉터 방식(방법 A·B)에서 USER 원래 값은 `EncryptedCiResolver` 를 한 번 더 불러 얻습니다(알림이 날 때만). 해석기가 무겁거나 부를 때마다 값이 바뀌면 manual(방법 C)처럼 `check()` 에 넘긴 값을 쓰는 방식이 낫습니다.
- `SubjectLabeler` 빈은 하나만 두세요. 둘 이상이면 기동이 실패합니다.
- 결과는 서비스 알림 구현체에만 갑니다. 증적 DB·Redis·`aegis.alert` 로그에는 남지 않습니다.
- 제어·줄바꿈·서식 문자를 지우고 128바이트로 자릅니다. 디바이스 ID 는 클라이언트가 정하는 값이라, 헤더에 줄바꿈을 넣어 알림 메시지를 꾸며 내는 시도를 막기 위해서입니다.
- 빈이 예외(`Error` 포함, `OutOfMemoryError` 제외)를 던지면 라벨 없이(`null`) 알림이 나가고, WARN 에는 예외 클래스 이름만 남습니다. 판정·차단은 그대로입니다.
- **해시도 함께 보내세요.** 운영 API 로 이벤트를 조회하거나 차단을 풀 때는 해시·차단 ID 가 필요합니다.
- 메신저에 원문 고객 식별값이 대화 기록으로 남습니다. 개인정보 반출 여부를 보안 담당과 정하고, 필요하면 `label` 에서 마스킹하세요.
- `ClientIdentityResolver` 를 직접 구현했다면([5.4](#54-clientidentityresolver-를-직접-구현할-때)) `rawSubject(request, dimension)` 도 재정의해야 원래 값이 전달됩니다(기본은 `null`).

---

## 7. 운영

### 7.1 MONITOR → ENFORCE 전환

1. 처음에는 모든 룰을 `MONITOR` 로 둡니다(기본값). 차단 없이 이벤트만 남습니다.
2. 1~2주 동안 이벤트를 봅니다. `WOULD_BE_ACTION` 이 "ENFORCE 였다면 받았을 조치"입니다.
3. 오탐이면 임계치·경로를 조정합니다(`PUT` 또는 `POST /rules/{ruleId}`, [7.2](#72-운영-api)).
4. 오탐이 없는 룰부터 하나씩 `ENFORCE` 로 바꿉니다.
5. 변경은 `aegis.schedule.rule-refresh-ms`(기본 30초) 안에 모든 서버에 반영되고, `<접두어>RULE_HIST` 에 이력이 남습니다.

```bash
# 최근 이벤트
curl -H "X-Admin-Api-Key: $KEY" -H "X-Operator-Id: hong" "http://<서버>/internal/detection/events?ruleId=R01&size=50"
# 룰 전환 (사유 필수)
curl -X PUT -H "X-Admin-Api-Key: $KEY" -H "X-Operator-Id: hong" -H "Content-Type: application/json" \
  -d '{"mode":"ENFORCE","reason":"2주 모니터링 결과 오탐 없음"}' http://<서버>/internal/detection/rules/R01
```

룰 파라미터(`PARAMS_JSON`)는 모르는 필드를 거부합니다. 새 버전이 파라미터 필드를 추가했다면 **모든 서버가 새 버전으로 올라간 뒤에** 그 필드를 쓰세요. 순차 배포 중에 쓰면 구버전 서버는 그 행을 무효로 보고 이전 값을 유지합니다(WARN).

### 7.2 운영 API

경로 `/internal/detection/**` (`aegis.admin.base-path`). 헤더 `X-Admin-Api-Key` 와 `X-Operator-Id` 가 필요합니다.

| 기능 | 메서드 · 경로 |
|---|---|
| 탐지 이력 조회 (기간·룰·차원·주체·조치, 페이징) | `GET /events` |
| 유효 차단 목록 / 차단 이력 | `GET /blocks?activeOnly=true` / `GET /blocks` |
| 수동 차단 | `POST /blocks` |
| 차단 해제 (사유 필수) | `POST /blocks/{id}/release` (`id` 는 `blockId` 문자열, `[A-Za-z0-9_-]` 1~40자가 아니면 400) |
| 룰 목록 / 룰 변경 (사유 필수) | `GET /rules` / `PUT /rules/{ruleId}` 또는 `POST /rules/{ruleId}` (1.3.1부터, 본문·처리·감사 동일). 목록은 항상 DB 의 현재 값(1.4.1부터) |
| 폴백 파일 재적재 (호출받은 서버의 파일만) | `POST /evidence/reimport` |

- `X-Operator-Id` 는 UTF-8 로 보내면 한글 이름도 그대로 쓰입니다(컨테이너가 ISO-8859-1 로 읽은 값을 UTF-8 로 되돌립니다). 앞뒤 공백을 지운 값이 쓰이고, 비면 401 `OPERATOR_REQUIRED`, UTF-8 64바이트를 넘거나 제어·줄 구분·서식 문자(CR/LF, ESC, U+2028, 방향 제어 등)가 있으면 400 `INVALID_REQUEST` 입니다(이 값은 로그·알림·감사 행에 그대로 남기 때문).
- 앞단(웹 서버·방화벽·사내 프록시)이 GET/POST 만 통과시키면 룰 변경은 `POST /rules/{ruleId}` 로 보냅니다. PUT 이 막히면 요청이 aegis 에 닿지 않아 아무것도 저장되지 않고 감사 기록도 남지 않습니다.
- 접근 검사 순서: **허용 IP → API 키 → 운영자 ID**. 허용 IP 밖이면 키와 무관하게 403 이 먼저 나갑니다(403 이 401 보다 먼저).
- 실패 응답은 `{"code": "...", "message": "..."}` 이고 코드는 [아래 표](#운영-api-실패-응답)와 같습니다.
- 호출은 `<접두어>ADMIN_AUDIT` 에 남습니다. 단, 거부(`ACCESS_DENIED`)는 (클라이언트 IP, 사유) 조합당 10초에 1건만 남기고(요청 폭주로 DB 를 두드리지 않도록), aegis 비활성(테이블 없음) 중에는 아무것도 남기지 않습니다.
- 특정 고객 조회는 암호화 CI 를 **헤더 `X-Encrypted-Ci`** 로 보냅니다. URL 쿼리에 넣으면 400 입니다(접근 로그에 남기 때문). 서버가 해시로 바꿔 조회하고 원문은 저장·응답하지 않습니다.
- 수동 차단 본문: `{"dimension":"USER","encryptedCi":"...","durationMinutes":60,"reason":"..."}`. USER 는 `encryptedCi` 또는 `subjectHash`, DEVICE 는 `subjectHash`, IP 는 `ip`. `durationMinutes` 를 빼면 해제할 때까지.
- 해제하면 그 주체의 위반 카운터·단계도 모든 Redis 노드에서 초기화됩니다.
- 이벤트 조회 제약: 기간 최대 31일, `page * size` 최대 10,000, 한 페이지 최대 200건.
- 운영 API 는 사내망에만 노출하고, WebtoB 에서 외부 경로를 막으세요. 이 경로는 탐지 대상에서 제외됩니다.

#### 룰 변경 본문

```json
{
  "enabled": true,
  "mode": "ENFORCE",
  "threshold": 20,
  "windowSeconds": 1,
  "params": { "userAgentPatterns": ["curl", "python-requests", "MyBot"] },
  "reason": "변경 사유 (필수)"
}
```

- **바꿀 항목만 보냅니다.** 빼거나 `null` 로 보낸 항목은 지금 값이 유지됩니다. `params` 안의 항목도 하나씩 같은 규칙입니다. 바꿀 항목이 하나도 없으면 400 입니다.
- **목록(`pathPatterns`·`userAgentPatterns`·`headerExemptPaths`)은 통째로 바뀝니다.** 하나만 추가할 때도 `GET /rules` 로 지금 목록을 읽어 기존 값까지 모두 보내세요. 새 값만 보내면 나머지가 지워집니다.
- **빈 목록 `[]` 은 "모두 비움"입니다.** R04·R05 의 `pathPatterns` 를 비우면 그 룰은 동작하지 않습니다.
- `params` 의 항목 이름과 룰별 의미, `threshold`·`windowSeconds` 의 의미는 [4.7](#47-aegisrules-룰-초기값) 과 같습니다.
- 사유는 UTF-8 512바이트까지, `params` 는 JSON 으로 4,000바이트까지입니다. 경로 문법이 틀렸거나 값이 범위를 벗어나면 저장하지 않고 400 을 줍니다.

```bash
# R07: 봇 User-Agent 목록에 MyBot 추가 (기존 목록까지 모두 보냄)
curl -X POST -H "X-Admin-Api-Key: $KEY" -H "X-Operator-Id: hong" -H "Content-Type: application/json" \
  -d '{"params":{"userAgentPatterns":["curl","python-requests","python-urllib","Go-http-client","Java-http-client","Apache-HttpClient","HeadlessChrome","Selenium","Playwright","Puppeteer","PhantomJS","wget","Scrapy","MyBot"]},"reason":"MyBot 차단"}' \
  http://<서버>/internal/detection/rules/R07
```

#### 운영 API 실패 응답

| 상태 | `code` | 원인 |
|---|---|---|
| 400 | `INVALID_REQUEST` | 값이 잘못됨. 무엇이 틀렸는지 `message` 에 나옴(사유 누락, 룰 ID·경로 문법 오류, 기간 초과, 운영자 ID 의 길이·문자 위반 등) |
| 400 | `INVALID_REQUEST`, `message` 가 `request body is missing or malformed` | 본문이 비었거나 JSON 으로 읽을 수 없음. JSON 문법, `mode`·`dimension` 의 값(대문자), 숫자 자리에 문자가 들어갔는지 확인 |
| 401 | `ADMIN_KEY_NOT_CONFIGURED` / `UNAUTHORIZED` / `OPERATOR_REQUIRED` | 서버에 키가 없음 / 키가 다름 / `X-Operator-Id` 가 없음 |
| 403 | `FORBIDDEN` | 허용 IP 가 아님 |
| 404 | `NOT_FOUND` | 그 `blockId` 의 차단이 없음 |
| 409 | `CONFLICT` | 이미 해제된 차단을 다시 해제함 |
| 500 | `INTERNAL_ERROR` | DB 오류 등. 상세는 서버 로그의 `Admin API request failed unexpectedly` 에만 남음 |
| 503 | `DETECTION_INACTIVE` / `FEATURE_UNAVAILABLE` | 테이블이 없어 aegis 가 꺼짐([8.3](#83-테이블이-없을-때-aegis-비활성)) / 그 기능에 필요한 구성(Redis 쓰기 노드 등)이 없음 |

### 7.3 비상 스위치

| 상황 | 조치 | 효과 |
|---|---|---|
| 오탐으로 차단이 퍼짐 | `PUT` 또는 `POST /rules/{ruleId}` 로 해당 룰 `MONITOR` | 30초 안에 반영, 재기동 없음 |
| 전체를 즉시 기록만 하게 | `aegis.force-monitor=true` 후 재기동 | 새 제한·차단만 막음. **이미 걸린 차단은 유지**되므로 `POST /blocks/{id}/release` 로 해제 |
| aegis 완전히 끄기 | `aegis.enabled=false` 후 재기동 | 필터·인터셉터·운영 API 미등록. 다시 켤 때 남은 차단이 살아나지 않도록 먼저 해제 |

### 7.4 증적·보관·메트릭

- 증적은 주체·룰마다 창(R01 1초, R02·R03 1분 등)에서 첫 위반 1건입니다. 쓰기 노드 두 대에 동시 요청이 다른 순서로 도착해도 첫 쓰기 노드의 판단만 따르므로 1건입니다. 첫 노드가 창 일부를 놓치면(장애 등) 그 창의 증적이 빠질 수 있으나 판정·차단은 영향이 없습니다. `aegis.violations` 메트릭과 `detected` 알림도 같은 기준입니다.
- 증적은 비동기 배치로 씁니다. 요청 스레드는 큐에 넣기만 합니다. 자동 차단 이력(SYSTEM 행)도 전용 스레드가 씁니다.
- DB 오류·큐 포화 시 폴백 파일(JSON Lines)에 남기고, 각 서버가 `aegis.evidence.reimport-ms`(기본 5분)마다 자기 파일을 재적재합니다. 이벤트 ID 유니크 제약으로 중복은 걸러집니다.
- 보관: `aegis.evidence.retention-days`(기본 365일). 매일 03:30 정리 배치가 Redis 락으로 한 서버에서만 돕니다.
- 메트릭(Micrometer): `aegis.decisions`(tag `action`), `aegis.violations`(tag `rule`, `enforce`), `aegis.redis.node.errors`(tag `node`), `aegis.evaluation.duration`, `aegis.evidence.fallback`, `aegis.evidence.queue.size`. 태그에 고객·IP·경로는 없습니다.

### 7.5 Redis 메모리

키는 `aegis:<앱이름>:`(`aegis.redis.key-prefix`) 아래에 생기고 모두 TTL 이 있습니다. 판정은 쓰기 노드 전부에서 실행되므로 **각 노드가** 같은 규모를 가집니다. 아래는 코드 기준 계산 추정입니다(실측 아님).

- 활성 고객 1명(USER+DEVICE+IP)당 약 3.6KB (R04 일 카운터 포함).
- 동시 활성 10만 명, DAU 100만 명 가정 시 노드당 약 0.75GB (정상 키 약 350MB + R04 일 카운터 약 200~400MB + 여유).
- R05 열거 주체는 HyperLogLog 가 밀집 인코딩(키당 약 12KB)으로 커집니다. 열거 주체 1,000명이면 약 24MB 를 더하세요.
- 실측: 스테이징에서 `redis-cli --scan --pattern 'aegis:<앱이름>:*'`, `INFO memory`, `MEMORY USAGE <key>` 로 보정하세요.
- 공유 Redis 의 `maxmemory-policy` 는 담당자와 협의 없이 바꾸지 마세요. 정리 정책에 따라 `blk:` 차단 키가 지워져 차단이 풀릴 수 있습니다. 메모리가 차서 쓰기가 실패하면 탐지는 fail-open 으로 통과시킵니다.

### 7.6 DEVICE 제한 보류 (`defer-device-throttle`)

| 설정 | 강한 쪽 | 약한 쪽 |
|---|---|---|
| `true` (기본) | 한 기기·한 계정 스크래핑이 USER 단계로 TEMP/LONG 차단까지 올라감 | 한 기기에서 계정 토큰을 바꿔 가며 기존 인증을 두드리는 **토큰 스터핑**은 401 로 끝나 DEVICE 제한이 안 걸림 → IP R03 만 남음 |
| `false` | DEVICE THROTTLE 을 기존 인증 **앞에서** 429 로 끊어 단일 기기 토큰 스터핑을 막음 | 한 기기·한 계정 스크래핑은 USER 가 카운트되지 않아 THROTTLE 이상 안 올라감 |

기존 인증이 계정·기기별 실패 횟수 제한을 이미 하고 있으면 `true`, 없으면 `false` 를 검토하세요. 보류된 거절과 IP 전용 R07 거절은 인증 후 인터셉터에 도달한 요청에만 적용됩니다(기존 인증 401, 매핑 없는 URL, DispatcherServlet 밖 엔드포인트는 제외). 이렇게 제외된 요청도 IP 전용 R07 증적은 필터가 응답 뒤에 남깁니다.

### 7.7 `Retry-After` 주의

`RATE_LIMITED` 의 `Retry-After` 는 위반 룰의 윈도우 길이입니다. R04 로 제한되면 `86400` 이 나갑니다(실제로는 다음 날 09:00 KST 에 풀림). 앱이 이 값을 그대로 대기 시간으로 쓰지 않게 안내하세요.

---

## 8. 장애 시 동작

### 8.1 Redis

| 상황 | 동작 |
|---|---|
| 쓰기 노드 1대 장애·타임아웃 | 남은 노드 결과로 판정하고 탐지·차단은 계속됨. 노드별 WARN 과 메트릭 `aegis.redis.node.errors` 만 남고 **알림은 가지 않음** |
| 쓰기 노드 전부 장애 | 요청 통과(fail-open) + WARN + 알림 `redisUnavailable` |
| 노드 재시작으로 차단 키 유실 | 장기·수동 차단은 DB 가 원본이라 차단 동기화(기본 60초)가 다시 씀 |

1대가 죽은 채로 두면 나머지 1대까지 죽는 순간 탐지가 멈춥니다. `aegis.redis.node.errors` 메트릭(tag `node`)이나 WARN `Detection evaluation failed on Redis node` 를 모니터링에 걸어 두세요.

### 8.2 DB (Oracle)

| 상황 | 동작 |
|---|---|
| 운영 중 DB 오류 | 증적은 폴백 파일로, 나중에 자동 재적재. 룰은 마지막으로 읽은 값 유지. 탐지·차단은 계속 |
| 기동 때 DB 접속 불가 | aegis 는 **활성 유지**(fail-open) + WARN, `aegis.jdbc.schema-recheck-ms`(기본 60초)마다 테이블 확인 재시도. 확인 성공 시 재시도 중단, "테이블 없음" 확정 시 그때 비활성 |
| 기동 지연 | DB 에 못 붙으면 테이블 확인·룰 초기값 넣기·룰 읽기가 각각 연결을 기다려 커넥션 풀 대기 시간의 약 3배만큼 기동이 늦어짐. 풀의 연결 타임아웃을 적당히 짧게 |

### 8.3 테이블이 없을 때 (aegis 비활성)

기동 때 5개 테이블에 aegis 가 쓰는 컬럼 전부로 `SELECT ... WHERE 1=0` 을 실행합니다. 서비스의 Flyway·Liquibase·`spring.sql.init` 이 먼저 끝난 뒤 실행되므로, 거기서 만드는 테이블은 없다고 판정되지 않습니다.

테이블·컬럼이 없으면(ORA-00942/ORA-00904 같은 SQL 문법 오류. 접속 계정에 `SELECT` 권한이 없을 때도 ORA-00942 가 나므로 같게 취급됩니다):

- 서비스는 **정상 기동**합니다.
- aegis 만 꺼집니다: 필터·인터셉터는 판정 없이 통과, Redis·DB 호출 없음, 스케줄 작업 없음, 증적 쓰기 없음.
- 운영 API 는 접근 검사(IP·키·운영자 ID)를 통과한 호출에만 503 `DETECTION_INACTIVE` 를 줍니다. 통과 못 한 호출은 평소처럼 401/403/400 입니다.
- ERROR 로그 1회(빠진 테이블·컬럼 이름 포함)와 알림 `detectionInactive` 1회.
- **재기동으로만** 다시 켜집니다. 테이블을 만든 뒤 재기동하세요.

### 8.4 알림 구현 장애

서비스 알림 구현이 느리거나 예외를 던져도 요청·탐지·차단에는 영향이 없습니다([6.1](#61-동작-방식)).

---

## 9. 문제 해결

### 9.1 기동 실패 메시지

| 메시지 (앞부분) | 원인 | 조치 |
|---|---|---|
| `aegis.hmac-secret must be set (HMAC key for CI/device hashes); or set aegis.enabled=false` | 비밀키 없음 | 환경변수로 `aegis.hmac-secret` 주입 |
| `aegis.redis.write-connection-factories names bean '<이름>' but no RedisConnectionFactory bean with that name exists` | 빈 이름 오타·없음 | 공통 모듈의 실제 빈 이름 확인 |
| `aegis.redis.write-connection-factories names bean '<이름>' which must be a LettuceConnectionFactory but is ...` | Jedis 등 | Lettuce 팩토리 지정 |
| `aegis.redis.write-connection-factories lists bean '<이름>' more than once` / `contains a blank bean name` | 중복·빈 문자열 | 목록 수정 |
| `aegis.jdbc.table-prefix '<값>' is not a valid identifier prefix: it must match [A-Za-z][A-Za-z0-9_$#]*` | 접두어 형식 | 영문자로 시작, 허용 문자만 |
| `aegis.jdbc.table-prefix '<값>' is N characters; at most 19 are allowed so that <값>ADMIN_AUDIT stays within 30 bytes` | 접두어가 김 | 19자 이하 |
| `aegis.jdbc.schema '<값>' is not a valid identifier: ...` / `... is longer than 30 characters` | 스키마 형식 | 수정 |
| `aegis.jdbc.id[.tables.<테이블>].prefix '<값>' must match [A-Za-z0-9_-] ...` / `.date-format ... may only combine yyyy, yy, MM, dd, HH, mm and ss` / `.digits must be 1 to 18 ...` / `.sequence ... must be an identifier ...` | 키 형식 설정 오류 | 메시지의 속성 수정 |
| `aegis.jdbc.id.tables.<테이블>: prefix + date-format + digits is N characters; the key column holds 40` | 키가 40자를 넘음 | 접두어·날짜·자리수를 줄임 |
| `aegis.jdbc.data-source=<이름>: no DataSource bean with that name (DataSource beans: [...])` | DataSource 이름 오타, 또는 DataSource 가 하나도 없음 | 괄호 안 목록에서 고름. 없으면 DataSource 등록 |
| `aegis.jdbc.data-source=<이름>: the bean is registered after DetectionJdbcAutoConfiguration, so detection cannot use it; ...` | 그 DataSource 를 등록하는 자동 구성이 aegis 보다 늦게 처리됨 | 그 자동 구성에 `before = DetectionJdbcAutoConfiguration.class` 지정, 또는 일반 `@Configuration` 에서 등록 |
| `aegis.jdbc.data-source=<이름> is set but DetectionJdbcAutoConfiguration is excluded (...)` | `aegis.jdbc.data-source` 를 지정했는데 `DetectionJdbcAutoConfiguration` 을 자동 구성에서 제외함 | 제외를 빼거나 속성을 지움 |
| `Several DataSource beans [...] and none is @Primary: set aegis.jdbc.data-source to the bean name detection must use` | DataSource 여러 개 | `aegis.jdbc.data-source` 지정 |
| `aegis.identity.evidence-headers must not contain '<헤더>' (credential or device-id header; its value would be stored in clear)` | 금지 헤더 | 목록에서 제거 |
| `aegis.identity.<...> has an invalid HTTP header name '<값>' ...` | 헤더 이름에 공백 등 | 수정 |
| `aegis.exclusions.ips: ...` | 제외 IP 형식 오류 | IP/CIDR 수정 |
| `Invalid trusted proxy CIDR: ...` / `Invalid prefix length in CIDR: ...` | `trusted-proxies` 형식 오류 | CIDR 수정 |
| `aegis.evidence.retention-days must be >= 1 but was ...` | 보관 일수 0 이하 | 1 이상 |
| `aegis.admin.base-path '<값>' must ... (or set aegis.admin.enabled=false)` | 운영 API 경로 형식 | `/` 로 시작, `/` 로 끝나지 않게 |
| `aegis.jdbc.schema-recheck-ms must be >= 1 but was ...` | 재확인 주기 0 이하 | 1 이상 |
| `NoUniqueBeanDefinitionException ... EncryptedCiResolver` / `... SubjectLabeler` | 그 타입의 빈이 2개 | 1개만 남김 |

### 9.2 기동·운영 로그 메시지

| 수준 | 메시지 | 원인 | 조치 |
|---|---|---|---|
| WARN | `Redis 노드 미설정으로 탐지 비활성: aegis.redis.write-connection-factories 를 지정하거나 DetectionRedisNodes 빈을 정의하세요` | 쓰기 연결 미설정 | [3.4](#34-redis-연결) |
| WARN | `탐지 쓰기 노드가 1대뿐이라 이중 쓰기 아님: <빈 이름> (노드 장애 시 해당 구간은 탐지 불가)` | 1대만 지정 | 2대 모두 지정 |
| WARN | `연결 팩토리 '<빈 이름>' 의 Lettuce ClientOptions.disconnectedBehavior 가 REJECT_COMMANDS 가 아니어서 노드 장애 시 명령이 버퍼에 쌓일 수 있음` | Lettuce 기본(버퍼링) | 공통 모듈과 협의해 `REJECT_COMMANDS` |
| ERROR | `aegis 비활성: 탐지용 테이블/컬럼이 없음 (table <이름> does not exist). ...` | 테이블 없음, **또는 접속 계정에 그 테이블의 `SELECT` 권한이 없음**(Oracle 이 같은 ORA-00942 를 줌), 또는 `aegis.jdbc.schema`/synonym 누락 | 테이블이 있으면 [3.2](#32-테이블-생성-ddl) 4단계의 GRANT 후 재기동, 없으면 DDL 적용 후 재기동 |
| ERROR | `aegis 비활성: 탐지용 테이블/컬럼이 없음 (table <이름> column BLOCK_ID is NUMBER, not VARCHAR2 ...)` | 이전 템플릿으로 만든 테이블(키가 NUMBER) | 테이블을 지우고 현재 템플릿으로 테이블·인덱스·시퀀스 재생성 후 재기동 ([3.2](#32-테이블-생성-ddl)) |
| ERROR | `aegis 비활성: 탐지용 테이블/컬럼이 없음 (table <이름> lacks columns [...]). ...` | 컬럼 없음(구버전 DDL) | 최신 템플릿으로 재생성 후 재기동 |
| WARN | `aegis 테이블 확인 불가, 탐지는 활성 유지(fail-open)하고 60000 ms 후 다시 확인: ...` | 기동 때 DB 접속 실패 | DB·DataSource 확인. 자동 재확인됨 |
| INFO | `aegis.identity.required-headers is empty: R07 checks the User-Agent only` | 필수 헤더 미설정 | 의도가 아니면 `required-headers` 지정 |
| WARN | `증적 DB 미설정: DataSource 빈이 없어 증적은 로그로만 남음(차단 이력·룰 테이블·운영 API·보관 정리 없음). DataSource 를 등록하세요(여러 개면 aegis.jdbc.data-source 로 지정)` | DataSource 없음 | 증적을 DB 에 남기려면 DataSource 등록 |
| WARN | `증적 DB 미설정: DataSource 빈 [<이름>] 이 DetectionJdbcAutoConfiguration 보다 늦게 등록되어 쓰지 못함, 증적은 로그로만 남음. 그 빈을 등록하는 자동 구성에 before = DetectionJdbcAutoConfiguration.class 를 지정하거나 일반 @Configuration 에서 등록하세요` | DataSource 가 aegis 보다 늦게 등록됨 | 메시지대로 순서 조정 |
| WARN | `증적 DB 미사용: DetectionJdbcAutoConfiguration 이 제외되어 증적은 로그로만 남음(차단 이력·룰 테이블·운영 API·보관 정리 없음). DB 에 남기려면 spring.autoconfigure.exclude 또는 @SpringBootApplication(exclude) 에서 DetectionJdbcAutoConfiguration 을 빼세요` | `spring.autoconfigure.exclude` 또는 `@SpringBootApplication(exclude = ...)` 에 `DetectionJdbcAutoConfiguration` 이 들어 있음 | 의도가 아니면 제외 목록에서 뺌 |
| INFO | `detection event (no evidence DB) DetectionEvent[...]` | DataSource 없이 동작 중, 증적 1건. DB 행에 들어갈 항목을 한 줄로 남김: CI·디바이스는 해시, 클라이언트 IP 는 그대로, User-Agent·경로·헤더 값 등 클라이언트 문자열은 제어·줄 구분·서식 문자를 지우고 컬럼 크기(바이트)로 자름 | 위 WARN 참고 |
| WARN | `aegis.admin.enabled=true but aegis.admin.api-key is not set: every request to /internal/detection is refused with 401 ADMIN_KEY_NOT_CONFIGURED` | 운영 API 키 없음 | `aegis.admin.api-key` 주입 |
| ERROR | `aegis.admin.allowed-ips is invalid (...); admin API refuses all clients until fixed` | 허용 IP 오타 | 수정 후 재기동 |
| INFO | `detection evidence purge not registered: no RedisJobLock bean (needs a DataSource and detection Redis nodes)` | Redis 또는 DataSource 없음 | 보관 기간 정리가 돌지 않음. 설정 확인 |
| WARN | `service alert notifiers could not be resolved at startup: ...` | 알림 구현 빈 생성 오류 | 구현 빈 확인 |
| WARN | `alert <종류> not sent to service notifiers: context not started within 30000 ms` | 기동 중에 난 알림이 30초 안에 기동이 끝나지 않아 서비스 구현에 전달되지 않음 | 기동 지연 원인 확인 |
| WARN | `Detection evaluation failed on Redis node '<빈 이름>': ...` | 노드 장애·타임아웃 | Redis 상태 확인 |
| WARN | `EncryptedCiResolver failed (<예외 클래스>), USER dimension skipped for the request` | 서비스 리졸버 예외 | 리졸버 코드 확인 |
| WARN | `alert <종류> failed in <클래스>: <예외 클래스>` | 알림 구현 예외 | 알림 코드·대상 API 확인 |
| WARN | `알림 대기열이 가득 차 버린 알림 N건 (aegis.alert.queue-capacity=1000)` | 알림 구현이 느림 | 타임아웃 단축, `detected` 필터링 |
| ERROR | `Evidence batch insert failed (N events), writing to fallback file` | DB 쓰기 실패 | DB 확인. 폴백 파일은 자동 재적재 |
| ERROR | `EVIDENCE_LOST_FALLBACK_FAILED reason=... event=...` | 증적을 DB 와 폴백 파일 **둘 다에** 쓰지 못함. 그 증적은 이 로그 줄에만 남음 | 로그를 보존하고 폴백 파일 경로의 권한·디스크 여유, DB 를 확인. 자동 재적재되지 않음 |
| ERROR | `SYSTEM_BLOCK_ROW_LOST reason=... dimension=... subject=...` | 자동 차단 이력을 DB 와 폴백 파일 둘 다에 쓰지 못함(차단 자체는 Redis 에서 동작) | 위와 같음 |
| ERROR | `Admin audit write failed (action=... operator=... client=...)` | 운영자 작업 기록(감사 행) 저장 실패. 작업 자체는 취소되지 않음 | DB·시퀀스 권한 확인([3.2](#32-테이블-생성-ddl)) |
| WARN | `rule refresh failed, keeping last known rules: ...` | 룰 테이블 조회 실패 | DB 확인 |
| WARN | `ignoring invalid <테이블> row <룰> (...), keeping previous value` | 룰 행 값 오류 | 운영 API 로 수정 |
| WARN | `Rule <룰> skipped: invalid path pattern [...] (...)` | 경로 패턴 문법 오류 | `PathPattern` 문법으로 수정 |

### 9.3 자주 묻는 증상

| 증상 | 확인할 것 |
|---|---|
| USER 이벤트가 전혀 없음 | [5](#5-인증-연동) 연동 여부. attribute 방식이면 인터셉터 순서 |
| 모든 고객이 같은 IP 로 보임 | `aegis.identity.trusted-proxies`, `X-Forwarded-For` 에 포트가 붙었는지 |
| 웹뷰 요청이 R07 로 막힘 | `aegis.rules.R07.params.headerExemptPaths` (이미 룰 행이 있으면 운영 API 로) |
| yml 룰을 바꿨는데 반영 안 됨 | yml 은 행이 없을 때만 쓰임. 운영 API `PUT` 또는 `POST /rules/{ruleId}` |
| `/favicon.ico` 나 정적 파일이 자꾸 탐지됨 | `aegis.exclusions.paths` 에 추가. 기본값도 함께 적음([4.6](#46-aegisexclusions)) |
| Redis 1대가 죽었는데 알림이 없음 | 정상. 알림은 쓰기 노드가 전부 실패할 때만 감. 메트릭 `aegis.redis.node.errors` 로 감시([8.1](#81-redis)) |
| R04·R05 이벤트가 없음 | `params.pathPatterns` 지정 여부 |
| 운영 API 가 키를 맞게 줘도 403 | `allowed-ips` (IP 검사가 키보다 먼저) |

---

## 10. 로컬 데모 실행

외부 인프라 없이 실행합니다. `local` 프로파일이 임베디드 Redis 2대(127.0.0.1:16379, 16380)와 인메모리 H2(Oracle 모드)를 띄우고, DDL 템플릿을 `TB_DTC_` 로 치환해 적용합니다. Docker 는 쓰지 않습니다.

```powershell
.\gradlew.bat :demo-app:bootRun --args="--spring.profiles.active=local"
```

- 종료는 Ctrl+C 로 하세요(강제 종료하면 Redis 프로세스가 남을 수 있음).
- 포트가 이미 쓰이고 있으면 바꿔서 띄웁니다: `--server.port=18080 --demo.redis.read.port=26379 --demo.redis.write1.port=26379 --demo.redis.write2.port=26380`.
- 데모용 비밀값(`demo-only-secret`, 운영 API 키 `demo-admin-key`)은 `local` 프로파일에만 있습니다. 기본 프로파일은 환경변수 `AEGIS_HMAC_SECRET`, `AEGIS_ADMIN_API_KEY` 를 요구합니다.

데모 구성 (실서비스 적용 예):

| 파일 | 내용 |
|---|---|
| `demo-app/src/main/java/kr/co/hectofinancial/demo/config/RedisNodesConfig.java` | 공통 모듈과 같은 연결 3개: `redisConnectionFactory`(VIP), `redisConnectionFactory1/2`(실 IP, `REJECT_COMMANDS`). `DetectionRedisNodes` 빈 없음 |
| `demo-app/src/main/resources/application.yml` | `write-connection-factories`, `table-prefix: TB_DTC_`, 헤더 3종, 룰 시드 |
| `demo-app/src/main/java/kr/co/hectofinancial/demo/auth/FakeAuthFilter.java` | attribute 방식 인증 연동 흉내 (헤더 `X-Test-Encrypted-Ci`, `Authorization: Bearer invalid` → 401) |
| `demo-app/src/main/java/kr/co/hectofinancial/demo/config/LocalInfraConfig.java` | `local` 프로파일 전용 임베디드 Redis·H2 |

### 10.1 공격 시나리오

앱이 떠 있는 상태에서 다른 터미널에서 실행합니다.

```powershell
powershell -ExecutionPolicy Bypass -File demo-app\scripts\attack.ps1
```

```bash
bash demo-app/scripts/attack.sh        # BASE_URL=http://host:8080 으로 대상 변경
```

데모 앱이 아닌 서비스에 모든 룰(R01~R07, 단계 상승, 정상 사용자 오탐)을 시나리오별로 보내 보려면 [`tools/poc`](tools/poc/README.md) 의 POC 점검 도구를 씁니다(대상·헤더·토큰을 `poc.env` 로 설정, DB 없는 MONITOR 모드 기준).

| 시나리오 | 기대 결과 (데모 시드: R01·R03·R07 ENFORCE, 나머지 MONITOR) |
|---|---|
| 1. 정상 앱 헤더로 1초 15회 x 4라운드 | 1라운드 전부 200(첫 위반은 경고만), 2라운드부터 11번째 요청부터 429 |
| 2. 앱 헤더 없이 curl User-Agent | 403 `BLOCKED` (R07) |
| 3. `/api/accounts/1..150` 순차 조회 (초당 8회) | 200 이지만 R05(MONITOR) 이벤트 기록 |

이력 확인:

```powershell
curl.exe -H "X-Admin-Api-Key: demo-admin-key" -H "X-Operator-Id: tester" "http://localhost:8080/internal/detection/events?size=20"
curl.exe -H "X-Admin-Api-Key: demo-admin-key" -H "X-Operator-Id: tester" "http://localhost:8080/internal/detection/blocks?activeOnly=true"
curl.exe -H "X-Admin-Api-Key: demo-admin-key" -H "X-Operator-Id: tester" "http://localhost:8080/internal/detection/rules"
```

Windows PowerShell 5.1 의 `curl.exe` 에 한글 JSON 을 인자로 넘기면 깨집니다. 한글 사유는 UTF-8 파일로 저장해 `--data-binary "@reason.json"` 으로 보내세요.

### 10.2 테스트 (라이브러리 개발자용)

```powershell
.\gradlew.bat clean test :demo-app:war :aegis:verifyPublication
```

- 건너뛰는(SKIPPED) 테스트가 없어야 합니다.
- `aegis` 테스트 픽스처(`RedisTestSupport`, `DbTestSupport`)가 JVM 당 한 번 임베디드 Redis 2대와 H2 를 띄웁니다.
- `demo-app` 의 E2E 테스트는 실제 HTTP 로 필터-인터셉터-Redis-증적 전 구간을 검증합니다. `vipFactoryUntouched` 는 VIP 연결 키스페이스에 `aegis:` 키가 하나도 없음을, `tablesArePrefixed` 는 `TB_DTC_*` 테이블만 쓰임을 확인합니다.
- `:demo-app:war` 는 JEUS 용 `-plain.war` 를 만들고 내용(임베디드 Redis·H2 미포함)을 검사합니다(`plain WAR ok`).

### 10.3 Windows 한글 사용자 경로 문제 (라이브러리 개발자용)

Windows 사용자 이름에 한글이 있어 빌드·테스트가 아래 오류로 실패할 때만 쓰세요. 프로젝트 파일에는 넣지 않았습니다.

- JDK 21 GA 에서 사용자 경로에 한글이 있으면 Gradle 테스트 워커가 뜨지 않을 수 있습니다:

  ```powershell
  .\gradlew.bat "-Dorg.gradle.jvmargs=-Xmx1g -Dfile.encoding=MS949" test
  ```

- 한글이 든 임시 폴더에서 파이프 생성에 실패하면 ASCII 경로를 지정합니다:

  ```powershell
  $env:JAVA_TOOL_OPTIONS = "-Djdk.net.unixdomain.tmpdir=E:/tmp"
  ```

---

## 11. 라이브러리 배포

aegis 를 고쳐 사내 저장소에 올리는 사람을 위한 내용입니다. 서비스에 적용만 한다면 읽지 않아도 됩니다.

버전은 `gradle.properties` 의 `version` 입니다(현재 `1.4.1`). `-SNAPSHOT` 같은 꼬리표 없이 `MAJOR.MINOR.PATCH` 만 씁니다. 다른 형식이면 `verifyPublication` 과 `publish` 가 실패합니다. 배포물은 jar, sources jar, POM 입니다(테스트 픽스처는 배포하지 않음). POM 에는 빌드한 Spring Boot(3.5.16) 기준 구체 버전이 들어가고 BOM 섹션은 없습니다. 서비스에서 실제로 쓰이는 버전은 [3.1](#31-의존성) 을 참고하세요.

1. 로컬 확인 (로컬 Maven 저장소에 설치 후 POM·파일 검사). `check`·`test` 에는 들어 있지 않으므로 **`publish` 전에 반드시 따로 실행**합니다:

   ```powershell
   .\gradlew.bat :aegis:verifyPublication
   ```

   다른 프로젝트에서 바로 써 보려면 `.\gradlew.bat :aegis:publishToMavenLocal` 후 그쪽에 `mavenLocal()` 을 추가합니다.

2. 사내 저장소 배포. 저장소 URL·계정은 레포에 넣지 않습니다. 둘 중 하나로 줍니다.

   `~/.gradle/gradle.properties`:

   ```properties
   aegisRepoUrl=<사내 Nexus releases 저장소 URL>
   aegisRepoUser=<계정>
   aegisRepoPassword=<비밀번호>
   ```

   또는 환경변수 `AEGIS_REPO_URL`, `AEGIS_REPO_USER`, `AEGIS_REPO_PASSWORD`.

3. 배포:

   ```powershell
   .\gradlew.bat :aegis:publish
   ```

- URL 이 없으면 원격 저장소가 등록되지 않아 `publish` 는 아무 데도 올리지 않습니다.
- `http://` URL 도 허용합니다(사내망 전용 저장소).
- Nexus 에는 **releases 저장소**(hosted, Version policy `Release`) URL 을 줍니다. snapshots 저장소는 `1.0.0` 같은 버전을 받지 않습니다.
- releases 저장소는 보통 같은 버전을 다시 올리지 못하게 막습니다(Deployment policy `Disable redeploy`). 고친 것을 다시 올릴 때는 `version` 을 `1.0.1` 처럼 올립니다. 서비스 쪽도 이미 받은 릴리스 버전은 캐시에서 다시 받지 않으므로, 같은 번호로 덮어쓰면 서비스마다 다른 jar 를 쓰게 됩니다.
