# 클래스 관계와 동작 흐름

요청은 필터와 인터셉터가 받고, `DetectionEngine`이 판정합니다. 판정 결과는 이벤트와 차단 기록으로 나뉘어 비동기로 Oracle에 저장됩니다.

이 문서는 aegis 라이브러리(`kr.co.hectofinancial.common.detection` 패키지)의 실제 구현을 기준으로 정리했습니다. 전체 구조는 [ARCHITECTURE.md](ARCHITECTURE.md)를 보세요.

- 웹 계층은 판정을 엔진에 맡기고 응답만 씁니다.
- 엔진은 Redis와 Oracle을 직접 알지 못합니다.
  - Redis는 `DualNodeEvaluator`를 거쳐 접근합니다.
  - 저장은 `DetectionEventSink`와 `BlockRecorder` 인터페이스를 거칩니다.
- 그래서 계층마다 따로 테스트할 수 있고, 저장소에 장애가 나도 요청 처리는 영향을 받지 않습니다.
- 서비스가 바꾸는 지점은 설정(`aegis.*`)과 두 인터페이스(`EncryptedCiResolver`, `DetectionAlertNotifier`)뿐입니다. 컨트롤러 안에서 인증하는 서비스는 `AegisUserCheck`를 직접 부릅니다(`aegis.web.user-check=manual`).

## 클래스 관계도

실선은 요청을 처리하는 동안 동기로 실행되는 경로입니다. 점선은 응답 작성, 비동기 저장, 운영 경로입니다. «서비스»는 서비스가 직접 구현하거나 제공하는 것입니다.

```mermaid
flowchart TB
    subgraph web["web · identity"]
        Gate["DetectionActivation<br/>꺼져 있으면 판정 없이 통과"]
        Pre["PreAuthDetectionFilter<br/>인증 전 · IP/DEVICE"]
        Post["PostAuthDetectionInterceptor<br/>인증 후 · USER"]
        Idr["DefaultClientIdentityResolver<br/>SubjectHasher · ClientIpResolver · ClientHeaders"]
        Ci(["«interface» EncryptedCiResolver<br/>기본: 요청 속성 aegis.encryptedCi<br/>«서비스» 구현 가능"])
        Resp["DetectionResponseWriter<br/>429 / 403 JSON"]
    end

    subgraph engine["engine · rule"]
        Eng["DetectionEngine<br/>evaluatePreAuth / evaluatePostAuth"]
        Plan["CheckPlanner<br/>룰 → SubjectCheck"]
        RP["RuleProvider<br/>JdbcRuleProvider (30초 갱신)"]
        R07["ClientAnomalyRule<br/>R07 필수 헤더·UA"]
        Pol["DecisionPolicy<br/>결과 → Decision"]
        DNE["DualNodeEvaluator<br/>병렬 실행 · 50ms 타임아웃"]
        VM["VerdictMerger<br/>노드 결과 중 엄격한 쪽"]
        Run["DetectionScriptRunner<br/>evaluate.lua · EVALSHA<br/>(Lettuce async) · DetectionKeyPrefix"]
        Nodes["NamedBeanRedisNodes<br/>서비스의 쓰기 연결 빈 (이름으로 지정)<br/>VIP 연결은 쓰지 않음"]
    end

    subgraph store["evidence · block · admin · ops"]
        Sink(["«interface» DetectionEventSink"])
        BRec(["«interface» BlockRecorder"])
        AEW["AsyncEvidenceWriter<br/>큐 → 배치 INSERT"]
        EJR["EvidenceJdbcRepository<br/>DetectionTables (접두어·스키마)"]
        EFL["EvidenceFallbackLog"]
        BS["BlockService<br/>수동 차단 · 해제"]
        SBW["SystemBlockWriter"]
        BRepo["BlockRepository · BlockRedisWriter"]
        Adm["AdminAccessFilter → DetectionAdminController<br/>→ RuleAdminService · AdminAuditRepository"]
        Sch["DetectionScheduler<br/>BlockSyncJob · 룰 갱신<br/>EvidencePurgeJob (RedisJobLock)"]
    end

    Pre --> Gate
    Post --> Gate
    Pre -- "resolvePreAuth()" --> Idr
    Post -- "resolve()" --> Idr
    Idr -- "인증 후에만" --> Ci
    Pre ==> Eng
    Post ==> Eng
    Pre -. "write()" .-> Resp
    Post -. "write()" .-> Resp

    Eng --> Plan
    Plan -- "all()" --> RP
    Eng --> R07
    Eng -- "evaluate()" --> DNE
    DNE -- "run() ×2" --> Run
    Run --> Nodes
    DNE --> VM
    Eng --> Pol

    Eng -. "publish(event)" .-> Sink
    Eng -. "recordSystemBlock()" .-> BRec
    Sink -. implements .- AEW
    BRec -. implements .- BS
    AEW --> EJR
    AEW -. 실패 시 .-> EFL
    BS --> SBW
    BS --> BRepo
    Adm -.-> BS
    Sch -.-> BRepo
```

`DetectionMetrics`와 알림(`CompositeAlertNotifier`)은 엔진, 평가기, 저장기가 함께 씁니다. 이 둘이 실패해도 요청에는 영향이 없습니다. 알림 흐름은 [알림](#알림)에 따로 정리했습니다.

## 요청 한 건이 지나가는 순서

```mermaid
sequenceDiagram
    autonumber
    participant F as PreAuthDetectionFilter
    participant A as 서비스 인증 로직
    participant I as PostAuthDetectionInterceptor
    participant E as DetectionEngine
    participant D as DualNodeEvaluator
    participant R as Redis 1·2호기
    participant P as DecisionPolicy
    participant S as Sink / BlockRecorder

    F->>F: aegis 비활성·제외 경로·제외 IP면 통과
    F->>E: evaluatePreAuth (IP, DEVICE)
    E->>D: evaluate(checks)
    par 노드별 50ms 타임아웃
        D->>R: EVALSHA evaluate.lua (1호기)
    and
        D->>R: EVALSHA evaluate.lua (2호기)
    end
    D-->>E: VerdictMerger로 엄격한 결과 병합
    E->>P: Decision 결정
    E--)S: publish(event) / recordSystemBlock() (비동기)
    E-->>F: Decision
    alt 거절이고 미룰 수 없음
        F-->>F: DetectionResponseWriter로 429/403
    else DEVICE만 걸린 THROTTLE (asDeferrable)
        F->>A: 결정을 미뤄 두고 진행
    end
    A->>I: 검증한 암호화 CI 전달 (요청 속성 또는 EncryptedCiResolver)
    I->>E: evaluatePostAuth (USER)
    E-->>I: Decision
    I-->>I: 미뤄 둔 결정과 비교해 엄격한 쪽으로 응답
```

### 1. PreAuthDetectionFilter

- `DetectionActivation`이 꺼져 있으면(탐지 테이블 없음) 아무것도 하지 않고 통과시킵니다.
- 헬스체크 같은 제외 경로나 제외 IP이면 `aegis.skip` 속성을 표시하고 바로 통과시킵니다.
- 그 밖의 요청은 `ClientIdentityResolver.resolvePreAuth()`로 클라이언트 IP, 디바이스 해시, 서비스가 지정한 헤더(`aegis.identity.required-headers`, `evidence-headers`)를 뽑습니다.
- 이 단계에서는 `EncryptedCiResolver`를 부르지 않습니다. 인증 전에 읽은 CI는 검증되지 않은 값이기 때문입니다.

### 2. DetectionEngine.evaluatePreAuth

- `CheckPlanner`가 `RuleProvider`의 현재 룰로 판정할 대상을 만듭니다.
  - IP 대상: R03, 상한은 TEMP_BLOCK
  - DEVICE 대상: R01·R02·R05·R06, 상한은 THROTTLE
- `ClientAnomalyRule`이 R07을 확인합니다. 필수 헤더가 빠지면 사유는 `MISSING_HEADER:<헤더 이름>`입니다.
  - 디바이스 ID가 있으면 DEVICE 대상에 R07 위반을 넣습니다.
  - 디바이스 ID가 없으면 사유를 요청 속성에 남겨 두고 판단을 인증 뒤로 미룹니다.

### 3. DualNodeEvaluator

- `DetectionScriptRunner.run()`을 쓰기 노드에 동시에 실행합니다. 노드마다 타임아웃은 50ms입니다.
- 쓰기 노드는 `NamedBeanRedisNodes`가 서비스의 연결 빈(`aegis.redis.write-connection-factories`에 적은 이름)으로 만듭니다. VIP 연결은 쓰지 않습니다.
- 키에는 서비스별 접두어(`DetectionKeyPrefix`, 기본 `aegis:{spring.application.name}:`)가 붙습니다.
- 각 노드는 `evaluate.lua` 한 번으로 다음을 원자적으로 끝냅니다.
  1. 차단 키 확인
  2. 카운트 증가
  3. 임계치 비교
  4. 단계 상승
  5. 차단 키 설정
- `VerdictMerger`가 성공한 노드들의 결과를 합치면서 더 엄격한 값을 고릅니다. 다만 증적을 남길 첫 위반(`Violation.recorded`)은 응답한 첫 쓰기 노드의 판단만 따라, 동시 요청이 노드마다 다른 순서로 세어져도 창마다 1건이 됩니다. 모든 노드가 실패하면 결과는 `MergedResult.failed()`이고, 요청은 통과합니다.

### 4. DecisionPolicy

- 대상별 결과를 `Decision`(ALLOW, WARN, 429, 403)으로 바꾸고, `strictest()`로 가장 엄격한 하나를 고릅니다.
- 처음으로 임계치를 넘은 위반만 `DetectionEvent`로 만들어 `sink.publish()`하고, 같은 이벤트로 `detected` 알림을 보냅니다.
- 이번 요청으로 TEMP/LONG 차단이 새로 생겼으면 `blockRecorder.recordSystemBlock()`을 호출하고 `blockStarted` 알림을 보냅니다.

### 5. 필터로 돌아온 뒤

- 결정이 거절이면 `DetectionResponseWriter`가 곧바로 429 또는 403 JSON을 씁니다.
- 예외로, DEVICE 대상만 걸린 속도 제한은 `asDeferrable()`로 표시해 인터셉터까지 미룹니다. 디바이스 ID는 위조할 수 있는 값이라 고객 판정과 합쳐서 최종 결정합니다.

### 6. 서비스 인증 로직

- 토큰을 검증한 뒤 암호화 CI를 넘깁니다. 방법은 둘 중 하나입니다.
  - 요청 속성 `aegis.encryptedCi`(이름은 `aegis.identity.encrypted-ci-attribute`로 변경 가능)에 넣습니다.
  - 서비스가 `EncryptedCiResolver` 빈을 하나 만들어, Spring Security 인증 정보 등에서 꺼내 줍니다.
- 여기서 401로 끊긴 요청도 1단계의 IP 카운트에는 이미 반영되어 있습니다.

### 7. PostAuthDetectionInterceptor

- `ClientIdentityResolver.resolve()`가 `EncryptedCiResolver`로 CI를 받아 HMAC 해시로 바꿉니다. 원문 CI는 저장하거나 로그에 남기지 않습니다.
- CI 해시로 USER 대상을 같은 방식으로 판정합니다. 대상 룰은 R01·R02·R04·R05·R06과 미뤄 둔 R07이고, 상한은 LONG_BLOCK입니다.
- 필터에서 미뤄 둔 결정과 비교해 더 엄격한 쪽을 최종 응답으로 씁니다.
- 고객도 디바이스도 없이 R07만 걸린 요청은 IP 단계를 올리지 않고, 그 요청 하나만 403으로 거절합니다.
- `aegis.web.user-check=manual`(1.1.0)이면 인터셉터는 USER 판정을 하지 않고, 미뤄 둔 DEVICE 제한과 IP 기준 R07만 처리합니다. USER 판정은 컨트롤러가 토큰 검증 직후 `AegisUserCheck.check(ci)`로 부르고, 결과(`AegisResult`)로 서비스가 직접 거절합니다. 요청당 한 번만 세고, 오류 시 고객 판정만 건너뜁니다.

### 8. 비동기 저장

- `AsyncEvidenceWriter`의 큐가 1초마다 또는 500건이 쌓일 때마다 `EvidenceJdbcRepository.insertBatch()`를 호출합니다. 저장에 실패하면 `EvidenceFallbackLog` 파일에 남깁니다.
- 증적에는 서비스가 지정한 헤더 값이 JSON으로 `CLIENT_HEADERS` 컬럼(최대 1000바이트)에 들어갑니다. `Authorization`·`Cookie` 같은 인증 헤더는 지정할 수 없습니다(기동 실패).
- 테이블 이름은 `DetectionTables`가 정합니다(`<스키마>.<접두어>EVENT`, 기본 접두어 `DTC_`).
- 시스템 차단 기록은 `SystemBlockWriter`가 요청 스레드 밖에서 `DTC_BLOCK`에 넣습니다.

## 기동 시 확인

`DetectionSchemaCheck`가 서비스의 DB 초기화(Flyway·Liquibase·`spring.sql.init`)가 끝난 뒤 실행됩니다.

```mermaid
flowchart LR
    S["DetectionSchemaCheck<br/>5개 테이블 · 사용 컬럼 SELECT ... WHERE 1=0"]
    S -- "모두 있음" --> On["활성"]
    S -- "테이블·컬럼 없음<br/>(권한 없음 포함)" --> Off["비활성<br/>ERROR 로그 · detectionInactive 알림<br/>재기동해야 다시 켜짐"]
    S -- "DB 접속 불가" --> Re["활성 유지<br/>60초마다 다시 확인"]
    Re -. 확인되면 .-> On
    Re -. 없다고 확인되면 .-> Off
```

비활성이면 `DetectionActivation`이 꺼지고 다음이 모두 멈춥니다.

- 필터·인터셉터 판정 (요청은 그대로 통과)
- Redis 호출, 주기 작업, 증적 쓰기, 룰 읽기
- 운영 API는 접근 검사를 통과한 호출에만 503 `DETECTION_INACTIVE`를 돌려줍니다.

함께 확인하는 것:

| 확인 | 결과 |
|---|---|
| 쓰기 연결 빈 이름 미설정 | 탐지를 끄고 WARN |
| 설정한 쓰기 연결 빈 이름이 없음 | 기동 실패 |
| DataSource 없음 | 판정은 하고 증적은 로그로만 남김, WARN |
| `aegis.jdbc.data-source`에 적은 빈이 없음 | 기동 실패 |
| 증적 헤더에 인증·쿠키 헤더 지정 | 기동 실패 |

## 알림

```mermaid
flowchart LR
    Src["엔진 · BlockService · RuleAdminService<br/>평가기 · 증적 저장 · 운영 감사 기록 · DetectionSchemaCheck"]
    Comp["CompositeAlertNotifier<br/>(빈 이름 detectionAlertNotifier)"]
    Log["LoggingAlertNotifier<br/>aegis.alert 로거 · 호출 스레드에서 바로"]
    Disp["AsyncAlertDispatcher<br/>aegis-alert 데몬 스레드 · 대기열 1000"]
    Host(["«interface» DetectionAlertNotifier<br/>«서비스» 구현 (예: 사내 알림 API 호출)"])

    Src --> Comp
    Comp --> Log
    Comp -. "서비스 구현이 있을 때만" .-> Disp
    Disp -. 비동기 .-> Host
```

- 서비스는 `DetectionAlertNotifier`의 필요한 메서드만 구현합니다. 모든 메서드에 빈 기본 구현이 있습니다.
- 서비스 구현이 없으면 알림 스레드를 만들지 않고 로그만 남깁니다.
- 서비스 구현은 요청 스레드가 아닌 `aegis-alert` 스레드에서 호출됩니다. 대기열이 차면 버리고 건수를 남기며, 구현이 던진 예외는 잡아서 WARN으로 남깁니다.
- 기동 중에 난 알림(예: `detectionInactive`)은 컨텍스트 기동이 끝날 때까지 기다렸다가 전달합니다.
- 종료할 때는 남은 알림을 최대 5초 동안 처리한 뒤 서비스 구현 빈이 소멸됩니다.

| 메서드 | 언제 |
|---|---|
| `detected` | 증적 이벤트가 기록될 때마다 |
| `blockStarted` | 시스템 차단(TEMP_BLOCK·LONG_BLOCK) 시작 |
| `manualBlockChanged` | 운영 API로 수동 차단·해제 |
| `ruleChanged` | 운영 API로 룰 변경 |
| `redisUnavailable` | Redis 쓰기 노드 전부 판정 실패(일부만 실패하면 로그·메트릭만) |
| `evidenceFallback` | 증적이 DB 대신 폴백 파일로 감 |
| `adminAuditFailed` | 운영자 작업 기록 실패 |
| `detectionInactive` | 테이블·컬럼이 없어 aegis 비활성 |

## 패키지별 역할

| 패키지 | 핵심 클래스 | 하는 일 |
|---|---|---|
| `web` | `PreAuthDetectionFilter`, `PostAuthDetectionInterceptor`, `AegisUserCheck`, `AegisResult` | 2단계 훅과 컨트롤러 안 고객 판정(manual). 예외는 잡아서 요청을 통과시킴(fail-open) |
| `core` | `SafeText`, `Stage`, `RuleId`, `ResponseCode` | 공통 타입. `SafeText`는 로그·증적에 남길 클라이언트 값에서 제어·줄바꿈·서식 문자를 지우고 바이트 길이로 자름 |
| `identity` | `DefaultClientIdentityResolver`, `EncryptedCiResolver`, `ClientHeaders`, `SubjectHasher`, `ClientIpResolver` | CI·디바이스 ID의 HMAC 해시, 서비스별 헤더 처리, 신뢰 프록시 기준 IP 추출 |
| `rule` | `JdbcRuleProvider`, `RuleAdminService`, `ClientAnomalyRule` | `DTC_RULE` 초기 데이터 적재·갱신·변경 이력, R07 판정 |
| `engine` | `DetectionEngine`, `CheckPlanner`, `DualNodeEvaluator`, `DetectionScriptRunner`, `NamedBeanRedisNodes`, `DetectionKeyPrefix`, `DecisionPolicy` | 판정 요청 구성, 쓰기 노드 병렬 Lua 실행, 결과 병합, 조치 결정 |
| `evidence` | `AsyncEvidenceWriter`, `EvidenceJdbcRepository`, `DetectionTables`, `DetectionDatabase`, `DetectionIdGenerator`, `SequenceIdGenerator`, `IdFormat`, `EvidenceFallbackLog`, `EvidenceReimporter` | 증적 저장, 테이블 이름·DataSource 선택, 키 채번(시퀀스, `aegis.jdbc.id`), 파일 폴백, 재적재 |
| `block` | `BlockService`, `SystemBlockWriter`, `BlockRedisWriter`, `BlockSyncJob` | 차단 이력, 수동 차단·해제, Oracle → Redis 복원 |
| `admin` | `DetectionAdminController`, `AdminAccessFilter`, `AdminAuditRepository` | 운영 API, IP·API 키·운영자 확인, 감사 기록 |
| `ops` | `DetectionActivation`, `DetectionSchemaCheck`, `CompositeAlertNotifier`, `AsyncAlertDispatcher`, `LoggingAlertNotifier`, `DetectionScheduler`, `DetectionMetrics`, `RedisJobLock`, `EvidencePurgeJob` | 활성 여부, 기동 시 테이블 확인, 알림, 주기 작업, 메트릭, 서버 간 중복 실행 방지 |
| `config` | `DetectionAutoConfiguration` 외 8개 자동 설정 | 조건부 빈 등록. 쓰기 연결 빈이나 DataSource가 없으면 그 기능만 빠지고 WARN |

## 요청과 별개로 도는 작업

aegis가 비활성이면 아래 작업은 모두 돌지 않습니다.

| 작업 | 주기 | 동작 |
|---|---|---|
| 룰 갱신 (`JdbcRuleProvider`) | 30초 | `DTC_RULE`을 다시 읽어 두 서버가 같은 룰을 쓰게 함. 실패하면 직전 값 유지 |
| 차단 동기화 (`BlockSyncJob`) | 60초 | 유효한 장기·수동 차단을 양쪽 Redis에 다시 씀. 차단 중 들어온 요청 수(hit)는 쓰기 노드 중 큰 값을 `DTC_BLOCK`에 반영 |
| 증적 기록 (`AsyncEvidenceWriter`) | 1초 또는 500건 | 큐를 비우며 배치 INSERT. 종료할 때 큐를 끝까지 비움 |
| 보관 기간 삭제 (`EvidencePurgeJob`) | 매일 03:30 | `RedisJobLock`으로 한 서버만 실행. 365일 지난 `DTC_EVENT`를 지운 뒤 감사 기록을 남김 |
| 테이블 재확인 (`DetectionSchemaCheck`) | 60초 | 기동 때 DB에 못 붙었을 때만. 결과가 나오면 멈춤 |

## 데모 앱과 실서버

데모 앱(`demo-app`)은 실서비스와 같은 모양으로 aegis를 씁니다.

| 데모 앱 | 하는 일 | 실서버에서는 |
|---|---|---|
| `RedisNodesConfig` | 연결 빈 3개(`redisConnectionFactory` VIP, `redisConnectionFactory1`·`2` 쓰기)를 만듦. aegis는 yml에 적은 `1`·`2`만 씀 | 공통 모듈이 만든 Redis 연결 빈. 이름만 yml에 적음 |
| `FakeAuthFilter` | 인증을 흉내 내 요청 속성에 암호화 CI를 넣음 | 서비스 인증 로직, 또는 `EncryptedCiResolver` 구현 |
| `LocalInfraConfig` | 내장 Redis 2대와 H2를 띄우고 `TB_DTC_` 접두어로 테이블을 만듦 | 실제 Redis·Oracle. DDL은 DBA가 접두어를 넣어 적용 |
