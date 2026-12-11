# 클래스 관계와 동작 흐름

요청은 필터와 인터셉터가 받고, `DetectionEngine`이 판정합니다. 판정 결과는 이벤트와 차단 기록으로 나뉘어 비동기로 Oracle에 저장됩니다.

이 문서는 `detection-core` 모듈의 실제 구현을 기준으로 정리했습니다. 전체 구조는 [ARCHITECTURE.md](ARCHITECTURE.md)를 보세요.

- 웹 계층은 판정을 엔진에 맡기고 응답만 씁니다.
- 엔진은 Redis와 Oracle을 직접 알지 못합니다.
  - Redis는 `DualNodeEvaluator`를 거쳐 접근합니다.
  - 저장은 `DetectionEventSink`와 `BlockRecorder` 인터페이스를 거칩니다.
- 그래서 계층마다 따로 테스트할 수 있고, 저장소에 장애가 나도 요청 처리는 영향을 받지 않습니다.

## 클래스 관계도

실선은 요청을 처리하는 동안 동기로 실행되는 경로입니다. 점선은 응답 작성, 비동기 저장, 운영 경로입니다.

```mermaid
flowchart TB
    subgraph web["web · identity"]
        Pre["PreAuthDetectionFilter<br/>인증 전 · IP/DEVICE"]
        Post["PostAuthDetectionInterceptor<br/>인증 후 · USER"]
        Idr["DefaultClientIdentityResolver<br/>SubjectHasher · ClientIpResolver"]
        Resp["DetectionResponseWriter<br/>429 / 403 JSON"]
    end

    subgraph engine["engine · rule"]
        Eng["DetectionEngine<br/>evaluatePreAuth / evaluatePostAuth"]
        Plan["CheckPlanner<br/>룰 → SubjectCheck"]
        RP["RuleProvider<br/>JdbcRuleProvider (30초 갱신)"]
        R07["ClientAnomalyRule<br/>R07 헤더·UA"]
        Pol["DecisionPolicy<br/>결과 → Decision"]
        DNE["DualNodeEvaluator<br/>병렬 실행 · 50ms 타임아웃"]
        VM["VerdictMerger<br/>노드 결과 중 엄격한 쪽"]
        Run["DetectionScriptRunner<br/>evaluate.lua · EVALSHA<br/>(Lettuce async)"]
        Nodes["DetectionRedisNodes<br/>쓰기 2 + 읽기(VIP) 1"]
    end

    subgraph store["evidence · block · admin · ops"]
        Sink(["«interface» DetectionEventSink"])
        BRec(["«interface» BlockRecorder"])
        AEW["AsyncEvidenceWriter<br/>큐 → 배치 INSERT"]
        EJR["EvidenceJdbcRepository"]
        EFL["EvidenceFallbackLog"]
        BS["BlockService<br/>수동 차단 · 해제"]
        SBW["SystemBlockWriter"]
        BRepo["BlockRepository · BlockRedisWriter"]
        Adm["AdminAccessFilter → DetectionAdminController<br/>→ RuleAdminService · AdminAuditRepository"]
        Sch["DetectionScheduler<br/>BlockSyncJob · 룰 갱신<br/>EvidencePurgeJob (RedisJobLock)"]
    end

    Pre -- "resolve()" --> Idr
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

`DetectionMetrics`와 `DetectionAlertNotifier`(`LoggingAlertNotifier`)는 엔진, 평가기, 저장기가 함께 씁니다. 이 둘이 실패해도 요청에는 영향이 없습니다.

## 요청 한 건이 지나가는 순서

```mermaid
sequenceDiagram
    autonumber
    participant F as PreAuthDetectionFilter
    participant A as 기존 인증 로직
    participant I as PostAuthDetectionInterceptor
    participant E as DetectionEngine
    participant D as DualNodeEvaluator
    participant R as Redis 1·2호기
    participant P as DecisionPolicy
    participant S as Sink / BlockRecorder

    F->>F: 제외 경로·IP면 detection.skip 표시 후 통과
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
    A->>I: detection.encryptedCi 설정
    I->>E: evaluatePostAuth (USER)
    E-->>I: Decision
    I-->>I: 미뤄 둔 결정과 비교해 엄격한 쪽으로 응답
```

### 1. PreAuthDetectionFilter

- 헬스체크 같은 제외 경로나 제외 IP이면 `detection.skip` 속성을 표시하고 바로 통과시킵니다.
- 그 밖의 요청은 `DefaultClientIdentityResolver`로 클라이언트 IP, 디바이스 해시, 앱 헤더를 뽑습니다. 이 시점에는 아직 고객 정보가 없습니다.

### 2. DetectionEngine.evaluatePreAuth

- `CheckPlanner`가 `RuleProvider`의 현재 룰로 판정할 대상을 만듭니다.
  - IP 대상: R03, 상한은 TEMP_BLOCK
  - DEVICE 대상: R01·R02·R05·R06, 상한은 THROTTLE
- `ClientAnomalyRule`이 R07을 확인합니다.
  - 디바이스 ID가 있으면 DEVICE 대상에 R07 위반을 넣습니다.
  - 디바이스 ID가 없으면 사유를 요청 속성에 남겨 두고 판단을 인증 뒤로 미룹니다.

### 3. DualNodeEvaluator

- `DetectionScriptRunner.run()`을 쓰기 노드 2대에 동시에 실행합니다. 노드마다 타임아웃은 50ms입니다.
- 각 노드는 `evaluate.lua` 한 번으로 다음을 원자적으로 끝냅니다.
  1. 차단 키 확인
  2. 카운트 증가
  3. 임계치 비교
  4. 단계 상승
  5. 차단 키 설정
- `VerdictMerger`가 성공한 노드들의 결과를 합치면서 더 엄격한 값을 고릅니다. 두 노드가 모두 실패하면 결과는 `MergedResult.failed()`이고, 요청은 통과합니다.

### 4. DecisionPolicy

- 대상별 결과를 `Decision`(ALLOW, WARN, 429, 403)으로 바꾸고, `strictest()`로 가장 엄격한 하나를 고릅니다.
- 처음으로 임계치를 넘은 위반만 `DetectionEvent`로 만들어 `sink.publish()`합니다.
- 이번 요청으로 TEMP/LONG 차단이 새로 생겼으면 `blockRecorder.recordSystemBlock()`을 호출하고 알림을 보냅니다.

### 5. 필터로 돌아온 뒤

- 결정이 거절이면 `DetectionResponseWriter`가 곧바로 429 또는 403 JSON을 씁니다.
- 예외로, DEVICE 대상만 걸린 속도 제한은 `asDeferrable()`로 표시해 인터셉터까지 미룹니다. 디바이스 ID는 위조할 수 있는 값이라 고객 판정과 합쳐서 최종 결정합니다.

### 6. 기존 인증 로직

- 토큰을 검증하고 암호화 CI를 `detection.encryptedCi` 속성에 넣습니다.
- 여기서 401로 끊긴 요청도 1단계의 IP 카운트에는 이미 반영되어 있습니다.

### 7. PostAuthDetectionInterceptor

- CI 해시로 USER 대상을 같은 방식으로 판정합니다. 대상 룰은 R01·R02·R04·R05·R06과 미뤄 둔 R07이고, 상한은 LONG_BLOCK입니다.
- 필터에서 미뤄 둔 결정과 비교해 더 엄격한 쪽을 최종 응답으로 씁니다.
- 고객도 디바이스도 없이 R07만 걸린 요청은 IP 단계를 올리지 않고, 그 요청 하나만 403으로 거절합니다.

### 8. 비동기 저장

- `AsyncEvidenceWriter`의 큐가 1초마다 또는 500건이 쌓일 때마다 `EvidenceJdbcRepository.insertBatch()`를 호출합니다. 저장에 실패하면 `EvidenceFallbackLog` 파일에 남깁니다.
- 시스템 차단 기록은 `SystemBlockWriter`가 요청 스레드 밖에서 `DTC_BLOCK`에 넣습니다.

## 패키지별 역할

| 패키지 | 핵심 클래스 | 하는 일 |
|---|---|---|
| `web` | `PreAuthDetectionFilter`, `PostAuthDetectionInterceptor` | 2단계 훅. 예외는 잡아서 요청을 통과시킴(fail-open) |
| `identity` | `DefaultClientIdentityResolver`, `SubjectHasher`, `ClientIpResolver` | CI·디바이스 ID의 HMAC 해시, 신뢰 프록시 기준 IP 추출 |
| `rule` | `JdbcRuleProvider`, `RuleAdminService`, `ClientAnomalyRule` | `DTC_RULE` 초기 데이터 적재·갱신·변경 이력, R07 판정 |
| `engine` | `DetectionEngine`, `CheckPlanner`, `DualNodeEvaluator`, `DetectionScriptRunner`, `DecisionPolicy` | 판정 요청 구성, Redis 2대 병렬 Lua 실행, 결과 병합, 조치 결정 |
| `evidence` | `AsyncEvidenceWriter`, `EvidenceJdbcRepository`, `EvidenceFallbackLog`, `EvidenceReimporter` | 증적 저장, 파일 폴백, 재적재 |
| `block` | `BlockService`, `SystemBlockWriter`, `BlockRedisWriter`, `BlockSyncJob` | 차단 이력, 수동 차단·해제, Oracle → Redis 복원 |
| `admin` | `DetectionAdminController`, `AdminAccessFilter`, `AdminAuditRepository` | 운영 API, API 키·운영자·IP 확인, 감사 기록 |
| `ops` | `DetectionScheduler`, `DetectionMetrics`, `LoggingAlertNotifier`, `RedisJobLock`, `EvidencePurgeJob` | 주기 작업, 메트릭, 알림, 서버 간 중복 실행 방지 |
| `config` | `DetectionAutoConfiguration` 외 6개 | 조건부 빈 등록. Redis 노드나 DataSource가 없으면 그 기능만 빠짐 |

## 요청과 별개로 도는 작업

| 작업 | 주기 | 동작 |
|---|---|---|
| 룰 갱신 (`JdbcRuleProvider`) | 30초 | `DTC_RULE`을 다시 읽어 두 서버가 같은 룰을 쓰게 함. 실패하면 직전 값 유지 |
| 차단 동기화 (`BlockSyncJob`) | 60초 | 유효한 장기·수동 차단을 양쪽 Redis에 다시 씀. 차단 중 들어온 요청 수(hit)를 `DTC_BLOCK`에 반영 |
| 증적 기록 (`AsyncEvidenceWriter`) | 1초 또는 500건 | 큐를 비우며 배치 INSERT. 종료할 때 큐를 끝까지 비움 |
| 보관 기간 삭제 (`EvidencePurgeJob`) | 매일 03:30 | `RedisJobLock`으로 한 서버만 실행. 365일 지난 `DTC_EVENT`를 지운 뒤 감사 기록을 남김 |

## 데모 앱과 실서버

데모 앱(`demo-app`)에서는 두 클래스가 실서버 구성 요소를 대신합니다.

| 데모 앱 클래스 | 하는 일 | 실서버에서 대신 들어갈 것 |
|---|---|---|
| `RedisNodesConfig` | 연결 3개로 `DetectionRedisNodes`를 만듦 | 공통 모듈의 Redis 빈 |
| `FakeAuthFilter` | 기존 인증을 흉내 냄 | 기존 인증 로직 |
