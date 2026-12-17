# 알림 대상 원문 표시(SubjectLabeler) 설계 — aegis 1.2.0

## 의도
운영자가 사내 메신저 알림만 보고 "어느 고객(USER), 어느 디바이스(DEVICE)가 탐지·차단됐는지" 알아보고, 필요하면 차단을 풀 수 있어야 한다.
지금 알림의 `대상` 은 HMAC-SHA256 해시라 되돌릴 수 없다. 탐지 순간에는 요청 안에 원래 값이 있으므로 그때 서비스가 정한 표시 문자열을 만들어 알림에만 실어 보낸다.

## 목표
- 서비스가 `SubjectLabeler` 빈을 두면, USER·DEVICE 탐지(`detected`)와 자동 차단 시작(`blockStarted`) 알림에 표시 문자열이 함께 전달된다.
- 표시 문자열은 서비스 알림 구현체에만 간다. 증적 DB, Redis, aegis 자체 로그(`aegis.alert` 로거 포함)에는 들어가지 않는다.
- 빈이 없으면 지금과 완전히 같다(기존 알림 구현체도 그대로 동작).

## 비목표
- 해시를 원문으로 되돌리는 기능, 해시→원문 저장 테이블.
- 운영 API 수동 차단, 다른 서버에서 동기화된 차단, IP 차원의 표시 문자열(요청이 없거나 이미 원문).
- 원문 마스킹 정책(서비스가 labeler 안에서 정한다).

## 반목표 (이러면 실패)
- 원문이 증적·Redis·로그·예외 메시지에 새어 나간다.
- labeler 오류나 지연이 요청 판정을 바꾸거나 요청을 실패시킨다.
- 기존 서비스의 알림 구현체가 컴파일·동작이 깨진다.

## 접근 (검토한 것)
1. **표시 이름 훅(선택)** — 탐지 시점(요청 스레드)에 서비스 함수가 원래 값으로 표시 문자열을 만들고, 알림에만 별도 인자로 전달. 무작위 디바이스도 표시된다. 라이브러리 수정 필요.
2. 서비스만 수정, 해시→원문 매핑 테이블 — 라이브러리 무수정이지만 미등록 디바이스는 못 찾고, 되돌릴 수 있는 표가 생기며 일괄 계산·키 교체 관리가 필요.
3. `aegis.alert.raw-subject: true` 옵션 — 간단하지만 `check()` 에 암호화 CI 를 넘기는 서비스에선 CI 가 그대로 나간다. 서비스별 판단이 불가.

사용자가 1을 선택(2026-12-17).

## 설계
- 새 공개 인터페이스 `identity.SubjectLabeler`:
  `String label(Dimension dimension, String rawValue)` — USER·DEVICE 에서만 호출, null 이면 표시 없음.
- 원래 값:
  - DEVICE: `aegis.identity.device-id-header` 헤더 값.
  - USER(manual): `AegisUserCheck.check(...)` 에 넘긴 값. USER(interceptor): `EncryptedCiResolver` 가 돌려준 값.
  - `ClientIdentityResolver` 에 default 메서드 `rawSubject(HttpServletRequest, Dimension)` 추가(기본 null). 기본 구현이 위 값을 돌려준다.
- 엔진: `evaluatePreAuth`/`evaluatePostAuth` 에 원래 값 공급 함수를 받는 오버로드 추가(기존 시그니처는 "없음"으로 위임). 엔진은 알림을 낼 때만, 차원별 한 번만 labeler 를 부른다. 예외는 삼키고(표시 없음) 클래스 이름만 제한 로그.
- 알림 인터페이스 `DetectionAlertNotifier` 에 default 메서드 추가:
  `detected(DetectionEvent, String subjectLabel)` → 기본은 `detected(event)` 호출,
  `blockStarted(Dimension, String, Stage, RuleId, String subjectLabel)` → 기본은 기존 4인자 호출.
  합성 알림은 로깅 알림에는 기존 메서드(표시 없음), 서비스 알림에는 새 메서드를 부른다.
- `DetectionEvent`(증적 레코드)는 바꾸지 않는다.
- 자동 구성: `SubjectLabeler` 빈이 있으면 엔진에 넣는다(없으면 null).

## 빌더에게 남긴 것
- 오버로드·내부 헬퍼 이름, 테스트 구성.
- README 6장에 예시와 주의(메신저 보관, labeler 는 빠르게) 추가, 버전 1.2.0.
