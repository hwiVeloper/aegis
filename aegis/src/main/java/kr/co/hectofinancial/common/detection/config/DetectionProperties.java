package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.identity.ClientHeaders;
import kr.co.hectofinancial.common.detection.identity.ClientIpResolver;
import kr.co.hectofinancial.common.detection.rule.RuleParams;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.Ordered;

@ConfigurationProperties("aegis")
public class DetectionProperties implements InitializingBean {

    private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(DetectionProperties.class);

    /** 탐지 기능 전체 사용 여부. false 이면 필터·인터셉터·스케줄러가 동작하지 않는다. */
    private boolean enabled = true;
    /** true 이면 규칙 모드와 무관하게 모든 규칙을 강제로 MONITOR(기록만, 차단·제한 없음)로 동작시킨다. */
    private boolean forceMonitor = false;
    /** 이 서버의 식별자. 증적의 SERVER_ID 와 폴백 파일 이름에 쓰인다. 비어 있으면 호스트 이름을 쓴다. 서버마다 다르게 지정한다. */
    private String serverId = "";
    /** CI·디바이스 ID 를 HMAC-SHA256 으로 해시할 비밀키. 탐지가 켜져 있으면 필수이며, 없으면 기동에 실패한다. 환경변수 등으로 주입한다. */
    private String hmacSecret;
    private Identity identity = new Identity();
    private Redis redis = new Redis();
    private Escalation escalation = new Escalation();
    private Exclusions exclusions = new Exclusions();
    /** 규칙별(R01~R07) 초기값. 일부만 지정하면 나머지는 기본값을 유지한다. 운영 중 변경은 관리 API/DB 가 우선한다. */
    private Map<RuleId, RuleSeed> rules = defaultRules();
    private boolean rulesMerged;
    private Evidence evidence = new Evidence();
    private Schedule schedule = new Schedule();
    private Admin admin = new Admin();
    private Web web = new Web();
    private Jdbc jdbc = new Jdbc();
    private Alert alert = new Alert();

    private static Map<RuleId, RuleSeed> defaultRules() {
        Map<RuleId, RuleSeed> m = new EnumMap<>(RuleId.class);
        m.put(RuleId.R01, new RuleSeed(10, 1, params(null, null, null, null, null, null, null)));
        m.put(RuleId.R02, new RuleSeed(300, 60, params(null, null, null, null, null, null, null)));
        m.put(RuleId.R03, new RuleSeed(600, 60, params(null, null, null, null, null, null, null)));
        m.put(RuleId.R04, new RuleSeed(2000, 86400, params(List.of(), null, null, null, null, null, null)));
        m.put(RuleId.R05, new RuleSeed(100, 600, params(List.of(), "id", 20, null, null, null, null)));
        m.put(RuleId.R06, new RuleSeed(0, 60, params(null, null, null, 20, 0.1, 2000L, null)));
        m.put(RuleId.R07, new RuleSeed(0, 60, params(null, null, null, null, null, null,
                List.of("curl", "python-requests", "python-urllib", "Go-http-client", "Java-http-client",
                        "Apache-HttpClient", "HeadlessChrome", "Selenium", "Playwright", "Puppeteer",
                        "PhantomJS", "wget", "Scrapy"))));
        return m;
    }

    /**
     * Spring binds each {@code rules.Rxx} entry as a fresh object, so a partial override would drop the seed
     * defaults. After binding, overlay the bound values on the defaults (unset numeric/params fields fall back;
     * an empty list in params falls back to the default list).
     */
    @Override
    public void afterPropertiesSet() {
        if (enabled) {
            validateExclusionIps();
            validateHeaders();
        }
        validateAdminBasePath();
        validateRetention();
        if (rulesMerged) {
            return;
        }
        Map<RuleId, RuleSeed> merged = defaultRules();
        rules.forEach((id, bound) -> {
            RuleSeed base = merged.get(id);
            merged.put(id, base == null ? bound : base.overlay(bound));
        });
        this.rules = merged;
        this.rulesMerged = true;
    }

    private static final java.util.regex.Pattern HEADER_TOKEN =
            java.util.regex.Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]+");
    private static final java.util.Set<String> SENSITIVE_HEADERS =
            java.util.Set.of("authorization", "cookie", "set-cookie", "proxy-authorization");

    /**
     * Header names must be RFC 7230 tokens; evidence headers must not be credentials or the device-id header (whose raw
     * value must only ever exist as a hash), nor the reserved {@link ClientHeaders#TRUNCATED_KEY} key. Required headers are only checked for presence, so they are unrestricted.
     */
    private void validateHeaders() {
        List<String> devices = nullSafe(identity.getDeviceIdHeader());
        if (devices.isEmpty()) {
            throw new IllegalStateException("aegis.identity.device-id-header must name at least one header");
        }
        java.util.Set<String> deviceLower = new java.util.HashSet<>();
        for (String d : devices) {
            checkToken("aegis.identity.device-id-header", d);
            deviceLower.add(d.toLowerCase(java.util.Locale.ROOT));
        }
        for (String h : nullSafe(identity.getRequiredHeaders())) {
            checkToken("aegis.identity.required-headers", h);
        }
        for (String h : nullSafe(identity.getEvidenceHeaders())) {
            checkToken("aegis.identity.evidence-headers", h);
            String lower = h.toLowerCase(java.util.Locale.ROOT);
            if (SENSITIVE_HEADERS.contains(lower) || deviceLower.contains(lower)) {
                throw new IllegalStateException("aegis.identity.evidence-headers must not contain '" + h
                        + "' (credential or device-id header; its value would be stored in clear)");
            }
            if (lower.equals(ClientHeaders.TRUNCATED_KEY)) {
                throw new IllegalStateException("aegis.identity.evidence-headers must not contain '" + h
                        + "' (reserved: marks a CLIENT_HEADERS value that was cut to fit)");
            }
        }
        if (nullSafe(identity.getRequiredHeaders()).isEmpty()) {
            LOG.info(identity.isRequireDeviceId()
                    ? "aegis.identity.required-headers is empty: R07 checks the User-Agent and the device-id header only"
                    : "aegis.identity.required-headers is empty: R07 checks the User-Agent only");
        }
    }

    private static List<String> nullSafe(List<String> l) {
        return l == null ? List.of() : l;
    }

    private static void checkToken(String property, String name) {
        if (name == null || !HEADER_TOKEN.matcher(name).matches()) {
            throw new IllegalStateException(property + " has an invalid HTTP header name '" + name
                    + "' (letters, digits and !#$%&'*+.^_`|~- only, no spaces)");
        }
    }

    /** M5: entries are single IPs (any notation, canonicalised) or CIDR blocks; a typo must fail fast. */
    private void validateExclusionIps() {
        try {
            ClientIpResolver.matcher(exclusions.getIps() == null ? List.of() : exclusions.getIps());
        } catch (RuntimeException e) {
            throw new IllegalStateException("aegis.exclusions.ips: " + e.getMessage());
        }
    }

    /** A retention below one day would let the purge job delete current evidence. */
    private void validateRetention() {
        if (evidence.getRetentionDays() < 1) {
            throw new IllegalStateException("aegis.evidence.retention-days must be >= 1 but was "
                    + evidence.getRetentionDays());
        }
    }

    /**
     * Fail fast on a misconfigured enabled admin API (R32): the path must start with "/", must not be "/" itself and
     * must already be in normalised form, because the filter, the controller mapping and the detection skip all
     * compare the same literal.
     */
    private void validateAdminBasePath() {
        if (!admin.isEnabled()) {
            return;
        }
        String p = admin.getBasePath();
        String problem = null;
        if (p == null || p.isBlank()) {
            problem = "must not be blank";
        } else if (!p.equals(p.trim())) {
            problem = "must not have leading or trailing whitespace";
        } else if (!p.startsWith("/")) {
            problem = "must start with '/'";
        } else if (p.equals("/")) {
            problem = "must not be '/' (it would cover the whole application)";
        } else if (p.endsWith("/") || p.contains("//")) {
            problem = "must not end with '/' or contain '//'";
        }
        if (problem != null) {
            throw new IllegalStateException("aegis.admin.base-path '" + p + "' " + problem
                    + " (or set aegis.admin.enabled=false)");
        }
    }

    private static RuleParams params(List<String> paths, String idVariable, Integer seq, Integer samples,
            Double cv, Long maxMeanMs, List<String> uaPatterns) {
        return new RuleParams(paths, idVariable, seq, samples, cv, maxMeanMs, uaPatterns, List.of());
    }

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public boolean isForceMonitor() { return forceMonitor; }
    public void setForceMonitor(boolean forceMonitor) { this.forceMonitor = forceMonitor; }
    public String getServerId() { return serverId; }
    public void setServerId(String serverId) { this.serverId = serverId; }
    public String getHmacSecret() { return hmacSecret; }
    public void setHmacSecret(String hmacSecret) { this.hmacSecret = hmacSecret; }
    public Identity getIdentity() { return identity; }
    public void setIdentity(Identity identity) { this.identity = identity; }
    public Redis getRedis() { return redis; }
    public void setRedis(Redis redis) { this.redis = redis; }
    public Escalation getEscalation() { return escalation; }
    public void setEscalation(Escalation escalation) { this.escalation = escalation; }
    public Exclusions getExclusions() { return exclusions; }
    public void setExclusions(Exclusions exclusions) { this.exclusions = exclusions; }
    public Map<RuleId, RuleSeed> getRules() { return rules; }
    public void setRules(Map<RuleId, RuleSeed> rules) { this.rules = rules; }
    public Evidence getEvidence() { return evidence; }
    public void setEvidence(Evidence evidence) { this.evidence = evidence; }
    public Schedule getSchedule() { return schedule; }
    public void setSchedule(Schedule schedule) { this.schedule = schedule; }
    public Web getWeb() { return web; }
    public void setWeb(Web web) { this.web = web; }
    public Admin getAdmin() { return admin; }
    public void setAdmin(Admin admin) { this.admin = admin; }
    public Jdbc getJdbc() { return jdbc; }
    public void setJdbc(Jdbc jdbc) { this.jdbc = jdbc; }
    public Alert getAlert() { return alert; }
    public void setAlert(Alert alert) { this.alert = alert; }

    /** 서비스가 구현한 {@code DetectionAlertNotifier} 를 호출하는 비동기 알림 처리({@code aegis.alert.*}). */
    public static class Alert {
        /** 서비스 알림 대기열 용량(실행 중 포함). 가득 차면 새 알림은 버리고 건수만 로그로 남긴다. */
        private int queueCapacity = 1000;
        /** 종료 시 남은 알림을 처리하기 위해 기다리는 최대 시간(ms). 넘으면 나머지는 버린다. */
        private long shutdownWaitMs = 5000;

        public int getQueueCapacity() { return queueCapacity; }
        public void setQueueCapacity(int v) { this.queueCapacity = v; }
        public long getShutdownWaitMs() { return shutdownWaitMs; }
        public void setShutdownWaitMs(long v) { this.shutdownWaitMs = v; }
    }

    /** 증적 DB 선택과 테이블 이름({@code aegis.jdbc.*}). */
    public static class Jdbc {
        /** Default of {@code table-prefix}; the only place the library spells the default table names. */
        public static final String DEFAULT_TABLE_PREFIX = "DTC_";

        /**
         * 다섯 테이블({@code <접두어>EVENT}, {@code BLOCK}, {@code RULE}, {@code RULE_HIST}, {@code ADMIN_AUDIT})의
         * 이름 접두어. {@code [A-Za-z][A-Za-z0-9_$#]*} 형식이고 19자 이하여야 한다(가장 긴 테이블 이름이 Oracle 의
         * 30바이트 안에 들도록). 어기면 기동에 실패한다.
         */
        private String tablePrefix = DEFAULT_TABLE_PREFIX;
        /**
         * 테이블 소유자(스키마). 예: {@code OWNER_NAME} 이면 {@code OWNER_NAME.<접두어>EVENT}. 비어 있으면 스키마 없이
         * 접속 계정의 기본 스키마를 쓴다. 접두어와 같은 식별자 규칙이며 30자 이하.
         */
        private String schema = "";
        /**
         * 탐지가 쓸 {@code DataSource} 빈 이름. 비어 있으면 유일한 {@code DataSource} 빈, 여러 개면 {@code @Primary}
         * 빈을 쓰고, 여러 개인데 {@code @Primary} 가 없으면 기동에 실패한다. 지정한 이름의 빈이 없으면(또는 탐지 자동
         * 구성보다 늦게 등록되면) 기동에 실패한다.
         */
        private String dataSource = "";
        /**
         * 기동 때 테이블 확인이 결론을 못 내면(예: DB 접속 불가) 탐지는 활성으로 두고 이 주기(ms)마다 다시 확인한다.
         * 테이블이 있으면 재확인을 멈추고, 없으면 재기동 전까지 비활성이 된다. 1 미만이면 기동에 실패한다.
         */
        private long schemaRecheckMs = 60_000;
        /** BLOCK, RULE_HIST, ADMIN_AUDIT 키 채번 형식(시퀀스). */
        private Id id = new Id();

        public String getTablePrefix() { return tablePrefix; }
        public void setTablePrefix(String v) { this.tablePrefix = v; }
        public String getSchema() { return schema; }
        public void setSchema(String v) { this.schema = v; }
        public String getDataSource() { return dataSource; }
        public void setDataSource(String v) { this.dataSource = v; }
        public long getSchemaRecheckMs() { return schemaRecheckMs; }
        public void setSchemaRecheckMs(long v) { this.schemaRecheckMs = v; }
        public Id getId() { return id; }
        public void setId(Id v) { this.id = v; }

        /**
         * 키 채번 형식({@code aegis.jdbc.id.*}). 키는 {@code 접두어 + 날짜 + 0 채운 시퀀스 번호}(예: {@code ABC20261214} +
         * {@code 0000000123})이고 길이는 40자 이하여야 한다. 여기 값이 공통 기본이고 {@code tables.<테이블>} 에서 테이블별로
         * 덮어쓴다. 잘못된 값이면 기동에 실패한다. 앱이 {@code DetectionIdGenerator} 빈을 등록하면 이 설정은 쓰지 않는다.
         */
        public static class Id {
            /** 키 앞에 붙일 고정 문자열({@code [A-Za-z0-9_-]}, 20자 이하). 비우면 없음. */
            private String prefix = "";
            /**
             * 접두어 뒤에 붙일 날짜 형식. {@code yyyy yy MM dd HH mm ss} 의 조합(예: {@code yyyyMMdd})이고 비우면 날짜 없음.
             * 앱 시계의 한국 시간 기준.
             */
            private String dateFormat = "";
            /** 시퀀스 번호 자리수(1~18). 왼쪽을 0 으로 채우고, 번호가 자리수를 넘으면 그 INSERT 는 실패한다. */
            private int digits = 10;
            /** 테이블별 덮어쓰기. */
            private IdTables tables = new IdTables();

            public String getPrefix() { return prefix; }
            public void setPrefix(String v) { this.prefix = v; }
            public String getDateFormat() { return dateFormat; }
            public void setDateFormat(String v) { this.dateFormat = v; }
            public int getDigits() { return digits; }
            public void setDigits(int v) { this.digits = v; }
            public IdTables getTables() { return tables; }
            public void setTables(IdTables v) { this.tables = v; }
        }

        /** 테이블별 키 형식. 적지 않은 항목은 {@code aegis.jdbc.id} 의 공통값을 쓴다. */
        public static class IdTables {
            /** BLOCK 테이블 키(BLOCK_ID). 기본 시퀀스 {@code <접두어>BL_SQ}. */
            private IdOverride block = new IdOverride();
            /** RULE_HIST 테이블 키(HIST_ID). 기본 시퀀스 {@code <접두어>RH_SQ}. */
            private IdOverride ruleHist = new IdOverride();
            /** ADMIN_AUDIT 테이블 키(AUDIT_ID). 기본 시퀀스 {@code <접두어>AA_SQ}. */
            private IdOverride adminAudit = new IdOverride();

            public IdOverride getBlock() { return block; }
            public void setBlock(IdOverride v) { this.block = v; }
            public IdOverride getRuleHist() { return ruleHist; }
            public void setRuleHist(IdOverride v) { this.ruleHist = v; }
            public IdOverride getAdminAudit() { return adminAudit; }
            public void setAdminAudit(IdOverride v) { this.adminAudit = v; }
        }

        /** 한 테이블의 키 형식. 비워 두면(null) 공통값. */
        public static class IdOverride {
            /** 이 테이블 키의 접두어. 빈 문자열이면 접두어 없음. */
            private String prefix;
            /** 이 테이블 키의 날짜 형식. 빈 문자열이면 날짜 없음. */
            private String dateFormat;
            /** 이 테이블 키의 시퀀스 번호 자리수(1~18). */
            private Integer digits;
            /**
             * 이 테이블이 쓸 시퀀스 이름(스키마 없이, {@code [A-Za-z][A-Za-z0-9_$#]*}, 30자 이하). 스키마는
             * {@code aegis.jdbc.schema} 를 따른다. 비우면 {@code <테이블 접두어>BL_SQ}·{@code RH_SQ}·{@code AA_SQ}.
             */
            private String sequence;

            public String getPrefix() { return prefix; }
            public void setPrefix(String v) { this.prefix = v; }
            public String getDateFormat() { return dateFormat; }
            public void setDateFormat(String v) { this.dateFormat = v; }
            public Integer getDigits() { return digits; }
            public void setDigits(Integer v) { this.digits = v; }
            public String getSequence() { return sequence; }
            public void setSequence(String v) { this.sequence = v; }
        }
    }

    public static class Identity {
        /** 암호화된 CI 를 담고 있는 HttpServletRequest 속성 이름. 호스트(인증 단계)가 이 속성에 넣어 주면 인증 후에 HMAC 해시로 변환해 사용한다. */
        private String encryptedCiAttribute = "aegis.encryptedCi";
        /**
         * 디바이스 ID 를 담은 요청 헤더 이름. 채널마다 헤더가 다르면(앱·웹뷰 등) 여러 개를 쉼표로 적는다. 요청마다 적은 순서대로
         * 보고 값이 있는 첫 헤더를 쓴다. 값은 HMAC 해시로만 쓰고 원문은 어디에도 남기지 않는다.
         */
        private List<String> deviceIdHeader = new ArrayList<>(List.of("X-Device-Id"));
        /**
         * true 면 device-id-header 중 값이 있는 헤더가 하나도 없는 요청을 R07 위반으로 본다(사유
         * {@code MISSING_HEADER:<헤더1>|<헤더2>...}). 채널마다 헤더가 달라 required-headers 에 디바이스 헤더를 넣을 수 없을 때
         * 쓴다. 헤더를 빼서 DEVICE 판정을 피하는 요청을 잡는다.
         */
        private boolean requireDeviceId = false;
        /**
         * R07 필수 헤더. 하나라도 없거나 비어 있으면 R07 위반(사유 {@code MISSING_HEADER:<이름>}). 있는지만 보고 값은
         * 저장하지 않는다. 비어 있으면(기본값) R07 은 User-Agent 만 검사한다.
         */
        private List<String> requiredHeaders = new ArrayList<>();
        /**
         * 값을 증적 EVENT.CLIENT_HEADERS 에 남길 헤더(제어·줄 구분·서식 문자 제거, 64바이트로 자름). Authorization, Cookie,
         * Set-Cookie, Proxy-Authorization, device-id-header 와 예약어 {@code _truncated} 는 넣을 수 없다(기동 실패).
         */
        private List<String> evidenceHeaders = new ArrayList<>();
        /** 신뢰하는 프록시/로드밸런서 CIDR 목록. 이 대역에서 온 요청만 X-Forwarded-For 를 해석해 실제 클라이언트 IP 를 구한다. */
        private List<String> trustedProxies = new ArrayList<>();

        public String getEncryptedCiAttribute() { return encryptedCiAttribute; }
        public void setEncryptedCiAttribute(String v) { this.encryptedCiAttribute = v; }
        public List<String> getRequiredHeaders() { return requiredHeaders; }
        public void setRequiredHeaders(List<String> v) { this.requiredHeaders = v; }
        public List<String> getEvidenceHeaders() { return evidenceHeaders; }
        public void setEvidenceHeaders(List<String> v) { this.evidenceHeaders = v; }
        public List<String> getDeviceIdHeader() { return deviceIdHeader; }
        public void setDeviceIdHeader(List<String> v) { this.deviceIdHeader = v; }
        public boolean isRequireDeviceId() { return requireDeviceId; }
        public void setRequireDeviceId(boolean v) { this.requireDeviceId = v; }
        public List<String> getTrustedProxies() { return trustedProxies; }
        public void setTrustedProxies(List<String> v) { this.trustedProxies = v; }
    }

    public static class Redis {
        /** Redis 노드 호출 타임아웃(ms). 초과하면 해당 노드는 건너뛰고(fail-open) 요청은 계속된다. */
        private long nodeTimeoutMs = 50;
        /**
         * 탐지가 쓸 서비스의 실 IP 쓰기용 {@code LettuceConnectionFactory} 빈 이름 목록(VIP/읽기용은 넣지 않는다).
         * 예: {@code redisConnectionFactory1, redisConnectionFactory2}. 비어 있으면 서비스가 {@code DetectionRedisNodes}
         * 빈을 정의하지 않는 한 탐지는 꺼진다.
         */
        private List<String> writeConnectionFactories = new ArrayList<>();
        /**
         * Redis 키 접두어(끝 구분자 포함). 지정하지 않으면 {@code aegis:<spring.application.name>:}
         * (애플리케이션 이름이 없으면 {@code aegis:}).
         */
        private String keyPrefix;

        public long getNodeTimeoutMs() { return nodeTimeoutMs; }
        public void setNodeTimeoutMs(long v) { this.nodeTimeoutMs = v; }
        public List<String> getWriteConnectionFactories() { return writeConnectionFactories; }
        public void setWriteConnectionFactories(List<String> v) { this.writeConnectionFactories = v; }
        public String getKeyPrefix() { return keyPrefix; }
        public void setKeyPrefix(String v) { this.keyPrefix = v; }
    }

    public static class Escalation {
        /**
         * 위반 누적 횟수가 이 값 이상이면 THROTTLE(요청 제한) 단계로 올린다. 위반 횟수는 ENFORCE 룰의 위반만 센다
         * (룰 윈도우마다 첫 위반 1회). MONITOR 룰의 위반은 단계를 올리지 않는다.
         */
        private int throttleAt = 2;
        /** 위반 누적 횟수가 이 값 이상이면 임시 차단(TEMP) 단계로 올린다. */
        private int tempBlockAt = 4;
        /** ENFORCE 위반 횟수를 누적하는 기간(초). */
        private long violationWindowSeconds = 3600;
        /** 임시 차단 지속 시간(초). */
        private long tempBlockSeconds = 600;
        /** 임시 차단이 이 횟수 이상 반복되면 장기 차단(LONG)으로 올린다. */
        private int longBlockAfterTemps = 3;
        /** 임시 차단 횟수를 누적하는 기간(초). */
        private long tempCountWindowSeconds = 86400;
        /** 장기 차단 지속 시간(초). */
        private long longBlockSeconds = 86400;

        public int getThrottleAt() { return throttleAt; }
        public void setThrottleAt(int v) { this.throttleAt = v; }
        public int getTempBlockAt() { return tempBlockAt; }
        public void setTempBlockAt(int v) { this.tempBlockAt = v; }
        public long getViolationWindowSeconds() { return violationWindowSeconds; }
        public void setViolationWindowSeconds(long v) { this.violationWindowSeconds = v; }
        public long getTempBlockSeconds() { return tempBlockSeconds; }
        public void setTempBlockSeconds(long v) { this.tempBlockSeconds = v; }
        public int getLongBlockAfterTemps() { return longBlockAfterTemps; }
        public void setLongBlockAfterTemps(int v) { this.longBlockAfterTemps = v; }
        public long getTempCountWindowSeconds() { return tempCountWindowSeconds; }
        public void setTempCountWindowSeconds(long v) { this.tempCountWindowSeconds = v; }
        public long getLongBlockSeconds() { return longBlockSeconds; }
        public void setLongBlockSeconds(long v) { this.longBlockSeconds = v; }
    }

    public static class Exclusions {
        /**
         * 탐지에서 제외할 경로. Spring {@code PathPattern} 문법이며 {@code **} 는 패턴 끝에만 쓸 수 있다(예:
         * {@code /actuator/**}). 기본값은 Actuator 와 /error.
         */
        private List<String> paths = new ArrayList<>(List.of("/actuator/**", "/error"));
        /** 탐지에서 제외할 클라이언트 IP 또는 CIDR 목록. 형식이 잘못되면 기동에 실패한다. */
        private List<String> ips = new ArrayList<>();
        /** 탐지에서 제외할 주체(CI/디바이스 HMAC 해시) 목록. */
        private List<String> subjectHashes = new ArrayList<>();

        public List<String> getPaths() { return paths; }
        public void setPaths(List<String> v) { this.paths = v; }
        public List<String> getIps() { return ips; }
        public void setIps(List<String> v) { this.ips = v; }
        public List<String> getSubjectHashes() { return subjectHashes; }
        public void setSubjectHashes(List<String> v) { this.subjectHashes = v; }
    }

    public static class RuleSeed {
        /** 규칙 사용 여부. 미지정 시 true. */
        private Boolean enabled;
        /** 규칙 동작 모드. 미지정 시 MONITOR(기록만). */
        private RuleMode mode;
        /**
         * 룰별 임계값. R01~R04 는 윈도우 안 요청 수(초과 시 위반, 0 이면 모든 요청이 위반), R05 는 윈도우 안 서로
         * 다른 ID 수(±1 연속 증감 임계는 {@code params.seqThreshold}). R06·R07 은 쓰지 않는다(0).
         */
        private Integer threshold;
        /**
         * 윈도우(초). R01~R05 는 고정 판정 윈도우. R06·R07 은 첫 위반 표식의 유지 시간으로, 그 안의 반복 위반은 위반
         * 횟수를 다시 올리지 않는다.
         */
        private Integer windowSeconds;
        /** 규칙별 추가 파라미터(경로 패턴, ID 변수, 순차 임계값, UA 패턴 등). */
        private RuleParams params;

        public RuleSeed() {
        }

        public RuleSeed(int threshold, int windowSeconds, RuleParams params) {
            this.enabled = true;
            this.mode = RuleMode.MONITOR;
            this.threshold = threshold;
            this.windowSeconds = windowSeconds;
            this.params = params;
        }

        RuleSeed overlay(RuleSeed o) {
            RuleSeed r = new RuleSeed();
            r.enabled = o.enabled != null ? o.enabled : enabled;
            r.mode = o.mode != null ? o.mode : mode;
            r.threshold = o.threshold != null ? o.threshold : threshold;
            r.windowSeconds = o.windowSeconds != null ? o.windowSeconds : windowSeconds;
            r.params = mergeParams(params, o.params);
            return r;
        }

        private static RuleParams mergeParams(RuleParams d, RuleParams o) {
            if (o == null) {
                return d;
            }
            if (d == null) {
                return o;
            }
            return new RuleParams(
                    list(o.pathPatterns(), d.pathPatterns()),
                    o.idVariable() != null ? o.idVariable() : d.idVariable(),
                    o.seqThreshold() != null ? o.seqThreshold() : d.seqThreshold(),
                    o.samples() != null ? o.samples() : d.samples(),
                    o.cvThreshold() != null ? o.cvThreshold() : d.cvThreshold(),
                    o.maxMeanMs() != null ? o.maxMeanMs() : d.maxMeanMs(),
                    list(o.userAgentPatterns(), d.userAgentPatterns()),
                    list(o.headerExemptPaths(), d.headerExemptPaths()));
        }

        private static List<String> list(List<String> o, List<String> d) {
            return o == null || o.isEmpty() ? d : o;
        }

        public boolean isEnabled() { return enabled == null || enabled; }
        public void setEnabled(boolean v) { this.enabled = v; }
        public RuleMode getMode() { return mode == null ? RuleMode.MONITOR : mode; }
        public void setMode(RuleMode v) { this.mode = v; }
        public int getThreshold() { return threshold == null ? 0 : threshold; }
        public void setThreshold(int v) { this.threshold = v; }
        public int getWindowSeconds() { return windowSeconds == null ? 0 : windowSeconds; }
        public void setWindowSeconds(int v) { this.windowSeconds = v; }
        public RuleParams getParams() { return params; }
        public void setParams(RuleParams v) { this.params = v; }
    }

    public static class Evidence {
        /** 증적(evidence) 비동기 기록 큐 용량. 가득 차면 폴백 파일로 넘긴다. */
        private int queueCapacity = 10000;
        /** DB 에 한 번에 기록하는 증적 배치 크기. */
        private int batchSize = 500;
        /** 증적 큐를 DB 로 비우는 주기(ms). */
        private long flushIntervalMs = 1000;
        /** DB 기록 실패 시 증적을 저장하는 폴백 파일 경로. 비어 있으면 {@code logs/detection-evidence-<serverId>.log}. */
        private String fallbackFile = "";
        /** 증적 기록 SQL 의 쿼리 타임아웃(초). */
        private int queryTimeoutSeconds = 10;
        /** 증적 보관 일수. 1 미만이면 기동에 실패한다. */
        private int retentionDays = 365;
        /** 각 서버가 자기 폴백 파일을 DB 로 다시 적재하는 주기(ms). 0 이하이면 재적재 작업을 등록하지 않는다. */
        private long reimportMs = 300_000;
        /** 시스템 차단 이력(BLOCK 행)을 요청 스레드 밖에서 기록하는 대기열 용량. 가득 차면 폴백 파일로 넘긴다. */
        private int blockQueueCapacity = 1000;

        public long getReimportMs() { return reimportMs; }
        public void setReimportMs(long v) { this.reimportMs = v; }
        public int getBlockQueueCapacity() { return blockQueueCapacity; }
        public void setBlockQueueCapacity(int v) { this.blockQueueCapacity = v; }
        public int getQueueCapacity() { return queueCapacity; }
        public void setQueueCapacity(int v) { this.queueCapacity = v; }
        public int getBatchSize() { return batchSize; }
        public void setBatchSize(int v) { this.batchSize = v; }
        public long getFlushIntervalMs() { return flushIntervalMs; }
        public void setFlushIntervalMs(long v) { this.flushIntervalMs = v; }
        public String getFallbackFile() { return fallbackFile; }
        public void setFallbackFile(String v) { this.fallbackFile = v; }
        public int getQueryTimeoutSeconds() { return queryTimeoutSeconds; }
        public void setQueryTimeoutSeconds(int v) { this.queryTimeoutSeconds = v; }
        public int getRetentionDays() { return retentionDays; }
        public void setRetentionDays(int v) { this.retentionDays = v; }
    }

    public static class Schedule {
        /** DB 의 규칙 설정을 다시 읽는 주기(ms). */
        private long ruleRefreshMs = 30000;
        /** DB 의 차단 목록을 Redis 와 동기화하는 주기(ms). */
        private long blockSyncMs = 60000;
        /** 보관 기간이 지난 증적을 지우는 주기. Spring cron(6필드)이며 JVM 기본 시간대로 해석한다. */
        private String purgeCron = "0 30 3 * * *";

        public long getRuleRefreshMs() { return ruleRefreshMs; }
        public void setRuleRefreshMs(long v) { this.ruleRefreshMs = v; }
        public long getBlockSyncMs() { return blockSyncMs; }
        public void setBlockSyncMs(long v) { this.blockSyncMs = v; }
        public String getPurgeCron() { return purgeCron; }
        public void setPurgeCron(String v) { this.purgeCron = v; }
    }

    public static class Web {
        /** 탐지 서블릿 필터의 순서. 값이 작을수록 먼저 실행된다. */
        private int filterOrder = Ordered.HIGHEST_PRECEDENCE + 10;
        /** 탐지 MVC 인터셉터의 순서(인증 이후 주체 확정 단계). */
        private int interceptorOrder = Ordered.LOWEST_PRECEDENCE - 100;
        /**
         * R39. true (default): a rejection caused only by a DEVICE throttle is parked until post-auth, so the USER
         * subject is counted too and a single-device attacker escalates to TEMP/LONG blocks on the account; requests
         * that never reach the interceptor (host-auth 401, unmapped URLs, non-DispatcherServlet endpoints) are not
         * throttled by DEVICE. false: DEVICE throttles are answered in the filter, before host authentication
         * (stronger against single-device token stuffing), but single-account single-device scraping never escalates
         * beyond THROTTLE.
         */
        private boolean deferDeviceThrottle = true;
        /**
         * 고객(USER) 판정을 어디서 할지. interceptor(기본): 인증 뒤 MVC 인터셉터가 EncryptedCiResolver 로 CI 를 찾아
         * 판정한다(1.0.0 동작). manual: 인터셉터는 고객 판정을 하지 않고, 서비스가 컨트롤러 안에서 토큰을 검증한 뒤
         * AegisUserCheck.check(encryptedCi) 를 불러 판정한다(인증을 핸들러 메서드 안에서 하는 구조용).
         */
        private UserCheck userCheck = UserCheck.INTERCEPTOR;

        public UserCheck getUserCheck() { return userCheck; }
        public void setUserCheck(UserCheck v) { this.userCheck = v == null ? UserCheck.INTERCEPTOR : v; }
        public boolean isDeferDeviceThrottle() { return deferDeviceThrottle; }
        public void setDeferDeviceThrottle(boolean v) { this.deferDeviceThrottle = v; }
        public int getFilterOrder() { return filterOrder; }
        public void setFilterOrder(int v) { this.filterOrder = v; }
        public int getInterceptorOrder() { return interceptorOrder; }
        public void setInterceptorOrder(int v) { this.interceptorOrder = v; }
    }

    /** Where the USER (customer) dimension is decided: {@code aegis.web.user-check}. */
    public enum UserCheck {
        /** The MVC interceptor resolves the CI with {@code EncryptedCiResolver} (1.0.0 behaviour). */
        INTERCEPTOR,
        /** The service calls {@code AegisUserCheck.check(encryptedCi)} inside the controller after authenticating. */
        MANUAL
    }

    public static class Admin {
        /** 관리 API 사용 여부. */
        private boolean enabled = true;
        /** 관리 API 기본 경로. '/' 로 시작하고 '/' 로 끝나지 않아야 하며, 잘못되면 기동에 실패한다. */
        private String basePath = "/internal/detection";
        /**
         * 관리 API 호출용 키(X-Admin-Api-Key 헤더). 허용 IP 검사가 먼저라 허용되지 않은 주소는 키와 무관하게 403 이다.
         * 비어 있으면 허용 IP 를 통과한 요청을 모두 401(ADMIN_KEY_NOT_CONFIGURED)로 거절한다.
         */
        private String apiKey;
        /**
         * 관리 API 호출을 허용할 IP 또는 CIDR 목록. API 키보다 먼저 검사하며 목록 밖 주소는 403 이다. 비어 있으면(기본값)
         * 모든 주소를 허용하고 API 키만으로 보호된다. 잘못된 항목이 하나라도 있으면 오류 로그 후 모든 클라이언트를 거절한다.
         */
        private List<String> allowedIps = new ArrayList<>();

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean v) { this.enabled = v; }
        public String getBasePath() { return basePath; }
        public void setBasePath(String v) { this.basePath = v; }
        public String getApiKey() { return apiKey; }
        public void setApiKey(String v) { this.apiKey = v; }
        public List<String> getAllowedIps() { return allowedIps; }
        public void setAllowedIps(List<String> v) { this.allowedIps = v; }
    }
}
