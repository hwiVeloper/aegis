package kr.co.hectofinancial.common.detection.evidence;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class DetectionEventTest {

    static final String EVIL = "x\r\nFORGED\u2028line\u202E\u001b[31m";

    static DetectionEvent hostile(String ua) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("X-App-Version", EVIL);
        DetectionEvent e = EvidenceTestData.withHeaders("ev-1", headers);
        return new DetectionEvent(e.eventId(), e.occurredAt(), e.serverId(), e.dimension(), e.subjectHash(),
                e.clientIp(), e.deviceHash(), e.clientHeaders(), ua, e.method(), "/p" + EVIL, e.ruleId(), e.ruleMode(),
                e.observed(), e.threshold(), e.prevStage(), e.newStage(), e.action(), e.wouldBeAction(), e.traceId(),
                "d" + EVIL);
    }

    private static boolean unsafe(int cp) {
        int t = Character.getType(cp);
        return Character.isISOControl(cp) || t == Character.LINE_SEPARATOR || t == Character.PARAGRAPH_SEPARATOR
                || t == Character.FORMAT;
    }

    @Test
    void toString_hasNoLineBreakOrControlCharacter() {
        String s = hostile("UA" + EVIL).toString();
        assertThat(s.codePoints().filter(DetectionEventTest::unsafe).toArray()).isEmpty();
        assertThat(s).doesNotContain("\nFORGED").contains("xFORGEDline[31m");
    }

    /** 1.1.0: the stored evidence (DB, fallback file, admin API) is as clean as the log line, not only toString. */
    @Test
    void fields_areSanitisedAtConstruction() {
        DetectionEvent e = hostile("UA\tpython" + EVIL);
        for (String v : new String[] {e.userAgent(), e.path(), e.detail()}) {
            assertThat(v.codePoints().filter(DetectionEventTest::unsafe).toArray()).as(v).isEmpty();
        }
        assertThat(e.userAgent()).isEqualTo("UApythonxFORGEDline[31m");
        assertThat(e.path()).isEqualTo("/pxFORGEDline[31m");
        assertThat(e.clientHeaders()).containsEntry("X-App-Version", "xFORGEDline[31m");
    }

    @Test
    void fields_areCappedAtTheirColumnWidth() {
        DetectionEvent e = hostile("u".repeat(2000));
        assertThat(e.userAgent().getBytes(StandardCharsets.UTF_8)).hasSize(512);
        DetectionEvent p = EvidenceTestData.withLong("l", "ua", "/" + "p".repeat(900), "d".repeat(600));
        assertThat(p.path().getBytes(StandardCharsets.UTF_8)).hasSize(512);
        assertThat(p.detail().getBytes(StandardCharsets.UTF_8)).hasSize(256);
    }

    @Test
    void nullFieldsStayNull() {
        DetectionEvent e = EvidenceTestData.event("n");
        DetectionEvent n = new DetectionEvent(e.eventId(), e.occurredAt(), e.serverId(), e.dimension(), e.subjectHash(),
                null, null, null, null, e.method(), e.path(), e.ruleId(), e.ruleMode(), e.observed(), e.threshold(),
                e.prevStage(), e.newStage(), e.action(), e.wouldBeAction(), null, null);
        assertThat(n.clientIp()).isNull();
        assertThat(n.userAgent()).isNull();
        assertThat(n.traceId()).isNull();
        assertThat(n.detail()).isNull();
    }

    @Test
    void toString_keepsEveryFieldInNameValueForm() {
        String s = EvidenceTestData.event("ev-2").toString();
        assertThat(s).startsWith("DetectionEvent[").endsWith("]")
                .contains("eventId=ev-2", "occurredAt=2026-12-10T01:02:03.456Z", "serverId=srv1", "dimension=USER",
                        "subjectHash=hash-u1", "clientIp=10.0.0.1", "deviceHash=dev-hash", "userAgent=UA/1.0",
                        "method=GET", "path=/api/x", "ruleId=R02", "ruleMode=ENFORCE", "observed=301.0",
                        "threshold=300.0", "prevStage=NORMAL", "newStage=WARN", "action=WARN",
                        "wouldBeAction=THROTTLE", "traceId=trace-1", "detail=detail");
    }

    @Test
    void toString_capsUserAgentAt512Bytes() {
        String s = hostile("u".repeat(2000)).toString();
        Matcher m = Pattern.compile("userAgent=(u+),").matcher(s);
        assertThat(m.find()).isTrue();
        assertThat(m.group(1).getBytes(StandardCharsets.UTF_8)).hasSize(512);
    }

    @Test
    void toString_showsHeadersAsSanitisedJson() {
        String s = hostile("ua").toString();
        assertThat(s).contains("clientHeaders={\"X-App-Version\":\"xFORGEDline[31m\"}");
        assertThat(EvidenceTestData.withHeaders("h", null).toString()).contains("clientHeaders=null");
    }
}
