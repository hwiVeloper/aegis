package kr.co.hectofinancial.common.detection.admin;

import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.BASE;
import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.KEY;
import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.auditDump;
import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.auditRows;
import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.call;
import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.get;
import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.post;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static kr.co.hectofinancial.common.detection.admin.AdminItSupport.raw;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.engine.Decision;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;
import kr.co.hectofinancial.common.detection.evidence.EvidenceJdbcRepository;
import kr.co.hectofinancial.common.detection.identity.SubjectHasher;
import kr.co.hectofinancial.common.detection.rule.RuleAdminService;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpMethod;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest(classes = AdminTestApp.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
        "aegis.hmac-secret=it-hmac-secret-0123456789",
        "aegis.admin.api-key=" + KEY,
        "aegis.admin.allowed-ips=127.0.0.1,10.20.0.0/16",
        "aegis.evidence.fallback-file=build/tmp/admin-it/fallback.log",
        "aegis.server-id=admin-it-srv"})
@AutoConfigureMockMvc
@org.springframework.test.annotation.DirtiesContext(classMode = org.springframework.test.annotation.DirtiesContext.ClassMode.AFTER_CLASS)
class DetectionAdminControllerIT {

    private static final String CI = "ENCCI-raw-Zm9vYmFy-0123";

    @Autowired MockMvc mvc;
    @Autowired SubjectHasher hasher;
    @Autowired EvidenceJdbcRepository events;
    @MockitoBean DetectionEngine engine;
    @MockitoSpyBean RuleAdminService ruleAdmin;
    final JdbcTemplate jdbc = new JdbcTemplate(DbTestSupport.dataSource());

    @BeforeEach
    void setUp() {
        DbTestSupport.truncateAll();
        RedisTestSupport.flushAll();
        when(engine.evaluatePreAuth(any(), any(), any(), any())).thenReturn(Decision.allow());
        when(engine.evaluatePostAuth(any(), any(), any(), any())).thenReturn(Decision.allow());
    }

    // ---- access control -------------------------------------------------------------------------------------

    @Test
    void noApiKey_401() throws Exception {
        mvc.perform(raw(BASE + "/rules").header("X-Operator-Id", "op").with(r -> {
            r.setRemoteAddr("127.0.0.1");
            return r;
        })).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
        mvc.perform(raw(BASE + "/rules").header("X-Admin-Api-Key", "wrong").header("X-Operator-Id", "op"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void missingOperator_401() throws Exception {
        mvc.perform(raw(BASE + "/rules").header("X-Admin-Api-Key", KEY).header("X-Operator-Id", "  "))
                .andExpect(status().isUnauthorized());
        mvc.perform(raw(BASE + "/rules").header("X-Admin-Api-Key", KEY)).andExpect(status().isUnauthorized());
    }

    @Test
    void ipNotAllowed_403_andCidrAllowed() throws Exception {
        mvc.perform(raw(BASE + "/rules").header("X-Admin-Api-Key", KEY).header("X-Operator-Id", "op")
                .with(r -> {
                    r.setRemoteAddr("192.168.9.9");
                    return r;
                })).andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FORBIDDEN"));
        mvc.perform(raw(BASE + "/rules").header("X-Admin-Api-Key", KEY).header("X-Operator-Id", "op")
                .with(r -> {
                    r.setRemoteAddr("10.20.7.7");
                    return r;
                })).andExpect(status().isOk());
        mvc.perform(raw(BASE + "/rules").header("X-Admin-Api-Key", KEY).header("X-Operator-Id", "op")
                .with(r -> {
                    r.setRemoteAddr("10.21.0.1");
                    return r;
                })).andExpect(status().isForbidden());
    }

    @Test
    void forwardedHeaderFromUntrustedPeerCannotSpoofAllowedIp() throws Exception {
        mvc.perform(raw(BASE + "/rules").header("X-Admin-Api-Key", KEY).header("X-Operator-Id", "op")
                .header("X-Forwarded-For", "127.0.0.1").with(r -> {
                    r.setRemoteAddr("192.168.9.9");
                    return r;
                })).andExpect(status().isForbidden());
    }

    @Test
    void adminPathIsNotEvaluatedByDetection_otherPathsAre() throws Exception {
        for (int i = 0; i < 5; i++) {
            mvc.perform(get("/rules")).andExpect(status().isOk());
        }
        verify(engine, never()).evaluatePreAuth(any(), any(), any(), any());
        verify(engine, never()).evaluatePostAuth(any(), any(), any(), any());
        mvc.perform(raw("/ping")).andExpect(status().isOk());
        verify(engine, times(1)).evaluatePreAuth(any(), any(), any(), any());
    }

    @Test
    void deniedAttempt_auditedAndThrottled() throws Exception {
        String longOp = "x".repeat(100);
        for (int i = 0; i < 4; i++) {
            mvc.perform(raw(BASE + "/blocks").header("X-Admin-Api-Key", "bad").header("X-Operator-Id", longOp)
                    .with(r -> {
                        r.setRemoteAddr("10.20.99.1");
                        return r;
                    })).andExpect(status().isUnauthorized());
        }
        List<Map<String, Object>> rows = auditRows(jdbc);
        assertThat(rows).hasSize(1);
        assertThat(rows.get(0)).containsEntry("ACTION_TYPE", "ACCESS_DENIED").containsEntry("CLIENT_IP", "10.20.99.1")
                .containsEntry("TARGET", BASE + "/blocks");
        assertThat((String) rows.get(0).get("OPERATOR_ID")).hasSize(64);
        // a different client address gets its own row
        mvc.perform(raw(BASE + "/blocks").header("X-Admin-Api-Key", KEY).header("X-Operator-Id", "o").with(r -> {
            r.setRemoteAddr("192.168.1.1");
            return r;
        })).andExpect(status().isForbidden());
        assertThat(auditRows(jdbc)).hasSize(2);
    }

    // ---- events ---------------------------------------------------------------------------------------------

    private DetectionEvent event(String subjectHash, Dimension d) {
        return new DetectionEvent(UUID.randomUUID().toString(), Instant.now().minus(5, ChronoUnit.MINUTES), "srv1",
                d, subjectHash, "10.0.0.1", "dev", java.util.Map.of("X-App-Version", "1.0", "X-Os-Version", "14"), "UA", "GET", "/api/x", RuleId.R02,
                RuleMode.ENFORCE, 301.0, 300.0, Stage.NORMAL, Stage.WARN, Action.WARN, Action.THROTTLE, "t", "d");
    }

    @Test
    void searchEvents_byEncryptedCi_matchesHash() throws Exception {
        events.insertBatch(List.of(event(hasher.hash(CI), Dimension.USER), event(hasher.hash("other"), Dimension.USER),
                event("10.0.0.1", Dimension.IP)));
        MvcResult r = mvc.perform(get("/events").header("X-Encrypted-Ci", CI)).andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items.length()").value(1))
                .andExpect(jsonPath("$.items[0].subjectHash").value(hasher.hash(CI))).andReturn();
        assertThat(r.getResponse().getContentAsString()).doesNotContain(CI).doesNotContain("encryptedCi");
        mvc.perform(get("/events")).andExpect(status().isOk()).andExpect(jsonPath("$.total").value(3));
        mvc.perform(get("/events?dimension=IP&subjectHash=10.0.0.1")).andExpect(jsonPath("$.total").value(1));
        mvc.perform(get("/events?ruleId=R03")).andExpect(jsonPath("$.total").value(0));
    }

    @Test
    void searchEvents_exposesClientHeadersObject_notLegacyFields() throws Exception {
        events.insertBatch(List.of(event("10.0.0.1", Dimension.IP)));
        mvc.perform(get("/events")).andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].clientHeaders['X-App-Version']").value("1.0"))
                .andExpect(jsonPath("$.items[0].clientHeaders['X-Os-Version']").value("14"))
                .andExpect(jsonPath("$.items[0].appVersion").doesNotExist())
                .andExpect(jsonPath("$.items[0].os").doesNotExist())
                .andExpect(jsonPath("$.items[0].osVersion").doesNotExist());
    }

    @Test
    void searchEvents_defaultWindowIs24h() throws Exception {
        DetectionEvent old = new DetectionEvent(UUID.randomUUID().toString(), Instant.now().minus(3, ChronoUnit.DAYS),
                "s", Dimension.IP, "10.0.0.9", null, null, null, null, null, null, RuleId.R01, null, null,
                null, null, null, null, null, null, null);
        events.insertBatch(List.of(old, event("10.0.0.1", Dimension.IP)));
        mvc.perform(get("/events")).andExpect(jsonPath("$.total").value(1));
        mvc.perform(get("/events?from=" + Instant.now().minus(10, ChronoUnit.DAYS))).andExpect(jsonPath("$.total")
                .value(2));
    }

    // ---- blocks ---------------------------------------------------------------------------------------------

    @Test
    void manualBlockAndRelease_fullCycle() throws Exception {
        MvcResult created = mvc.perform(post("/blocks", "{\"dimension\":\"USER\",\"encryptedCi\":\"" + CI
                + "\",\"durationMinutes\":60,\"reason\":\"fraud ring\"}")).andExpect(status().isCreated())
                .andExpect(jsonPath("$.subjectHash").value(hasher.hash(CI)))
                .andExpect(jsonPath("$.blockType").value("MANUAL_BLOCK"))
                .andExpect(jsonPath("$.createdBy").value("op-kim")).andReturn();
        assertThat(created.getResponse().getContentAsString()).doesNotContain(CI);
        String id = jdbc.queryForObject("SELECT BLOCK_ID FROM DTC_BLOCK", String.class);
        mvc.perform(get("/blocks?activeOnly=true")).andExpect(jsonPath("$.total").value(1));
        mvc.perform(get("/blocks").header("X-Encrypted-Ci", CI)).andExpect(jsonPath("$.total").value(1));
        mvc.perform(post("/blocks/" + id + "/release", "{\"reason\":\"false positive\"}")).andExpect(status().isOk())
                .andExpect(jsonPath("$.releasedBy").value("op-kim"));
        mvc.perform(get("/blocks?activeOnly=true")).andExpect(jsonPath("$.total").value(0));
        mvc.perform(get("/blocks?activeOnly=false")).andExpect(jsonPath("$.total").value(1));
    }

    @Test
    void releaseWithoutReason_400() throws Exception {
        mvc.perform(post("/blocks", "{\"dimension\":\"IP\",\"ip\":\"10.1.1.1\",\"reason\":\"r\"}"))
                .andExpect(status().isCreated());
        String id = jdbc.queryForObject("SELECT BLOCK_ID FROM DTC_BLOCK", String.class);
        mvc.perform(post("/blocks/" + id + "/release", "{}")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        mvc.perform(post("/blocks/" + id + "/release", "{\"reason\":\"  \"}")).andExpect(status().isBadRequest());
        mvc.perform(post("/blocks/" + id + "/release", "not json")).andExpect(status().isBadRequest());
        mvc.perform(call(HttpMethod.POST, "/blocks/" + id + "/release", null)).andExpect(status().isBadRequest());
    }

    @Test
    void doubleRelease_409_unknownId_404() throws Exception {
        mvc.perform(post("/blocks", "{\"dimension\":\"IP\",\"ip\":\"10.1.1.2\",\"reason\":\"r\"}"))
                .andExpect(status().isCreated());
        String id = jdbc.queryForObject("SELECT BLOCK_ID FROM DTC_BLOCK", String.class);
        mvc.perform(post("/blocks/" + id + "/release", "{\"reason\":\"ok\"}")).andExpect(status().isOk());
        mvc.perform(post("/blocks/" + id + "/release", "{\"reason\":\"again\"}")).andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("CONFLICT"));
        mvc.perform(post("/blocks/987654/release", "{\"reason\":\"ok\"}")).andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("NOT_FOUND"));
        mvc.perform(post("/blocks/abc/release", "{\"reason\":\"ok\"}")).andExpect(status().isNotFound());
    }

    @Test
    void releaseRejectsMalformedId() throws Exception {
        // ".." is left out: the servlet layer normalises it before the controller sees it
        for (String bad : List.of("a.b", "a".repeat(41), "a%20b", "%EA%B0%80")) {
            mvc.perform(post("/blocks/" + bad + "/release", "{\"reason\":\"ok\"}")).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        }
    }

    @Test
    void inputValidation_400() throws Exception {
        String hex = "a".repeat(64);
        String[] bad = {
                "{\"dimension\":\"USER\",\"subjectHash\":\"" + CI + "\",\"reason\":\"r\"}",           // raw CI as hash
                "{\"dimension\":\"USER\",\"subjectHash\":\"" + hex.toUpperCase() + "\",\"reason\":\"r\"}",
                "{\"dimension\":\"USER\",\"subjectHash\":\"" + hex + "\",\"encryptedCi\":\"x\",\"reason\":\"r\"}",
                "{\"dimension\":\"USER\",\"reason\":\"r\"}",
                "{\"dimension\":\"DEVICE\",\"encryptedCi\":\"x\",\"reason\":\"r\"}",
                "{\"dimension\":\"DEVICE\",\"reason\":\"r\"}",
                "{\"dimension\":\"IP\",\"reason\":\"r\"}",
                "{\"dimension\":\"IP\",\"ip\":\"not-an-ip\",\"reason\":\"r\"}",
                "{\"dimension\":\"IP\",\"ip\":\"1.2.3.4\",\"subjectHash\":\"" + hex + "\",\"reason\":\"r\"}",
                "{\"reason\":\"r\",\"ip\":\"1.2.3.4\"}",
                "{\"dimension\":\"BOGUS\",\"ip\":\"1.2.3.4\",\"reason\":\"r\"}",
                "{\"dimension\":\"IP\",\"ip\":\"1.2.3.4\"}",
                "{\"dimension\":\"IP\",\"ip\":\"1.2.3.4\",\"reason\":\"" + "가".repeat(200) + "\"}",       // 600 bytes
                "{\"dimension\":\"IP\",\"ip\":\"1.2.3.4\",\"reason\":\"r\",\"durationMinutes\":0}",
                "{\"dimension\":\"IP\",\"ip\":\"1.2.3.4\",\"reason\":\"r\",\"durationMinutes\":-5}",
                "{\"dimension\":\"IP\",\"ip\":\"1.2.3.4\",\"reason\":\"r\",\"durationMinutes\":6000000}",
                "{\"dimension\":\"IP\",\"ip\":\"1.2.3.4\",\"reason\":\"r\",\"durationMinutes\":9223372036854775807}"};
        for (String body : bad) {
            MvcResult r = mvc.perform(post("/blocks", body)).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_REQUEST")).andReturn();
            assertThat(r.getResponse().getContentAsString()).doesNotContain(CI);
        }
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Long.class)).isZero();
        for (String q : new String[] {"/events?size=0", "/events?size=201", "/events?size=abc", "/events?page=-1",
                "/events?from=yesterday", "/events?dimension=XX", "/events?ruleId=R99", "/events?action=NOPE",
                "/events?subjectHash=" + CI, "/events?encryptedCi=" + CI + "&subjectHash=" + hex,
                "/blocks?size=0", "/blocks?size=201", "/blocks?page=-1", "/blocks?subjectHash=" + CI,
                "/blocks?dimension=IP&subjectHash=nope", "/blocks?activeOnly=maybe",
                "/events?from=" + Instant.now() + "&to=" + Instant.now().minusSeconds(60)}) {
            MvcResult r = mvc.perform(get(q)).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_REQUEST")).andReturn();
            assertThat(r.getResponse().getContentAsString()).doesNotContain(CI);
        }
        mvc.perform(get("/events?size=200")).andExpect(status().isOk());
        assertThat(auditDump(jdbc)).doesNotContain(CI);
    }

    @Test
    void ipv6ManualBlock_storedCanonical_searchableByNonCanonical() throws Exception {
        mvc.perform(post("/blocks", "{\"dimension\":\"IP\",\"ip\":\"2001:0DB8:0:0:0:0:0:1\",\"reason\":\"r\"}"))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.subjectHash").value("2001:db8::1"));
        assertThat(jdbc.queryForObject("SELECT SUBJECT_HASH FROM DTC_BLOCK", String.class)).isEqualTo("2001:db8::1");
        mvc.perform(get("/blocks?dimension=IP&subjectHash=2001:DB8:0:0:0:0:0:1&activeOnly=true"))
                .andExpect(jsonPath("$.total").value(1));
        mvc.perform(post("/blocks", "{\"dimension\":\"IP\",\"ip\":\"::ffff:10.1.2.3\",\"reason\":\"r\"}"))
                .andExpect(jsonPath("$.subjectHash").value("10.1.2.3"));
    }

    // ---- rules ----------------------------------------------------------------------------------------------

    @Test
    void ruleUpdate_changesModeAndRecordsHistory() throws Exception {
        mvc.perform(get("/rules")).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(7));
        mvc.perform(call(HttpMethod.PUT, "/rules/R02", "{\"mode\":\"MONITOR\",\"threshold\":500,\"reason\":\"tune\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.mode").value("MONITOR"))
                .andExpect(jsonPath("$.threshold").value(500));
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_RULE_HIST WHERE RULE_ID='R02' AND CHANGED_BY='op-kim'",
                Long.class)).isEqualTo(1);
        mvc.perform(get("/rules")).andExpect(jsonPath("$[?(@.id=='R02')].mode").value("MONITOR"));
        mvc.perform(call(HttpMethod.PUT, "/rules/R02", "{\"threshold\":-1,\"reason\":\"x\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(call(HttpMethod.PUT, "/rules/R02", "{\"threshold\":5}")).andExpect(status().isBadRequest());
        mvc.perform(call(HttpMethod.PUT, "/rules/R02", "{\"reason\":\"nothing\"}")).andExpect(status().isBadRequest());
        mvc.perform(call(HttpMethod.PUT, "/rules/R99", "{\"threshold\":5,\"reason\":\"x\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void ruleList_showsAChangeMadeByAnotherServer_atOnce() throws Exception {
        mvc.perform(post("/rules/R07", "{\"params\":{\"userAgentPatterns\":[\"curl\"]},\"reason\":\"x\"}"))
                .andExpect(status().isOk());
        jdbc.update("UPDATE DTC_RULE SET PARAMS_JSON = ? WHERE RULE_ID = 'R07'",
                "{\"userAgentPatterns\":[\"curl\",\"Scrapy\"]}");   // what another server's update leaves
        mvc.perform(get("/rules")).andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.id=='R07')].params.userAgentPatterns[1]").value("Scrapy"));
    }

    @Test
    void ruleUpdate_viaPost_sameAsPut_forNetworksThatOnlyAllowGetAndPost() throws Exception {
        mvc.perform(post("/rules/R02", "{\"mode\":\"MONITOR\",\"threshold\":500,\"reason\":\"tune\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.mode").value("MONITOR"))
                .andExpect(jsonPath("$.threshold").value(500));
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_RULE_HIST WHERE RULE_ID='R02' AND CHANGED_BY='op-kim'",
                Long.class)).isEqualTo(1);
        mvc.perform(get("/rules")).andExpect(jsonPath("$[?(@.id=='R02')].mode").value("MONITOR"));
        mvc.perform(post("/rules/R02", "{\"threshold\":5}")).andExpect(status().isBadRequest());
        mvc.perform(post("/rules/R02", "{\"reason\":\"nothing\"}")).andExpect(status().isBadRequest());
        mvc.perform(post("/rules/R02", "{\"threshold\":5,\"reason\":\"x\"")) // unreadable body: fails before the controller
                .andExpect(status().isBadRequest());
        assertThat(auditRows(jdbc)).extracting(m -> m.get("ACTION_TYPE")).containsExactly("RULE_UPDATE",
                "RULE_LIST", "RULE_UPDATE", "RULE_UPDATE", "RULE_UPDATE");
        assertThat(auditRows(jdbc)).extracting(m -> m.get("RESULT")).containsExactly("OK", "OK", "INVALID",
                "INVALID", "INVALID");
    }

    @Test
    void ruleUpdate_viaPost_needsTheSameKeyOperatorAndIp() throws Exception {
        String body = "{\"threshold\":5,\"reason\":\"x\"}";
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(BASE + "/rules/R02")
                .contentType("application/json").content(body).header("X-Admin-Api-Key", "wrong")
                .header("X-Operator-Id", "op").with(r -> {
                    r.setRemoteAddr("127.0.0.1");
                    return r;
                })).andExpect(status().isUnauthorized());
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(BASE + "/rules/R02")
                .contentType("application/json").content(body).header("X-Admin-Api-Key", KEY)
                .header("X-Operator-Id", "op").with(r -> {
                    r.setRemoteAddr("192.168.9.9");
                    return r;
                })).andExpect(status().isForbidden());
        verify(ruleAdmin, never()).update(any(), any(), any(), any());
    }

    // ---- other ----------------------------------------------------------------------------------------------

    @Test
    void reimport_returnsResult() throws Exception {
        mvc.perform(post("/evidence/reimport", null)).andExpect(status().isOk())
                .andExpect(jsonPath("$.read").value(0)).andExpect(jsonPath("$.inserted").value(0))
                .andExpect(jsonPath("$.serverId").value("admin-it-srv"));
        assertThat(auditRows(jdbc)).extracting(m -> m.get("ACTION_TYPE")).containsExactly("REIMPORT");
    }

    @Test
    void unexpectedFailure_500_withoutExceptionMessage_andAudited() throws Exception {
        doThrow(new IllegalSecretException("jdbc:oracle://secret-host/ORCL pw=hunter2")).when(ruleAdmin)
                .update(any(), any(), any(), any());
        MvcResult r = mvc.perform(call(HttpMethod.PUT, "/rules/R02", "{\"threshold\":5,\"reason\":\"x\"}"))
                .andExpect(status().isInternalServerError()).andExpect(jsonPath("$.code").value("INTERNAL_ERROR"))
                .andReturn();
        assertThat(r.getResponse().getContentAsString()).doesNotContain("secret-host").doesNotContain("hunter2")
                .doesNotContain("IllegalSecretException");
        assertThat(auditRows(jdbc)).hasSize(1);
        assertThat(auditRows(jdbc).get(0)).containsEntry("ACTION_TYPE", "RULE_UPDATE").containsEntry("RESULT", "ERROR");
        assertThat(auditDump(jdbc)).doesNotContain("hunter2");
    }

    static class IllegalSecretException extends RuntimeException {
        IllegalSecretException(String m) {
            super(m);
        }
    }

    @Test
    void everyCallAudited_ciMasked() throws Exception {
        int calls = 0;
        mvc.perform(get("/events").header("X-Encrypted-Ci", CI));
        calls++;
        mvc.perform(post("/blocks", "{\"dimension\":\"USER\",\"encryptedCi\":\"" + CI + "\",\"reason\":\"r\"}"));
        calls++;
        mvc.perform(get("/blocks?activeOnly=true").header("X-Encrypted-Ci", CI));
        calls++;
        String id = jdbc.queryForObject("SELECT BLOCK_ID FROM DTC_BLOCK", String.class);
        mvc.perform(post("/blocks/" + id + "/release", "{\"reason\":\"done\"}"));
        calls++;
        mvc.perform(post("/blocks/" + id + "/release", "{\"reason\":\"twice\"}")); // 409
        calls++;
        mvc.perform(get("/rules"));
        calls++;
        mvc.perform(call(HttpMethod.PUT, "/rules/R03", "{\"threshold\":700,\"reason\":\"tune\"}"));
        calls++;
        mvc.perform(post("/evidence/reimport", null));
        calls++;
        mvc.perform(get("/events?size=0&encryptedCi=" + CI)); // binding/validation failure
        calls++;
        mvc.perform(get("/events?size=abc&encryptedCi=" + CI)); // type mismatch before the controller runs
        calls++;
        mvc.perform(post("/blocks", "{\"dimension\":\"USER\",\"encryptedCi\":\"" + CI + "\"")); // unreadable body
        calls++;
        List<Map<String, Object>> rows = auditRows(jdbc);
        assertThat(rows).hasSize(calls);
        assertThat(rows).extracting(m -> m.get("ACTION_TYPE")).containsExactly("EVENT_SEARCH", "MANUAL_BLOCK",
                "BLOCK_SEARCH", "RELEASE", "RELEASE", "RULE_LIST", "RULE_UPDATE", "REIMPORT", "EVENT_SEARCH",
                "EVENT_SEARCH", "MANUAL_BLOCK");
        assertThat(rows).extracting(m -> m.get("RESULT")).containsExactly("OK", "OK", "OK", "OK", "CONFLICT", "OK",
                "OK", "OK", "INVALID", "INVALID", "INVALID");
        assertThat(rows).allSatisfy(m -> {
            assertThat(m.get("OPERATOR_ID")).isEqualTo("op-kim");
            assertThat(m.get("CLIENT_IP")).isEqualTo("127.0.0.1");
            assertThat(m.get("CREATED_AT")).isNotNull();
        });
        assertThat(rows.get(0).get("PARAMS_SUMMARY").toString()).contains("encryptedCi=***");
        assertThat(rows.get(1).get("PARAMS_SUMMARY").toString()).contains("encryptedCi=***");
        assertThat(auditDump(jdbc)).doesNotContain(CI).doesNotContain("ENCCI");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK WHERE CREATE_REASON LIKE '%ENCCI%'",
                Long.class)).isZero();
    }

    // ---- R31 / R32 ------------------------------------------------------------------------------------------

    @Test
    void encryptedCiInQueryString_400_neverEchoedOrAudited_headerWorks() throws Exception {
        for (String url : new String[] {"/events?encryptedCi=" + CI, "/blocks?encryptedCi=" + CI}) {
            MvcResult r = mvc.perform(get(url)).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_REQUEST")).andReturn();
            assertThat(r.getResponse().getContentAsString()).doesNotContain(CI);
        }
        List<Map<String, Object>> rows = auditRows(jdbc);
        assertThat(rows).hasSize(2);
        assertThat(rows).allSatisfy(m -> {
            assertThat(m.get("RESULT")).isEqualTo("INVALID");
            assertThat(m.get("PARAMS_SUMMARY").toString()).contains("encryptedCi=***");
        });
        assertThat(auditDump(jdbc)).doesNotContain(CI);
        events.insertBatch(List.of(event(hasher.hash(CI), Dimension.USER)));
        mvc.perform(get("/events").header("X-Encrypted-Ci", CI)).andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(1));
    }

    @Test
    void ipNotAllowed_403_evenWithWrongOrMissingKey() throws Exception {
        for (String key : new String[] {"wrong", KEY}) {
            mvc.perform(raw(BASE + "/rules").header("X-Admin-Api-Key", key).header("X-Operator-Id", "op").with(r -> {
                r.setRemoteAddr("172.16.0.77");
                return r;
            })).andExpect(status().isForbidden());
        }
        mvc.perform(raw(BASE + "/rules").with(r -> {
            r.setRemoteAddr("172.16.0.77");
            return r;
        })).andExpect(status().isForbidden());
    }

    @Test
    void eventSearchCaps_windowAndOffset() throws Exception {
        Instant to = Instant.now();
        mvc.perform(get("/events?from=" + to.minus(32, ChronoUnit.DAYS) + "&to=" + to))
                .andExpect(status().isBadRequest());
        mvc.perform(get("/events?from=" + to.minus(32, ChronoUnit.DAYS))).andExpect(status().isBadRequest());
        mvc.perform(get("/events?from=" + to.minus(31, ChronoUnit.DAYS) + "&to=" + to)).andExpect(status().isOk());
        mvc.perform(get("/events?page=51&size=200")).andExpect(status().isBadRequest());
        mvc.perform(get("/events?page=50&size=200")).andExpect(status().isOk());
    }
}
