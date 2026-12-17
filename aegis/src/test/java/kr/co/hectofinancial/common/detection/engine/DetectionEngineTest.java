package kr.co.hectofinancial.common.detection.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.ResponseCode;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;
import kr.co.hectofinancial.common.detection.identity.ClientIdentity;
import kr.co.hectofinancial.common.detection.identity.ClientIpResolver;
import kr.co.hectofinancial.common.detection.identity.DefaultClientIdentityResolver;
import kr.co.hectofinancial.common.detection.identity.SubjectHasher;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.rule.ClientAnomalyRule;
import kr.co.hectofinancial.common.detection.rule.RequestPathMatcher;
import kr.co.hectofinancial.common.detection.rule.RuleDefinition;
import kr.co.hectofinancial.common.detection.rule.RuleParams;
import kr.co.hectofinancial.common.detection.rule.RuleProvider;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;

class DetectionEngineTest {
    private static final EscalationPolicy P = new EscalationPolicy(2, 4, 3600, 600, 3, 86400, 86400);
    private static final RequestInfo REQ = new RequestInfo("GET", "/api/accounts/42", "trace-1");

    private final RequestPathMatcher matcher = new RequestPathMatcher();
    private final DualNodeEvaluator evaluator = mock(DualNodeEvaluator.class);
    private final List<DetectionEvent> events = new ArrayList<>();
    private final BlockRecorder recorder = mock(BlockRecorder.class);
    private final DetectionAlertNotifier alert = mock(DetectionAlertNotifier.class);
    private final Clock clock = Clock.fixed(Instant.parse("2026-12-10T00:00:00Z"), ZoneOffset.UTC);
    private List<RuleDefinition> ruleList;

    @BeforeEach void setUp() {
        ruleList = rules(RuleMode.MONITOR, RuleMode.ENFORCE);
    }

    private static List<RuleDefinition> rules(RuleMode r07Mode, RuleMode others) {
        RuleParams none = new RuleParams(null, null, null, null, null, null, null, null);
        RuleParams lookup = new RuleParams(List.of("/api/lookup/**"), null, null, null, null, null, null, null);
        RuleParams enumP = new RuleParams(List.of("/api/accounts/{id}"), "id", 20, null, null, null, null, null);
        RuleParams r06 = new RuleParams(null, null, null, 20, 0.1, 2000L, null, null);
        RuleParams r07 = new RuleParams(null, null, null, null, null, null, List.of("curl"), List.of());
        return List.of(
                new RuleDefinition(RuleId.R01, true, others, 10, 1, none),
                new RuleDefinition(RuleId.R02, true, others, 300, 60, none),
                new RuleDefinition(RuleId.R03, true, others, 600, 60, none),
                new RuleDefinition(RuleId.R04, true, others, 2000, 86400, lookup),
                new RuleDefinition(RuleId.R05, true, others, 100, 600, enumP),
                new RuleDefinition(RuleId.R06, true, others, 0, 60, r06),
                new RuleDefinition(RuleId.R07, true, r07Mode, 0, 60, r07));
    }

    private DetectionEngine engine(boolean forceMonitor, Set<String> excluded) {
        return new DetectionEngine(provider(), matcher, new ClientAnomalyRule(matcher), evaluator, P, events::add,
                recorder, alert, clock, "srv-1", forceMonitor, excluded);
    }

    private DetectionEngine labelling(kr.co.hectofinancial.common.detection.identity.SubjectLabeler labeler) {
        return new DetectionEngine(provider(), matcher, new ClientAnomalyRule(matcher), evaluator, P, events::add,
                recorder, alert, clock, "srv-1", false, Set.of(),
                new kr.co.hectofinancial.common.detection.ops.DetectionMetrics(
                        new io.micrometer.core.instrument.simple.SimpleMeterRegistry()), labeler);
    }

    private RuleProvider provider() {
        RuleProvider provider = new RuleProvider() {
            @Override public RuleDefinition get(RuleId id) {
                return ruleList.stream().filter(r -> r.id() == id).findFirst().orElse(null);
            }

            @Override public List<RuleDefinition> all() {
                return ruleList;
            }
        };
        return provider;
    }

    private DetectionEngine engine() {
        return engine(false, Set.of());
    }

    private static ClientIdentity id(String user, String device, String ua) {
        return new ClientIdentity("9.9.9.9", user, device, java.util.Map.of("X-App-Version", "1.0"),
                device == null ? java.util.List.of("X-Device-Id") : java.util.List.of(), ua);
    }

    private static SubjectResult clean(String key) {
        return new SubjectResult(key, Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL, Stage.NORMAL, List.of());
    }

    private void evaluatorReturns(SubjectResult... rs) {
        when(evaluator.evaluate(anyLong(), anyList(), any())).thenReturn(new MergedResult(List.of(rs), 2));
    }

    @SuppressWarnings("unchecked")
    private List<SubjectCheck> sentChecks() {
        ArgumentCaptor<List<SubjectCheck>> cap = ArgumentCaptor.forClass(List.class);
        verify(evaluator).evaluate(anyLong(), cap.capture(), any());
        return cap.getValue();
    }

    private static List<RuleId> rulesOf(SubjectCheck sc) {
        return sc.checks().stream().map(CheckSpec::rule).toList();
    }

    @Test void preAuth_buildsIpAndDeviceChecks() {
        evaluatorReturns();
        engine().evaluatePreAuth(new RequestInfo("GET", "/api/other", "t"), id("u1", "dev1", "okhttp"), s -> { });
        List<SubjectCheck> checks = sentChecks();
        assertThat(checks).hasSize(2);
        SubjectCheck ip = checks.get(0);
        assertThat(ip.subjectKey()).isEqualTo("I:9.9.9.9");
        assertThat(ip.cap()).isEqualTo(Stage.TEMP_BLOCK);
        assertThat(rulesOf(ip)).containsExactly(RuleId.R03);
        SubjectCheck dev = checks.get(1);
        assertThat(dev.subjectKey()).isEqualTo("D:dev1");
        assertThat(dev.cap()).isEqualTo(Stage.THROTTLE);
        assertThat(rulesOf(dev)).containsExactly(RuleId.R01, RuleId.R02, RuleId.R06);
    }

    @Test void preAuth_noDevice_defersR07() {
        evaluatorReturns();
        AtomicReference<String> deferred = new AtomicReference<>();
        engine().evaluatePreAuth(REQ, id("u1", null, "curl/8.4"), deferred::set);
        assertThat(deferred.get()).isEqualTo("MISSING_HEADER:X-Device-Id");
        List<SubjectCheck> checks = sentChecks();
        assertThat(checks).hasSize(1);
        assertThat(checks.get(0).dimension()).isEqualTo(Dimension.IP);
        assertThat(checks.stream().flatMap(c -> c.checks().stream()).map(CheckSpec::type))
                .doesNotContain(CheckType.FLAG);
    }

    /** M2: with a device the R07 reason is counted for DEVICE now and also carried to post-auth for USER. */
    @Test void preAuth_deviceWithBadUa_addsFlagToDevice_andCarriesReasonToPostAuth() {
        evaluatorReturns();
        AtomicReference<String> deferred = new AtomicReference<>();
        engine().evaluatePreAuth(REQ, id("u1", "dev1", "curl/8.4"), deferred::set);
        assertThat(deferred.get()).isEqualTo("BAD_UA:curl");
        SubjectCheck dev = sentChecks().get(1);
        assertThat(rulesOf(dev)).contains(RuleId.R07);
    }

    /** M2: a logged-in curl bot with a device header escalates on USER too (once per request). */
    @Test void postAuth_userWithDevice_r07CountedOnceForUser() {
        evaluatorReturns();
        engine().evaluatePostAuth(REQ, id("u1", "dev1", "curl/8.4"), "BAD_UA:curl");
        List<SubjectCheck> checks = sentChecks();
        assertThat(checks).hasSize(1);
        assertThat(checks.get(0).dimension()).isEqualTo(Dimension.USER);
        assertThat(rulesOf(checks.get(0)).stream().filter(r -> r == RuleId.R07)).hasSize(1);
    }

    /** M2: without a user the DEVICE subject already counted R07 in pre-auth; no IP-only rejection on top. */
    @Test void postAuth_noUserWithDevice_r07NotRejectedIpOnly() {
        ruleList = rules(RuleMode.ENFORCE, RuleMode.ENFORCE);
        Decision d = engine().evaluatePostAuth(REQ, id(null, "dev1", "curl/8.4"), "BAD_UA:curl");
        assertThat(d).isEqualTo(Decision.allow());
        assertThat(events).isEmpty();
        verifyNoInteractions(evaluator);
    }

    @Test void postAuth_userGetsR04OnlyOnLookupPaths() {
        evaluatorReturns();
        DetectionEngine e = engine();
        e.evaluatePostAuth(new RequestInfo("GET", "/api/lookup/x", "t"), id("u1", "d", "okhttp"), null);
        SubjectCheck user = sentChecks().get(0);
        assertThat(user.subjectKey()).isEqualTo("U:u1");
        assertThat(user.cap()).isEqualTo(Stage.LONG_BLOCK);
        assertThat(rulesOf(user)).contains(RuleId.R04);
    }

    @Test void postAuth_nonLookupPath_noR04() {
        evaluatorReturns();
        engine().evaluatePostAuth(new RequestInfo("GET", "/api/other", "t"), id("u1", "d", "okhttp"), null);
        assertThat(rulesOf(sentChecks().get(0))).containsExactly(RuleId.R01, RuleId.R02, RuleId.R06);
    }

    @Test void postAuth_extractsEnumId() {
        evaluatorReturns();
        engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        CheckSpec r05 = sentChecks().get(0).checks().stream().filter(c -> c.rule() == RuleId.R05).findFirst()
                .orElseThrow();
        assertThat(r05.value()).isEqualTo("42");
        assertThat(r05.type()).isEqualTo(CheckType.ENUM);
        assertThat(r05.seqThreshold()).isEqualTo(20);
    }

    @Test void postAuth_ipOnlyR07Enforce_rejects403() {
        ruleList = rules(RuleMode.ENFORCE, RuleMode.ENFORCE);
        Decision d = engine().evaluatePostAuth(REQ, id(null, null, "curl/8"), "BAD_UA:curl");
        assertThat(d).isEqualTo(new Decision(Action.REJECT, ResponseCode.BLOCKED, 0));
        assertThat(events).hasSize(1);
        DetectionEvent ev = events.get(0);
        assertThat(ev.dimension()).isEqualTo(Dimension.IP);
        assertThat(ev.subjectHash()).isEqualTo("9.9.9.9");
        assertThat(ev.action()).isEqualTo(Action.REJECT);
        assertThat(ev.ruleId()).isEqualTo(RuleId.R07);
        assertThat(ev.detail()).isEqualTo("BAD_UA:curl");
        verifyNoInteractions(evaluator);
    }

    @Test void postAuth_ipOnlyR07Monitor_allowsWithMonitorEvent() {
        Decision d = engine().evaluatePostAuth(REQ, id(null, null, "curl/8"), "BAD_UA:curl");
        assertThat(d).isEqualTo(Decision.allow());
        assertThat(events).hasSize(1);
        assertThat(events.get(0).action()).isEqualTo(Action.MONITOR_ONLY);
    }

    @Test void postAuth_userWithDeferredR07_addsFlag() {
        evaluatorReturns();
        engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), "BAD_UA:curl");
        assertThat(rulesOf(sentChecks().get(0))).contains(RuleId.R07);
    }

    @Test void forceMonitor_allChecksNonEnforce() {
        evaluatorReturns();
        engine(true, Set.of()).evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        assertThat(sentChecks().get(0).checks()).allMatch(c -> !c.enforce());
    }

    @Test void evaluatorFailed_allows() {
        when(evaluator.evaluate(anyLong(), anyList(), any())).thenReturn(new MergedResult(List.of(), 0));
        assertThat(engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null)).isEqualTo(Decision.allow());
        assertThat(events).isEmpty();
    }

    @Test void firstViolation_publishesOneEvent_withAction() {
        evaluatorReturns(new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.WARN, List.of(
                new Violation(RuleId.R01, true, true, 11, 10),
                new Violation(RuleId.R02, true, false, 301, 300))));
        Decision d = engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        assertThat(d.action()).isEqualTo(Action.WARN);
        assertThat(events).hasSize(1);
        DetectionEvent ev = events.get(0);
        assertThat(ev.action()).isEqualTo(Action.WARN);
        assertThat(ev.ruleMode()).isEqualTo(RuleMode.ENFORCE);
        assertThat(ev.dimension()).isEqualTo(Dimension.USER);
        assertThat(ev.subjectHash()).isEqualTo("u1");
        assertThat(ev.prevStage()).isEqualTo(Stage.NORMAL);
        assertThat(ev.newStage()).isEqualTo(Stage.WARN);
        assertThat(ev.serverId()).isEqualTo("srv-1");
        assertThat(ev.traceId()).isEqualTo("trace-1");
        assertThat(ev.observed()).isEqualTo(11.0);
        assertThat(ev.detail()).isNull();
        verify(recorder, never()).recordSystemBlock(any(), any(), any(), any(), anyLong());
    }

    @Test void firstExcessOnlyOnAnotherNode_noEventNoAlert_butDecisionUnchanged() {
        evaluatorReturns(new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.NORMAL, Stage.THROTTLE, Stage.THROTTLE,
                List.of(new Violation(RuleId.R01, true, true, 12, 10, false))));
        Decision d = engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        assertThat(d.action()).isEqualTo(Action.THROTTLE);
        assertThat(events).isEmpty();
        verify(alert, never()).detected(any(), any());
    }

    @Test void monitorFirstCrossing_raisesDetectedOnce_withHashedEvent_noRawDeviceId() {
        ruleList = rules(RuleMode.MONITOR, RuleMode.MONITOR);
        SubjectResult crossing = new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL,
                Stage.THROTTLE, List.of(new Violation(RuleId.R01, false, true, 11, 10)));
        evaluatorReturns(crossing);
        engine().evaluatePostAuth(REQ, id("u1", "device-hash-1", "okhttp"), null);

        ArgumentCaptor<DetectionEvent> cap = ArgumentCaptor.forClass(DetectionEvent.class);
        verify(alert, times(1)).detected(cap.capture(), any());
        assertThat(cap.getValue()).isSameAs(events.get(0));
        assertThat(cap.getValue().ruleMode()).isEqualTo(RuleMode.MONITOR);
        assertThat(cap.getValue().subjectHash()).isEqualTo("u1");
        assertThat(cap.getValue().toString()).doesNotContain("raw-device-id");
    }

    @Test void sameWindowRepeatedExceed_noFurtherDetected() {
        ruleList = rules(RuleMode.MONITOR, RuleMode.MONITOR);
        SubjectResult repeat = new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL, Stage.NORMAL,
                List.of(new Violation(RuleId.R01, false, false, 12, 10)));
        evaluatorReturns(repeat);
        engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        assertThat(events).isEmpty();
        verify(alert, never()).detected(any(), any());
    }

    @Test void detectedAlertFailure_neverBreaksTheRequest() {
        ruleList = rules(RuleMode.MONITOR, RuleMode.MONITOR);
        evaluatorReturns(new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL, Stage.THROTTLE,
                List.of(new Violation(RuleId.R01, false, true, 11, 10))));
        org.mockito.Mockito.doThrow(new IllegalStateException("boom")).when(alert).detected(any(), any());
        assertThat(engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null)).isEqualTo(Decision.allow());
        assertThat(events).hasSize(1);
    }

    @Test void monitorViolation_eventHasWouldBeAction() {
        ruleList = rules(RuleMode.MONITOR, RuleMode.MONITOR);
        evaluatorReturns(new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL, Stage.THROTTLE,
                List.of(new Violation(RuleId.R01, false, true, 11, 10))));
        Decision d = engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        assertThat(d).isEqualTo(Decision.allow());
        assertThat(events.get(0).action()).isEqualTo(Action.MONITOR_ONLY);
        assertThat(events.get(0).wouldBeAction()).isEqualTo(Action.THROTTLE);
        assertThat(events.get(0).ruleMode()).isEqualTo(RuleMode.MONITOR);
    }

    @Test void escalationToTemp_recordsBlockAndAlerts() {
        evaluatorReturns(clean("I:9.9.9.9"), new SubjectResult("D:dev1", Stage.NORMAL, 0, Stage.THROTTLE,
                Stage.TEMP_BLOCK, Stage.TEMP_BLOCK, List.of(new Violation(RuleId.R01, true, true, 11, 10)),
                Stage.TEMP_BLOCK));
        Decision d = engine().evaluatePreAuth(REQ, id("u1", "dev1", "okhttp"), s -> { });
        assertThat(d).isEqualTo(new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED, 600));
        verify(recorder).recordSystemBlock(Dimension.DEVICE, "dev1", Stage.TEMP_BLOCK, RuleId.R01, 600_000L);
        verify(alert).blockStarted(Dimension.DEVICE, "dev1", Stage.TEMP_BLOCK, RuleId.R01, null);
    }

    // ---- subject labels for alerts (SubjectLabeler) -----------------------------------------------------

    private static java.util.function.Function<Dimension, String> raw(String user, String device) {
        return d -> d == Dimension.USER ? user : d == Dimension.DEVICE ? device : "9.9.9.9";
    }

    private void userCrossing() {
        ruleList = rules(RuleMode.MONITOR, RuleMode.MONITOR);
        evaluatorReturns(new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL, Stage.THROTTLE,
                List.of(new Violation(RuleId.R01, false, true, 11, 10))));
    }

    @Test void detected_carriesLabelFromRawValue_eventStaysHashed() {
        userCrossing();
        labelling((d, v) -> d + ":" + v).evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null, raw("cust-1", "dv"));
        ArgumentCaptor<DetectionEvent> cap = ArgumentCaptor.forClass(DetectionEvent.class);
        verify(alert).detected(cap.capture(), eq("USER:cust-1"));
        assertThat(cap.getValue().toString()).doesNotContain("cust-1");
        assertThat(events.get(0).toString()).doesNotContain("cust-1");
    }

    @Test void blockStarted_carriesLabel() {
        evaluatorReturns(clean("I:9.9.9.9"), new SubjectResult("D:dev1", Stage.NORMAL, 0, Stage.THROTTLE,
                Stage.TEMP_BLOCK, Stage.TEMP_BLOCK, List.of(new Violation(RuleId.R01, true, true, 11, 10)),
                Stage.TEMP_BLOCK));
        labelling((d, v) -> d + ":" + v).evaluatePreAuth(REQ, id("u1", "dev1", "okhttp"), s -> { },
                raw(null, "raw-dev"));
        verify(alert).blockStarted(Dimension.DEVICE, "dev1", Stage.TEMP_BLOCK, RuleId.R01, "DEVICE:raw-dev");
        verify(alert).detected(any(), eq("DEVICE:raw-dev"));
    }

    @Test void ipSubject_neverCallsLabeler() {
        List<Dimension> asked = new ArrayList<>();
        evaluatorReturns(new SubjectResult("I:9.9.9.9", Stage.NORMAL, 0, Stage.TEMP_BLOCK, Stage.TEMP_BLOCK,
                Stage.TEMP_BLOCK, List.of(new Violation(RuleId.R03, true, true, 601, 600)), Stage.TEMP_BLOCK));
        labelling((d, v) -> { asked.add(d); return "x"; })
                .evaluatePreAuth(REQ, id("u1", null, "okhttp"), s -> { }, raw("cust-1", "dv"));
        verify(alert).blockStarted(Dimension.IP, "9.9.9.9", Stage.TEMP_BLOCK, RuleId.R03, null);
        assertThat(asked).isEmpty();
    }

    @Test void unknownRawValue_neverCallsLabeler() {
        List<Dimension> asked = new ArrayList<>();
        userCrossing();
        labelling((d, v) -> { asked.add(d); return "x"; })
                .evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null, raw("  ", null));
        verify(alert).detected(any(), org.mockito.ArgumentMatchers.isNull());
        assertThat(asked).isEmpty();
    }

    @Test void label_stripsLineBreaksAndControlCharacters_andIsCapped() {
        userCrossing();
        labelling((d, v) -> v + "x".repeat(300))
                .evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null, raw("cust\n[AEGIS] fake\u0007", null));
        ArgumentCaptor<String> label = ArgumentCaptor.forClass(String.class);
        verify(alert).detected(any(), label.capture());
        assertThat(label.getValue()).startsWith("cust[AEGIS] fake").doesNotContain("\n").doesNotContain("\u0007");
        assertThat(label.getValue().getBytes(java.nio.charset.StandardCharsets.UTF_8)).hasSizeLessThanOrEqualTo(128);
    }

    @Test void labelerThrows_alertWithoutLabel_decisionUnchanged_messageNotLogged() {
        ch.qos.logback.classic.Logger log = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory
                .getLogger(DetectionEngine.class);
        ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> app =
                new ch.qos.logback.core.read.ListAppender<>();
        app.start();
        log.addAppender(app);
        try {
            userCrossing();
            Decision d = labelling((dim, v) -> { throw new IllegalStateException("secret-raw " + v); })
                    .evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null, raw("cust-1", null));
            assertThat(d).isEqualTo(Decision.allow());
            verify(alert).detected(any(), org.mockito.ArgumentMatchers.isNull());
            assertThat(app.list).anySatisfy(e -> assertThat(e.getFormattedMessage())
                    .contains("IllegalStateException"));
            assertThat(app.list).noneSatisfy(e -> assertThat(e.getFormattedMessage() + e.getThrowableProxy())
                    .contains("secret-raw"));
            assertThat(app.list).noneSatisfy(e -> assertThat(e.getFormattedMessage() + e.getThrowableProxy())
                    .contains("cust-1"));
        } finally {
            log.detachAppender(app);
        }
    }

    @Test void labelerThrowsError_alertWithoutLabel_blockStillRecorded_messageNotLogged() {
        ch.qos.logback.classic.Logger log = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory
                .getLogger(DetectionEngine.class);
        ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> app =
                new ch.qos.logback.core.read.ListAppender<>();
        app.start();
        log.addAppender(app);
        try {
            evaluatorReturns(clean("I:9.9.9.9"), new SubjectResult("D:dev1", Stage.NORMAL, 0, Stage.THROTTLE,
                    Stage.TEMP_BLOCK, Stage.TEMP_BLOCK, List.of(new Violation(RuleId.R01, true, true, 11, 10)),
                    Stage.TEMP_BLOCK));
            Decision d = labelling((dim, v) -> { throw new AssertionError("secret-raw " + v); })
                    .evaluatePreAuth(REQ, id("u1", "dev1", "okhttp"), s -> { }, raw(null, "raw-dev-9"));
            assertThat(d).isEqualTo(new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED, 600));
            verify(recorder).recordSystemBlock(Dimension.DEVICE, "dev1", Stage.TEMP_BLOCK, RuleId.R01, 600_000L);
            verify(alert).blockStarted(Dimension.DEVICE, "dev1", Stage.TEMP_BLOCK, RuleId.R01, null);
            assertThat(app.list).anySatisfy(e -> assertThat(e.getFormattedMessage()).contains("AssertionError"));
            assertThat(app.list).noneSatisfy(e -> assertThat(e.getFormattedMessage() + e.getThrowableProxy())
                    .contains("raw-dev-9"));
        } finally {
            log.detachAppender(app);
        }
    }

    @Test void labelComputedOncePerSubjectAndRequest() {
        java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        ruleList = rules(RuleMode.MONITOR, RuleMode.MONITOR);
        evaluatorReturns(new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.NORMAL, Stage.NORMAL, Stage.THROTTLE,
                List.of(new Violation(RuleId.R01, false, true, 11, 10),
                        new Violation(RuleId.R02, false, true, 301, 300))));
        labelling((d, v) -> "L" + calls.incrementAndGet())
                .evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null, raw("cust-1", null));
        verify(alert, times(2)).detected(any(), eq("L1"));
        assertThat(calls).hasValue(1);
    }

    @Test void noLabeler_labelIsNull_evenWithRawValues() {
        userCrossing();
        labelling(null).evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null, raw("cust-1", null));
        verify(alert).detected(any(), org.mockito.ArgumentMatchers.isNull());
    }

    @Test void reBlockAfterTempExpiry_recordsBlockAgain() {
        evaluatorReturns(new SubjectResult("I:9.9.9.9", Stage.NORMAL, 0, Stage.TEMP_BLOCK, Stage.TEMP_BLOCK,
                Stage.TEMP_BLOCK, List.of(new Violation(RuleId.R03, true, true, 601, 600)), Stage.TEMP_BLOCK));
        engine().evaluatePreAuth(REQ, id("u1", null, "okhttp"), s -> { });
        verify(recorder).recordSystemBlock(Dimension.IP, "9.9.9.9", Stage.TEMP_BLOCK, RuleId.R03, 600_000L);
        verify(alert).blockStarted(Dimension.IP, "9.9.9.9", Stage.TEMP_BLOCK, RuleId.R03, null);
    }

    @Test void alreadyBlocked_doesNotRecordAgain() {
        evaluatorReturns(new SubjectResult("I:9.9.9.9", Stage.TEMP_BLOCK, 5000, Stage.NORMAL, Stage.NORMAL,
                Stage.NORMAL, List.of()));
        Decision d = engine().evaluatePreAuth(REQ, id("u1", null, "okhttp"), s -> { });
        assertThat(d).isEqualTo(new Decision(Action.TEMP_BLOCK, ResponseCode.TEMPORARILY_BLOCKED, 5));
        verifyNoInteractions(recorder, alert);
    }

    // ---- R36: only a block this request created is recorded ----------------------------------------------

    /** Node A holds a MANUAL block (stage reported as 5), node B counts a fresh enforced violation. */
    @Test void blockOnOneNode_freshViolationOnOther_recordsNothing() {
        SubjectResult nodeA = new SubjectResult("U:u1", Stage.MANUAL_BLOCK, 5000, Stage.MANUAL_BLOCK,
                Stage.MANUAL_BLOCK, Stage.NORMAL, List.of(), Stage.NORMAL);
        SubjectResult nodeB = new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                List.of(new Violation(RuleId.R01, true, true, 11, 10)), Stage.NORMAL);
        SubjectResult merged = VerdictMerger.merge(List.of(new NodeResult("A", List.of(nodeA)),
                new NodeResult("B", List.of(nodeB)))).get(0);
        evaluatorReturns(merged);
        Decision d = engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        assertThat(d.code()).isEqualTo(ResponseCode.BLOCKED);
        verify(recorder, never()).recordSystemBlock(any(), any(), any(), any(), anyLong());
        verify(alert, never()).blockStarted(any(), any(), any(), any(), any());
    }

    @Test void tempBlockOnOneNode_freshViolationOnOther_recordsNothing() {
        SubjectResult nodeA = new SubjectResult("U:u1", Stage.TEMP_BLOCK, 5000, Stage.TEMP_BLOCK,
                Stage.TEMP_BLOCK, Stage.NORMAL, List.of(), Stage.NORMAL);
        SubjectResult nodeB = new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.THROTTLE, Stage.THROTTLE,
                Stage.NORMAL, List.of(new Violation(RuleId.R01, true, true, 11, 10)), Stage.NORMAL);
        evaluatorReturns(VerdictMerger.merge(List.of(new NodeResult("A", List.of(nodeA)),
                new NodeResult("B", List.of(nodeB)))).get(0));
        engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        verify(recorder, never()).recordSystemBlock(any(), any(), any(), any(), anyLong());
    }

    @Test void oneNodeCreatesTemp_recordsTempWithTempTtl() {
        SubjectResult nodeA = new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.THROTTLE, Stage.TEMP_BLOCK,
                Stage.NORMAL, List.of(new Violation(RuleId.R01, true, true, 11, 10)), Stage.TEMP_BLOCK);
        SubjectResult nodeB = new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.NORMAL,
                List.of(new Violation(RuleId.R01, true, true, 11, 10)), Stage.NORMAL);
        evaluatorReturns(VerdictMerger.merge(List.of(new NodeResult("A", List.of(nodeA)),
                new NodeResult("B", List.of(nodeB)))).get(0));
        engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        verify(recorder).recordSystemBlock(Dimension.USER, "u1", Stage.TEMP_BLOCK, RuleId.R01, 600_000L);
        verify(alert).blockStarted(Dimension.USER, "u1", Stage.TEMP_BLOCK, RuleId.R01, null);
    }

    @Test void createdLong_recordsLongWithLongTtl() {
        evaluatorReturns(new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.THROTTLE, Stage.LONG_BLOCK,
                Stage.NORMAL, List.of(new Violation(RuleId.R02, true, true, 301, 300)), Stage.LONG_BLOCK));
        engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        verify(recorder).recordSystemBlock(Dimension.USER, "u1", Stage.LONG_BLOCK, RuleId.R02, 86_400_000L);
    }

    @Test void createdManual_neverRecorded() {
        evaluatorReturns(new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.THROTTLE, Stage.MANUAL_BLOCK,
                Stage.NORMAL, List.of(new Violation(RuleId.R02, true, true, 301, 300)), Stage.MANUAL_BLOCK));
        engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        verify(recorder, never()).recordSystemBlock(any(), any(), any(), any(), anyLong());
    }

    /** A stale TEMP stage without a created key (block key expired, vc still high) is not a new block. */
    @Test void staleBlockStage_withoutCreated_notRecorded() {
        evaluatorReturns(new SubjectResult("U:u1", Stage.NORMAL, 0, Stage.TEMP_BLOCK, Stage.TEMP_BLOCK,
                Stage.NORMAL, List.of(new Violation(RuleId.R01, true, true, 11, 10)), Stage.NORMAL));
        engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null);
        verify(recorder, never()).recordSystemBlock(any(), any(), any(), any(), anyLong());
    }

    @Test void excludedSubject_skipsRedis() {
        Decision d = engine(false, Set.of("9.9.9.9", "dev1")).evaluatePreAuth(REQ, id("u1", "dev1", "okhttp"),
                s -> { });
        assertThat(d).isEqualTo(Decision.allow());
        verifyNoInteractions(evaluator);
    }

    @Test void invalidPathPattern_skipsOnlyThatRule() {
        ruleList = new ArrayList<>(ruleList);
        ruleList.set(4, new RuleDefinition(RuleId.R05, true, RuleMode.ENFORCE, 100, 600,
                new RuleParams(List.of("/api/{id"), "id", 20, null, null, null, null, null)));
        evaluatorReturns();
        assertThat(engine().evaluatePostAuth(REQ, id("u1", "d", "okhttp"), null)).isEqualTo(Decision.allow());
        assertThat(rulesOf(sentChecks().get(0))).containsExactly(RuleId.R01, RuleId.R02, RuleId.R06);
    }

    @Test void invalidPathPattern_preAuthStillSendsIpAndDevice() {
        ruleList = new ArrayList<>(ruleList);
        ruleList.set(4, new RuleDefinition(RuleId.R05, true, RuleMode.ENFORCE, 100, 600,
                new RuleParams(List.of("/api/{id"), "id", 20, null, null, null, null, null)));
        ruleList.set(6, new RuleDefinition(RuleId.R07, true, RuleMode.MONITOR, 0, 60,
                new RuleParams(null, null, null, null, null, null, List.of("curl"), List.of("/web/{x"))));
        evaluatorReturns();
        engine().evaluatePreAuth(REQ, id("u1", "dev1", "okhttp"), s -> { });
        List<SubjectCheck> checks = sentChecks();
        assertThat(checks).hasSize(2);
        assertThat(rulesOf(checks.get(0))).containsExactly(RuleId.R03);
        assertThat(rulesOf(checks.get(1))).containsExactly(RuleId.R01, RuleId.R02, RuleId.R06);
    }

    @Test void disabledRules_subjectStillSent_manualBlockEnforced() {
        ruleList = new ArrayList<>(ruleList);
        ruleList.set(2, new RuleDefinition(RuleId.R03, false, RuleMode.ENFORCE, 600, 60,
                new RuleParams(null, null, null, null, null, null, null, null)));
        evaluatorReturns(new SubjectResult("I:9.9.9.9", Stage.MANUAL_BLOCK, 3000, Stage.NORMAL, Stage.NORMAL,
                Stage.NORMAL, List.of()));
        Decision d = engine().evaluatePreAuth(REQ, id("u1", null, "okhttp"), s -> { });
        List<SubjectCheck> checks = sentChecks();
        assertThat(checks).hasSize(1);
        assertThat(checks.get(0).subjectKey()).isEqualTo("I:9.9.9.9");
        assertThat(checks.get(0).checks()).isEmpty();
        assertThat(d).isEqualTo(new Decision(Action.MANUAL_BLOCK, ResponseCode.BLOCKED, 3));
    }

    @Test void ipOnlyR07_dedupesEventsWithinWindow() {
        ruleList = rules(RuleMode.ENFORCE, RuleMode.ENFORCE);
        DetectionEngine e = engine();
        Decision d1 = e.evaluatePostAuth(REQ, id(null, null, "curl/8"), "BAD_UA:curl");
        Decision d2 = e.evaluatePostAuth(REQ, id(null, null, "curl/8"), "BAD_UA:curl");
        assertThat(d1.rejects()).isTrue();
        assertThat(d2.rejects()).isTrue();
        assertThat(events).hasSize(1);
        e.evaluatePostAuth(REQ, id(null, null, "curl/8"), "MISSING_HEADER:X-Device-Os");
        assertThat(events).hasSize(2);
    }

    @Test void eventNeverContainsRawCi() {
        SubjectHasher hasher = new SubjectHasher("secret");
        DetectionProperties.Identity props = new DetectionProperties.Identity();
        DefaultClientIdentityResolver resolver =
                new DefaultClientIdentityResolver(hasher, new ClientIpResolver(List.of()), props);
        MockHttpServletRequest http = new MockHttpServletRequest();
        http.setRemoteAddr("203.0.113.9");
        http.setAttribute(props.getEncryptedCiAttribute(), "enc-ci-raw");
        http.addHeader(props.getDeviceIdHeader().get(0), "raw-device-123");
        http.addHeader("User-Agent", "okhttp");
        ClientIdentity ident = resolver.resolve(http);
        evaluatorReturns(
                new SubjectResult("I:203.0.113.9", Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.WARN,
                        List.of(new Violation(RuleId.R03, true, true, 601, 600))),
                new SubjectResult("D:" + ident.deviceHash(), Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.WARN,
                        List.of(new Violation(RuleId.R01, true, true, 11, 10))),
                new SubjectResult("U:" + ident.userHash(), Stage.NORMAL, 0, Stage.NORMAL, Stage.WARN, Stage.WARN,
                        List.of(new Violation(RuleId.R01, true, true, 11, 10),
                                new Violation(RuleId.R07, true, true, 1, 0))));
        DetectionEngine e = engine();
        e.evaluatePreAuth(new RequestInfo("GET", "/api/other", "t"), ident, s -> { });
        e.evaluatePostAuth(new RequestInfo("GET", "/api/other", "t"), ident, "BAD_UA:curl");
        assertThat(events).hasSizeGreaterThanOrEqualTo(3);
        for (DetectionEvent ev : events) {
            for (Object field : List.of(ev.eventId(), ev.subjectHash(), String.valueOf(ev.clientIp()),
                    String.valueOf(ev.deviceHash()), String.valueOf(ev.userAgent()), String.valueOf(ev.path()),
                    String.valueOf(ev.detail()), String.valueOf(ev.traceId()), ev.toString())) {
                assertThat((String) field).doesNotContain("enc-ci-raw").doesNotContain("raw-device-123");
            }
        }
        assertThat(events).anyMatch(ev -> ev.deviceHash() != null && ev.dimension() == Dimension.DEVICE);
    }

    // ---- R35: only a DEVICE-dimension THROTTLE is deferrable in pre-auth ----------------------------------

    private static SubjectResult throttled(String key, RuleId rule) {
        return new SubjectResult(key, Stage.NORMAL, 0, Stage.WARN, Stage.THROTTLE, Stage.THROTTLE,
                List.of(new Violation(rule, true, true, 11, 10)));
    }

    @Test void preAuth_deviceThrottleOnly_isDeferrable() {
        evaluatorReturns(clean("I:9.9.9.9"), throttled("D:dev1", RuleId.R01));
        Decision d = engine().evaluatePreAuth(REQ, id("u1", "dev1", "okhttp"), s -> { });
        assertThat(d.rejects()).isTrue();
        assertThat(d.code()).isEqualTo(ResponseCode.RATE_LIMITED);
        assertThat(d.deferrable()).isTrue();
    }

    @Test void preAuth_ipThrottle_notDeferrable() {
        evaluatorReturns(throttled("I:9.9.9.9", RuleId.R03), clean("D:dev1"));
        Decision d = engine().evaluatePreAuth(REQ, id("u1", "dev1", "okhttp"), s -> { });
        assertThat(d.rejects()).isTrue();
        assertThat(d.deferrable()).isFalse();
    }

    @Test void preAuth_deviceAndIpThrottle_notDeferrable() {
        evaluatorReturns(throttled("I:9.9.9.9", RuleId.R03), throttled("D:dev1", RuleId.R01));
        Decision d = engine().evaluatePreAuth(REQ, id("u1", "dev1", "okhttp"), s -> { });
        assertThat(d.deferrable()).isFalse();
    }

    @Test void preAuth_activeBlockKey_notDeferrable() {
        evaluatorReturns(clean("I:9.9.9.9"), new SubjectResult("D:dev1", Stage.MANUAL_BLOCK, 5000, Stage.NORMAL,
                Stage.NORMAL, Stage.NORMAL, List.of()));
        Decision d = engine().evaluatePreAuth(REQ, id("u1", "dev1", "okhttp"), s -> { });
        assertThat(d.rejects()).isTrue();
        assertThat(d.deferrable()).isFalse();
    }

    @Test void postAuth_throttle_notDeferrable() {
        evaluatorReturns(throttled("U:u1", RuleId.R01));
        Decision d = engine().evaluatePostAuth(REQ, id("u1", "dev1", "okhttp"), null);
        assertThat(d.rejects()).isTrue();
        assertThat(d.deferrable()).isFalse();
    }
}
