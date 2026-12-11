package kr.co.hectofinancial.common.detection.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.RedisConnectionFactory;

class DetectionScriptRunnerIT {

    private static final String USER = "U:x";
    private static final long T0 = 1_765_000_000_000L;

    private static ExecutorService executor;
    private static DetectionScriptRunner runner;

    private final NamedNode node = RedisTestSupport.nodeA();
    private final EscalationPolicy policy = EscalationPolicy.from(new DetectionProperties.Escalation());

    @BeforeAll
    static void setUpRunner() {
        executor = DetectionScriptRunner.newDefaultExecutor();
        runner = new DetectionScriptRunner(new ObjectMapper(), "aegis:", executor);
    }

    @AfterAll
    static void tearDownRunner() {
        executor.shutdownNow();
    }

    @BeforeEach
    void flush() {
        RedisTestSupport.flushAll();
    }

    // ---------------------------------------------------------------- RATE

    @Test
    void rate_firstCrossingOnly() {
        SubjectCheck check = user(Stage.LONG_BLOCK, rate(RuleId.R01, 10, 1, true));
        for (int i = 1; i <= 10; i++) {
            SubjectResult r = eval(T0, check);
            assertThat(r.violations()).as("request %d", i).isEmpty();
            assertThat(r.stage()).isEqualTo(Stage.NORMAL);
        }

        SubjectResult eleventh = eval(T0, check);
        assertThat(eleventh.violations()).containsExactly(new Violation(RuleId.R01, true, true, 11, 10));
        assertThat(eleventh.prevStage()).isEqualTo(Stage.NORMAL);
        assertThat(eleventh.stage()).isEqualTo(Stage.WARN);
        assertThat(eleventh.blockedStage()).isEqualTo(Stage.NORMAL);
        assertThat(eleventh.blockTtlMs()).isZero();

        SubjectResult twelfth = eval(T0, check);
        assertThat(twelfth.violations()).containsExactly(new Violation(RuleId.R01, true, false, 12, 10));
        assertThat(twelfth.prevStage()).isEqualTo(Stage.WARN);
        assertThat(twelfth.stage()).isEqualTo(Stage.WARN);
    }

    @Test
    void continuedExcess_notFirst() {
        SubjectCheck check = user(Stage.LONG_BLOCK, rate(RuleId.R01, 10, 1, true));
        for (int i = 0; i < 10; i++) {
            eval(T0, check);
        }
        List<Violation> over = new ArrayList<>();
        SubjectResult last = null;
        for (int i = 0; i < 20; i++) {
            last = eval(T0, check);
            over.addAll(last.violations());
        }
        assertThat(over).hasSize(20).allMatch(v -> v.rule() == RuleId.R01);
        assertThat(over).filteredOn(Violation::first).hasSize(1);
        assertThat(over.get(0).first()).isTrue();
        assertThat(last.stage()).as("only one counted violation").isEqualTo(Stage.WARN);
        assertThat(get("aegis:vc:" + USER)).isEqualTo("1");
    }

    @Test
    void escalation_warnThrottleTemp() {
        SubjectCheck check = user(Stage.LONG_BLOCK, rate(RuleId.R01, 10, 1, true));
        List<Stage> expected = List.of(Stage.WARN, Stage.THROTTLE, Stage.THROTTLE, Stage.TEMP_BLOCK);
        for (int round = 0; round < 4; round++) {
            SubjectResult r = burst(T0 + round * 1000L, check, 11);
            assertThat(r.violations()).extracting(Violation::first).containsExactly(true);
            assertThat(r.stage()).as("round %d", round + 1).isEqualTo(expected.get(round));
        }
        assertThat(get("aegis:blk:" + USER)).isEqualTo("3");
        assertThat(pttl("aegis:blk:" + USER)).isBetween(1L, 600_000L);
        assertThat(get("aegis:tc:" + USER)).isEqualTo("1");
    }

    @Test
    void blocked_countsHitsOnly() {
        SubjectCheck check = user(Stage.LONG_BLOCK, rate(RuleId.R01, 10, 1, true));
        reachTempBlock(T0, check);
        Map<String, String> ratesBefore = rateCounters();

        long now = T0 + 10_000;
        for (int i = 0; i < 3; i++) {
            SubjectResult r = eval(now, check);
            assertThat(r.blockedStage()).isEqualTo(Stage.TEMP_BLOCK);
            assertThat(r.blockTtlMs()).isGreaterThan(0).isLessThanOrEqualTo(600_000L);
            assertThat(r.stage()).isEqualTo(Stage.TEMP_BLOCK);
            assertThat(r.prevStage()).isEqualTo(Stage.TEMP_BLOCK);
            assertThat(r.violations()).isEmpty();
        }
        assertThat(get("aegis:bh:" + USER)).isEqualTo("3");
        assertThat(pttl("aegis:bh:" + USER)).isBetween(1L, 600_000L);
        assertThat(rateCounters()).isEqualTo(ratesBefore);
    }

    @Test
    void longBlock_afterThreeTemps() {
        SubjectCheck check = user(Stage.LONG_BLOCK, rate(RuleId.R01, 10, 1, true));
        long now = reachTempBlock(T0, check);
        del("aegis:blk:" + USER);
        now += 1000;
        assertThat(burst(now, check, 11).stage()).isEqualTo(Stage.TEMP_BLOCK);
        assertThat(get("aegis:tc:" + USER)).isEqualTo("2");
        del("aegis:blk:" + USER);
        now += 1000;

        SubjectResult third = burst(now, check, 11);
        assertThat(third.stage()).isEqualTo(Stage.LONG_BLOCK);
        assertThat(get("aegis:blk:" + USER)).isEqualTo("4");
        assertThat(pttl("aegis:blk:" + USER)).isBetween(86_400_000L - 5_000, 86_400_000L);

        SubjectResult after = eval(now + 1000, check);
        assertThat(after.blockedStage()).isEqualTo(Stage.LONG_BLOCK);
    }

    // R36: "created" is the block level this call set, 0 otherwise
    @Test
    void created_onlyOnTheCallThatSetsTheBlockKey() {
        SubjectCheck check = user(Stage.LONG_BLOCK, rate(RuleId.R01, 10, 1, true));
        long now = T0;
        SubjectResult r = null;
        for (int round = 0; round < 3; round++) {
            now = T0 + round * 1000L;
            r = burst(now, check, 11);
            assertThat(r.createdStage()).as("round %d", round + 1).isEqualTo(Stage.NORMAL);
        }
        now += 1000;
        for (int i = 0; i < 10; i++) {
            assertThat(eval(now, check).createdStage()).isEqualTo(Stage.NORMAL);
        }
        SubjectResult crossing = eval(now, check);
        assertThat(crossing.stage()).isEqualTo(Stage.TEMP_BLOCK);
        assertThat(crossing.createdStage()).isEqualTo(Stage.TEMP_BLOCK);

        SubjectResult blocked = eval(now + 1, check);
        assertThat(blocked.blockedStage()).isEqualTo(Stage.TEMP_BLOCK);
        assertThat(blocked.stage()).isEqualTo(Stage.TEMP_BLOCK);
        assertThat(blocked.createdStage()).as("block found, not created").isEqualTo(Stage.NORMAL);
    }

    @Test
    void created_longBlock() {
        SubjectCheck check = user(Stage.LONG_BLOCK, rate(RuleId.R01, 10, 1, true));
        long now = reachTempBlock(T0, check);
        for (int temp = 2; temp <= 3; temp++) {
            del("aegis:blk:" + USER);
            now += 1000;
            SubjectResult r = burst(now, check, 11);
            assertThat(r.createdStage()).isEqualTo(temp == 3 ? Stage.LONG_BLOCK : Stage.TEMP_BLOCK);
        }
    }

    @Test
    void created_manualBlockPresent_freshViolationsNeverCreate() {
        SubjectCheck check = user(Stage.LONG_BLOCK, rate(RuleId.R01, 10, 1, true));
        try (RedisConnection c = node.factory().getConnection()) {
            c.stringCommands().set(("aegis:blk:" + USER).getBytes(StandardCharsets.UTF_8),
                    "5".getBytes(StandardCharsets.UTF_8));
            c.keyCommands().pExpire(("aegis:blk:" + USER).getBytes(StandardCharsets.UTF_8), 60_000);
        }
        SubjectResult r = burst(T0, check, 11);
        assertThat(r.blockedStage()).isEqualTo(Stage.MANUAL_BLOCK);
        assertThat(r.createdStage()).isEqualTo(Stage.NORMAL);
    }

    @Test
    void cap_deviceNeverBlocks() {
        SubjectCheck check = new SubjectCheck("D:dev", Dimension.DEVICE, Stage.THROTTLE,
                List.of(rate(RuleId.R01, 10, 1, true)));
        SubjectResult r = null;
        for (int round = 0; round < 10; round++) {
            r = burst(T0 + round * 1000L, check, 11);
            assertThat(r.stage().level()).isLessThanOrEqualTo(Stage.THROTTLE.level());
        }
        assertThat(r.stage()).isEqualTo(Stage.THROTTLE);
        assertThat(r.blockedStage()).isEqualTo(Stage.NORMAL);
        assertThat(exists("aegis:blk:D:dev")).isFalse();
    }

    @Test
    void cap_ipStopsAtTemp() {
        String ip = "I:10.0.0.1";
        SubjectCheck check = new SubjectCheck(ip, Dimension.IP, Stage.TEMP_BLOCK,
                List.of(rate(RuleId.R03, 10, 1, true)));
        long now = reachTempBlock(T0, check);
        for (int temp = 2; temp <= 3; temp++) {
            del("aegis:blk:" + ip);
            now += 1000;
            SubjectResult r = burst(now, check, 11);
            assertThat(r.stage()).isEqualTo(Stage.TEMP_BLOCK);
        }
        assertThat(get("aegis:tc:" + ip)).isEqualTo("3");
        assertThat(get("aegis:blk:" + ip)).isEqualTo("3");
        assertThat(pttl("aegis:blk:" + ip)).isLessThanOrEqualTo(600_000L);
    }

    @Test
    void monitor_shadowOnly() {
        SubjectCheck check = user(Stage.LONG_BLOCK, rate(RuleId.R01, 10, 1, false));
        SubjectResult r = null;
        for (int round = 0; round < 4; round++) {
            r = burst(T0 + round * 1000L, check, 11);
            assertThat(r.violations()).containsExactly(new Violation(RuleId.R01, false, true, 11, 10));
        }
        assertThat(r.stage()).isEqualTo(Stage.NORMAL);
        assertThat(r.shadowStage()).isEqualTo(Stage.TEMP_BLOCK);
        assertThat(exists("aegis:blk:" + USER)).isFalse();
        assertThat(exists("aegis:vc:" + USER)).isFalse();
        assertThat(get("aegis:mvc:" + USER)).isEqualTo("4");
    }

    // ---------------------------------------------------------------- ENUM

    @Test
    void enum_distinctOverThreshold() {
        // values step by 7 so the +-1 streak never fires
        for (int i = 1; i <= 100; i++) {
            SubjectResult r = eval(T0 + i, user(Stage.LONG_BLOCK, enumCheck(String.valueOf(i * 7))));
            assertThat(r.violations()).as("value %d", i).isEmpty();
        }
        SubjectResult r101 = eval(T0 + 101, user(Stage.LONG_BLOCK, enumCheck(String.valueOf(101 * 7))));
        assertThat(r101.violations()).hasSize(1);
        Violation v = r101.violations().get(0);
        assertThat(v.rule()).isEqualTo(RuleId.R05);
        assertThat(v.first()).isTrue();
        assertThat(v.observed()).isGreaterThan(100);
        assertThat(v.threshold()).isEqualTo(100);

        SubjectResult r102 = eval(T0 + 102, user(Stage.LONG_BLOCK, enumCheck(String.valueOf(102 * 7))));
        assertThat(r102.violations()).extracting(Violation::first).containsExactly(false);
    }

    @Test
    void enum_sequentialStreak() {
        for (int i = 1; i <= 19; i++) {
            SubjectResult r = eval(T0 + i, user(Stage.LONG_BLOCK, enumCheck(String.valueOf(i))));
            assertThat(r.violations()).as("value %d", i).isEmpty();
        }
        SubjectResult r20 = eval(T0 + 20, user(Stage.LONG_BLOCK, enumCheck("20")));
        assertThat(r20.violations()).containsExactly(new Violation(RuleId.R05, true, true, 20, 20));

        SubjectResult r21 = eval(T0 + 21, user(Stage.LONG_BLOCK, enumCheck("21")));
        assertThat(r21.violations()).containsExactly(new Violation(RuleId.R05, true, false, 21, 20));

        SubjectResult reset = eval(T0 + 22, user(Stage.LONG_BLOCK, enumCheck("500")));
        assertThat(reset.violations()).isEmpty();
    }

    @Test
    void enum_nonNumericValue_onlyCountsDistinct() {
        SubjectResult r = eval(T0, user(Stage.LONG_BLOCK, enumCheck("abc")));
        assertThat(r.violations()).isEmpty();
        assertThat(exists("aegis:es:" + USER)).isFalse();
    }

    // ---------------------------------------------------------------- INTERVAL

    @Test
    void interval_regularBotDetected() {
        SubjectCheck check = user(Stage.LONG_BLOCK, interval());
        for (int i = 0; i < 20; i++) {
            assertThat(eval(T0 + i * 500L, check).violations()).as("request %d", i + 1).isEmpty();
        }
        SubjectResult r = eval(T0 + 20 * 500L, check);
        assertThat(r.violations()).containsExactly(new Violation(RuleId.R06, true, true, 0.0, 0.1));
        assertThat(r.stage()).isEqualTo(Stage.WARN);

        SubjectResult next = eval(T0 + 21 * 500L, check);
        assertThat(next.violations()).extracting(Violation::first).containsExactly(false);
        assertThat(llen("aegis:iv:" + USER)).isEqualTo(21);
        assertThat(pttl("aegis:iv:" + USER)).isBetween(1L, 600_000L);
    }

    @Test
    void interval_humanJitterPasses() {
        SubjectCheck check = user(Stage.LONG_BLOCK, interval());
        Random random = new Random(42);
        long now = T0;
        for (int i = 0; i < 60; i++) {
            now += 300 + random.nextInt(2701);
            assertThat(eval(now, check).violations()).as("request %d", i + 1).isEmpty();
        }
    }

    // ---------------------------------------------------------------- FLAG

    @Test
    void flag_firstPerWindow() {
        SubjectCheck check = user(Stage.LONG_BLOCK, flag());
        SubjectResult first = eval(T0, check);
        assertThat(first.violations()).containsExactly(new Violation(RuleId.R07, true, true, 1, 0));
        assertThat(first.stage()).isEqualTo(Stage.WARN);

        SubjectResult second = eval(T0 + 10, check);
        assertThat(second.violations()).containsExactly(new Violation(RuleId.R07, true, false, 1, 0));
        assertThat(second.stage()).isEqualTo(Stage.WARN);
        assertThat(pttl("aegis:f:R07:" + USER)).isBetween(1L, 60_000L);
    }

    // ---------------------------------------------------------------- contract / plumbing

    @Test
    void emptyViolations_parsedAsEmptyList() {
        SubjectCheck userCheck = user(Stage.LONG_BLOCK, rate(RuleId.R01, 10, 1, true));
        SubjectCheck ipCheck = new SubjectCheck("I:1.2.3.4", Dimension.IP, Stage.TEMP_BLOCK,
                List.of(rate(RuleId.R03, 600, 60, true)));
        NodeResult result = join(runner.run(node, T0, List.of(userCheck, ipCheck), policy));

        assertThat(result.nodeName()).isEqualTo("A");
        assertThat(result.subjects()).extracting(SubjectResult::subjectKey).containsExactly(USER, "I:1.2.3.4");
        for (SubjectResult r : result.subjects()) {
            assertThat(r.violations()).isNotNull().isEmpty();
            assertThat(r.blockedStage()).isEqualTo(Stage.NORMAL);
            assertThat(r.prevStage()).isEqualTo(Stage.NORMAL);
            assertThat(r.stage()).isEqualTo(Stage.NORMAL);
            assertThat(r.shadowStage()).isEqualTo(Stage.NORMAL);
        }
    }

    @Test
    void emptySubjects_parsedAsEmptyList() {
        NodeResult result = join(runner.run(node, T0, List.of(), policy));
        assertThat(result.subjects()).isNotNull().isEmpty();
    }

    @Test
    void allKeysHaveTtl() {
        // cap NORMAL: never blocked, so every check type keeps running and writes all its keys
        long now = T0;
        for (int i = 1; i <= 110; i++) {
            eval(now, new SubjectCheck(USER, Dimension.USER, Stage.NORMAL, List.of(
                    rate(RuleId.R01, 0, 1, true),
                    rate(RuleId.R02, 0, 60, false),
                    enumCheck(String.valueOf(i * 7)),
                    interval(),
                    flag())));
            now += 500;
        }
        // a blockable subject: covers blk / tc / bh
        SubjectCheck ip = new SubjectCheck("I:9.9.9.9", Dimension.IP, Stage.TEMP_BLOCK,
                List.of(rate(RuleId.R03, 0, 1, true)));
        for (int i = 0; i < 6; i++) {
            eval(T0 + i * 1000L, ip);
        }

        Set<String> families = new java.util.TreeSet<>();
        try (RedisConnection c = node.factory().getConnection()) {
            Set<byte[]> keys = c.keyCommands().keys("aegis:*".getBytes(StandardCharsets.UTF_8));
            for (byte[] k : keys) {
                String key = new String(k, StandardCharsets.UTF_8);
                families.add(key.substring("aegis:".length(), key.indexOf(':', "aegis:".length())));
                assertThat(c.keyCommands().pTtl(k)).as(key).isPositive();
            }
        }
        assertThat(families).containsExactlyInAnyOrder(
                "r", "vc", "mvc", "e", "ef", "es", "iv", "ivf", "f", "blk", "tc", "bh");
    }

    @Test
    void noScript_fallsBackToEval() {
        SubjectCheck check = user(Stage.LONG_BLOCK, flag());
        eval(T0, check);
        try (RedisConnection c = node.factory().getConnection()) {
            c.scriptingCommands().scriptFlush();
        }
        assertThat(eval(T0 + 1, check).violations()).hasSize(1);
    }

    @Test
    void runsAgainstEitherNode() {
        SubjectCheck check = user(Stage.LONG_BLOCK, flag());
        NodeResult b = join(runner.run(RedisTestSupport.nodeB(), T0, List.of(check), policy));
        assertThat(b.nodeName()).isEqualTo("B");
        assertThat(b.subjects().get(0).violations()).extracting(Violation::first).containsExactly(true);
        assertThat(exists("aegis:f:R07:" + USER)).as("node A untouched").isFalse();
    }

    @Test
    void nonLettuceFactory_failsFuture() {
        NamedNode bogus = new NamedNode("X", mock(RedisConnectionFactory.class));
        assertThatThrownBy(() -> runner.run(bogus, T0, List.of(user(Stage.LONG_BLOCK, flag())), policy)
                .get(5, TimeUnit.SECONDS))
                .isInstanceOf(ExecutionException.class)
                .hasCauseInstanceOf(IllegalStateException.class);
    }

    // ---------------------------------------------------------------- helpers

    private static CheckSpec rate(RuleId rule, long threshold, long window, boolean enforce) {
        return new CheckSpec(rule, CheckType.RATE, enforce, threshold, window, null, null, null, null, null);
    }

    private static CheckSpec enumCheck(String value) {
        return new CheckSpec(RuleId.R05, CheckType.ENUM, true, 100, 600, value, 20, null, null, null);
    }

    private static CheckSpec interval() {
        return new CheckSpec(RuleId.R06, CheckType.INTERVAL, true, 0, 60, null, null, 20, 0.1, 2000L);
    }

    private static CheckSpec flag() {
        return new CheckSpec(RuleId.R07, CheckType.FLAG, true, 0, 60, null, null, null, null, null);
    }

    private static SubjectCheck user(Stage cap, CheckSpec... checks) {
        return new SubjectCheck(USER, Dimension.USER, cap, List.of(checks));
    }

    private SubjectResult eval(long now, SubjectCheck check) {
        NodeResult result = join(runner.run(node, now, List.of(check), policy));
        assertThat(result.subjects()).hasSize(1);
        return result.subjects().get(0);
    }

    private SubjectResult burst(long now, SubjectCheck check, int times) {
        SubjectResult last = null;
        for (int i = 0; i < times; i++) {
            last = eval(now, check);
        }
        return last;
    }

    /** Four violation rounds in four 1s windows; returns the time of the last round. */
    private long reachTempBlock(long start, SubjectCheck check) {
        long now = start;
        SubjectResult r = null;
        for (int round = 0; round < 4; round++) {
            now = start + round * 1000L;
            r = burst(now, check, 11);
        }
        assertThat(r.stage()).isEqualTo(Stage.TEMP_BLOCK);
        return now;
    }

    private static NodeResult join(java.util.concurrent.CompletableFuture<NodeResult> f) {
        try {
            return f.get(10, TimeUnit.SECONDS);
        } catch (Exception e) {
            throw new AssertionError("script run failed", e);
        }
    }

    private String get(String key) {
        try (RedisConnection c = node.factory().getConnection()) {
            byte[] v = c.stringCommands().get(key.getBytes(StandardCharsets.UTF_8));
            return v == null ? null : new String(v, StandardCharsets.UTF_8);
        }
    }

    private long pttl(String key) {
        try (RedisConnection c = node.factory().getConnection()) {
            return c.keyCommands().pTtl(key.getBytes(StandardCharsets.UTF_8));
        }
    }

    private long llen(String key) {
        try (RedisConnection c = node.factory().getConnection()) {
            return c.listCommands().lLen(key.getBytes(StandardCharsets.UTF_8));
        }
    }

    private boolean exists(String key) {
        try (RedisConnection c = node.factory().getConnection()) {
            return Boolean.TRUE.equals(c.keyCommands().exists(key.getBytes(StandardCharsets.UTF_8)));
        }
    }

    private void del(String key) {
        try (RedisConnection c = node.factory().getConnection()) {
            c.keyCommands().del(key.getBytes(StandardCharsets.UTF_8));
        }
    }

    private Map<String, String> rateCounters() {
        Map<String, String> out = new HashMap<>();
        try (RedisConnection c = node.factory().getConnection()) {
            for (byte[] k : c.keyCommands().keys("aegis:r:*".getBytes(StandardCharsets.UTF_8))) {
                out.put(new String(k, StandardCharsets.UTF_8),
                        new String(c.stringCommands().get(k), StandardCharsets.UTF_8));
            }
        }
        assertThat(out).isNotEmpty();
        return out;
    }
}
