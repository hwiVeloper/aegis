package kr.co.hectofinancial.common.detection.block;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.engine.DetectionEngine;
import kr.co.hectofinancial.common.detection.engine.DualNodeEvaluator;
import kr.co.hectofinancial.common.detection.engine.EscalationPolicy;
import kr.co.hectofinancial.common.detection.engine.MergedResult;
import kr.co.hectofinancial.common.detection.engine.RequestInfo;
import kr.co.hectofinancial.common.detection.engine.SubjectResult;
import kr.co.hectofinancial.common.detection.engine.Violation;
import kr.co.hectofinancial.common.detection.evidence.EvidenceFallbackLog;
import kr.co.hectofinancial.common.detection.evidence.EvidenceJdbcRepository;
import kr.co.hectofinancial.common.detection.evidence.EvidenceReimporter;
import kr.co.hectofinancial.common.detection.evidence.FallbackBlock;
import kr.co.hectofinancial.common.detection.identity.ClientIdentity;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.rule.ClientAnomalyRule;
import kr.co.hectofinancial.common.detection.rule.RequestPathMatcher;
import kr.co.hectofinancial.common.detection.rule.RuleDefinition;
import kr.co.hectofinancial.common.detection.rule.RuleParams;
import kr.co.hectofinancial.common.detection.rule.RuleProvider;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DelegatingDataSource;

/** R37: system blocks are persisted off the request thread; overflow/failure goes to the fallback file (BLOCK). */
class SystemBlockRecordingIT {

    private static final EscalationPolicy P = new EscalationPolicy(2, 4, 3600, 600, 3, 86400, 86400);

    @TempDir
    Path dir;

    private final DataSource real = DbTestSupport.dataSource();
    private final JdbcTemplate jdbc = new JdbcTemplate(real);
    private final CountDownLatch entered = new CountDownLatch(1);
    private final CountDownLatch release = new CountDownLatch(1);
    private final BlockRedisWriter redis = new BlockRedisWriter(BlockTestSupport.bothNodes(), "aegis:");
    private EvidenceFallbackLog fallbackLog;
    private SystemBlockWriter writer;

    /** Every connection request waits until the test releases it: a hung Oracle. */
    private final DataSource hung = new DelegatingDataSource(real) {
        @Override
        public Connection getConnection() throws SQLException {
            entered.countDown();
            try {
                release.await(20, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new SQLException("interrupted");
            }
            return super.getConnection();
        }
    };

    @BeforeEach
    void setUp() {
        DbTestSupport.truncateAll();
        fallbackLog = new EvidenceFallbackLog(dir.resolve("evidence.log"), EvidenceFallbackLog.newObjectMapper());
    }

    @AfterEach
    void tearDown() {
        release.countDown();
        if (writer != null) {
            writer.destroy();
        }
    }

    private SystemBlockWriter asyncWriter(int capacity) {
        writer = new SystemBlockWriter(capacity, 2_000,
                r -> fallbackLog.writeBlock(FallbackBlock.of(r.dimension(), r.subjectHash(), r.blockType(),
                        r.causeRule(), r.startedAt(), r.expiresAt())));
        return writer;
    }

    private BlockService service(DataSource ds, SystemBlockWriter w) {
        return new BlockService(new BlockRepository(ds, DbTestSupport.tables()), redis, mock(DetectionAlertNotifier.class),
                Clock.systemUTC(), 86400, w);
    }

    private static String hex(long n) {
        return String.format("%064x", n);
    }

    private int rows(String subject) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK WHERE SUBJECT_HASH = ?", Integer.class, subject);
    }

    @Test
    void requestPath_doesNotWaitForHungDatabase() throws Exception {
        BlockService service = service(hung, asyncWriter(1000));
        DualNodeEvaluator evaluator = mock(DualNodeEvaluator.class);
        when(evaluator.evaluate(anyLong(), anyList(), any())).thenReturn(new MergedResult(List.of(
                new SubjectResult("U:" + hex(7), Stage.NORMAL, 0, Stage.THROTTLE, Stage.TEMP_BLOCK, Stage.NORMAL,
                        List.of(new Violation(RuleId.R01, true, true, 11, 10)), Stage.TEMP_BLOCK)), 2));
        RuleDefinition r01 = new RuleDefinition(RuleId.R01, true, RuleMode.ENFORCE, 10, 1,
                new RuleParams(null, null, null, null, null, null, null, null));
        RuleProvider rules = new RuleProvider() {
            @Override public RuleDefinition get(RuleId id) {
                return id == RuleId.R01 ? r01 : null;
            }

            @Override public List<RuleDefinition> all() {
                return List.of(r01);
            }
        };
        RequestPathMatcher matcher = new RequestPathMatcher();
        DetectionEngine engine = new DetectionEngine(rules, matcher, new ClientAnomalyRule(matcher), evaluator, P,
                e -> { }, service, mock(DetectionAlertNotifier.class), Clock.systemUTC(), "srv", false, Set.of());

        long t0 = System.nanoTime();
        var decision = engine.evaluatePostAuth(new RequestInfo("GET", "/x", "t"),
                new ClientIdentity("1.2.3.4", hex(7), null, java.util.Map.of(), java.util.List.of(), "okhttp"), null);
        long tookMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);

        assertThat(decision.code()).isNotNull();
        assertThat(tookMs).as("request thread must not touch Oracle").isLessThan(1_000);
        assertThat(entered.await(5, TimeUnit.SECONDS)).as("worker reached the database").isTrue();
        assertThat(rows(hex(7))).isZero();

        release.countDown();
        long deadline = System.currentTimeMillis() + 5_000;
        while (rows(hex(7)) == 0 && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertThat(rows(hex(7))).isEqualTo(1);
    }

    @Test
    void queueOverflow_goesToFallbackFile_andReimportCreatesRowOnce() throws Exception {
        BlockService service = service(hung, asyncWriter(1));
        service.recordSystemBlock(Dimension.USER, hex(1), Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue(); // worker busy on the hung database
        service.recordSystemBlock(Dimension.USER, hex(2), Stage.TEMP_BLOCK, RuleId.R01, 600_000); // queued
        long t0 = System.nanoTime();
        service.recordSystemBlock(Dimension.USER, hex(3), Stage.LONG_BLOCK, RuleId.R02, 86_400_000); // overflow
        assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0)).isLessThan(1_000);

        List<String> lines = Files.readAllLines(fallbackLog.file());
        assertThat(lines).hasSize(1);
        assertThat(lines.get(0)).contains("\"type\":\"BLOCK\"").contains(hex(3)).contains("LONG_BLOCK");
        assertThat(fallbackLog.readAll()).as("a BLOCK line is not an evidence event").isEmpty();

        EvidenceJdbcRepository repo = new EvidenceJdbcRepository(real, DbTestSupport.tables());
        EvidenceReimporter reimporter = new EvidenceReimporter(fallbackLog, repo, "srv-a");
        EvidenceReimporter.Result first = reimporter.reimport();
        assertThat(first.serverId()).isEqualTo("srv-a");
        assertThat(first.blocksRead()).isEqualTo(1);
        assertThat(first.blocksInserted()).isEqualTo(1);
        assertThat(rows(hex(3))).isEqualTo(1);
        var row = jdbc.queryForMap("SELECT * FROM DTC_BLOCK WHERE SUBJECT_HASH = ?", hex(3));
        assertThat(row).containsEntry("CREATED_BY", "SYSTEM").containsEntry("BLOCK_TYPE", "LONG_BLOCK")
                .containsEntry("CAUSE_RULE", "R02").containsEntry("DIMENSION", "USER");
        assertThat((String) row.get("BLOCK_ID")).matches("\\d{10}");

        // the same block line again (e.g. a retried snapshot): still one row
        Instant started = new BlockRepository(real, DbTestSupport.tables()).findActive(Dimension.USER, hex(3), Instant.now()).get(0)
                .startedAt();
        fallbackLog.writeBlock(FallbackBlock.of(Dimension.USER, hex(3), Stage.LONG_BLOCK, RuleId.R02, started,
                started.plus(Duration.ofDays(1))));
        EvidenceReimporter.Result second = reimporter.reimport();
        assertThat(second.blocksRead()).isEqualTo(1);
        assertThat(second.blocksInserted()).isZero();
        assertThat(rows(hex(3))).isEqualTo(1);
    }

    @Test
    void databaseFailure_goesToFallbackFile() throws Exception {
        DataSource broken = new DelegatingDataSource(real) {
            @Override
            public Connection getConnection() throws SQLException {
                throw new SQLException("ORA-12541: no listener");
            }
        };
        BlockService service = service(broken, asyncWriter(10));
        service.recordSystemBlock(Dimension.IP, "10.0.0.9", Stage.TEMP_BLOCK, RuleId.R03, 600_000);
        long deadline = System.currentTimeMillis() + 5_000;
        while ((!Files.exists(fallbackLog.file()) || Files.readAllLines(fallbackLog.file()).isEmpty())
                && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertThat(Files.readAllLines(fallbackLog.file())).singleElement().asString()
                .contains("\"type\":\"BLOCK\"").contains("10.0.0.9");
    }

    @Test
    void shutdown_queuedBlocksGoToFallbackFile() throws Exception {
        SystemBlockWriter w = new SystemBlockWriter(10, 200,
                r -> fallbackLog.writeBlock(FallbackBlock.of(r.dimension(), r.subjectHash(), r.blockType(),
                        r.causeRule(), r.startedAt(), r.expiresAt())));
        BlockService service = service(hung, w);
        service.recordSystemBlock(Dimension.USER, hex(1), Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
        service.recordSystemBlock(Dimension.USER, hex(2), Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        w.destroy();
        assertThat(Files.readAllLines(fallbackLog.file())).anyMatch(l -> l.contains(hex(2)));
        // after shutdown, a late block still lands in the file instead of being lost
        service.recordSystemBlock(Dimension.USER, hex(4), Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        assertThat(Files.readAllLines(fallbackLog.file())).anyMatch(l -> l.contains(hex(4)));
    }
}
