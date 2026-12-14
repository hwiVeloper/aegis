package kr.co.hectofinancial.common.detection.block;

import static kr.co.hectofinancial.common.detection.block.BlockTestSupport.exists;
import static kr.co.hectofinancial.common.detection.block.BlockTestSupport.get;
import static kr.co.hectofinancial.common.detection.block.BlockTestSupport.pttl;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.PageResponse;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.engine.DetectionScriptRunner;
import kr.co.hectofinancial.common.detection.engine.EscalationPolicy;
import kr.co.hectofinancial.common.detection.engine.NamedNode;
import kr.co.hectofinancial.common.detection.engine.NodeResult;
import kr.co.hectofinancial.common.detection.engine.SubjectCheck;
import kr.co.hectofinancial.common.detection.engine.SubjectResult;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.RedisJobLock;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

class BlockServiceIT {

    private static final String HASH = hex(1);
    private static final String KEY = "U:" + HASH;
    private static final long LONG_BLOCK_SECONDS = 86400;

    private static final ExecutorService EXECUTOR = DetectionScriptRunner.newDefaultExecutor();

    private final DataSource ds = DbTestSupport.dataSource();
    private final JdbcTemplate jdbc = new JdbcTemplate(ds);
    private final NamedNode a = RedisTestSupport.nodeA();
    private final NamedNode b = RedisTestSupport.nodeB();
    private final BlockRepository repo = new BlockRepository(ds, DbTestSupport.tables());
    private final BlockRedisWriter writer = new BlockRedisWriter(BlockTestSupport.bothNodes(), "aegis:");
    private final BlockService service = new BlockService(repo, writer, new NoopAlert(), Clock.systemUTC(),
            LONG_BLOCK_SECONDS);

    private static String hex(long n) {
        return String.format("%064x", n);
    }

    @BeforeEach
    void clean() {
        DbTestSupport.truncateAll();
        RedisTestSupport.flushAll();
    }

    @AfterAll
    static void stop() {
        EXECUTOR.shutdownNow();
    }

    // ------------------------------------------------------------------ manual block

    @Test
    void manualBlockGetsSequenceIdAndReleasesByIt() {
        BlockRecord r = service.manualBlock(Dimension.USER, HASH, Duration.ofMinutes(5), "test", "op");
        assertThat(r.blockId()).matches("\\d{10}");
        assertThat(service.release(r.blockId(), "done", "op").releasedAt()).isNotNull();
    }

    @Test
    void findActiveOrdersByStartedAt() {
        java.util.Iterator<String> ids = List.of("Z1", "A2").iterator();
        BlockRepository custom = new BlockRepository(ds, DbTestSupport.tables(), Clock.systemUTC(), t -> ids.next());
        Instant t0 = Instant.now();
        custom.insert(new BlockRecord(null, Dimension.USER, "o1", Stage.MANUAL_BLOCK, null, t0, null, null, null,
                null, "op", "r", 0));
        custom.insert(new BlockRecord(null, Dimension.USER, "o2", Stage.MANUAL_BLOCK, null, t0.plusSeconds(1), null,
                null, null, null, "op", "r", 0));
        assertThat(custom.findActive(t0.plusSeconds(2))).extracting(BlockRecord::blockId).containsExactly("Z1", "A2");
    }

    @Test
    void manualBlock_writesOracleAndBothRedisNodes() {
        BlockRecord r = service.manualBlock(Dimension.USER, HASH, Duration.ofHours(1), "fraud ring", "op1");

        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class)).isEqualTo(1);
        Map<String, Object> row = jdbc.queryForMap("SELECT * FROM DTC_BLOCK");
        assertThat(row.get("BLOCK_TYPE")).isEqualTo("MANUAL_BLOCK");
        assertThat(row.get("DIMENSION")).isEqualTo("USER");
        assertThat(row.get("SUBJECT_HASH")).isEqualTo(HASH);
        assertThat(row.get("CREATED_BY")).isEqualTo("op1");
        assertThat(row.get("CREATE_REASON")).isEqualTo("fraud ring");
        assertThat(row.get("CAUSE_RULE")).isNull();
        assertThat(row.get("BLOCK_ID")).isEqualTo(r.blockId());
        assertThat(r.blockId()).matches("\\d{10}");
        assertThat(r.expiresAt()).isAfter(r.startedAt());
        assertThat(get(a, "aegis:blk:" + KEY)).isEqualTo("5");
        assertThat(get(b, "aegis:blk:" + KEY)).isEqualTo("5");
        assertThat(pttl(a, "aegis:blk:" + KEY)).isBetween(3_000_000L, 3_600_000L);
    }

    @Test
    void manualBlockAndRelease_notifyManualBlockChanged() {
        List<String> seen = new java.util.ArrayList<>();
        BlockService svc = new BlockService(repo, writer, new NoopAlert() {
            @Override
            public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause) {
                seen.add("UNEXPECTED blockStarted");
            }

            @Override
            public void manualBlockChanged(BlockRecord record, boolean released, String operator) {
                seen.add(record.blockId() + ":" + released + ":" + operator + ":" + (record.releasedAt() != null));
            }
        }, Clock.systemUTC(), LONG_BLOCK_SECONDS);

        BlockRecord r = svc.manualBlock(Dimension.USER, HASH, Duration.ofHours(1), "fraud", "op1");
        assertThat(seen).containsExactly(r.blockId() + ":false:op1:false");
        svc.release(r.blockId(), "mistake", "op2");
        assertThat(seen).containsExactly(r.blockId() + ":false:op1:false", r.blockId() + ":true:op2:true");
    }

    @Test
    void manualBlock_indefinite_usesLongBlockTtlAndNullExpiry() {
        BlockRecord r = service.manualBlock(Dimension.IP, "10.0.0.1", null, "abuse", "op1");
        assertThat(r.expiresAt()).isNull();
        assertThat(jdbc.queryForObject("SELECT EXPIRES_AT FROM DTC_BLOCK", java.sql.Timestamp.class)).isNull();
        assertThat(pttl(a, "aegis:blk:I:10.0.0.1")).isBetween(86_000_000L, 86_400_000L);
        assertThat(repo.findActive(Instant.now())).extracting(BlockRecord::blockId).containsExactly(r.blockId());
    }

    @Test
    void manualBlock_thenEngineRequest_isBlocked() throws Exception {
        service.manualBlock(Dimension.USER, HASH, Duration.ofMinutes(10), "reason", "op1");

        DetectionScriptRunner runner = new DetectionScriptRunner(new ObjectMapper(), "aegis:", EXECUTOR);
        EscalationPolicy policy = EscalationPolicy.from(new DetectionProperties.Escalation());
        for (NamedNode node : List.of(a, b)) {
            NodeResult res = runner.run(node, System.currentTimeMillis(),
                    List.of(new SubjectCheck(KEY, Dimension.USER, Stage.LONG_BLOCK, List.of())), policy)
                    .get(5, TimeUnit.SECONDS);
            SubjectResult s = res.subjects().get(0);
            assertThat(s.blockedStage()).isEqualTo(Stage.MANUAL_BLOCK);
            assertThat(s.blockTtlMs()).isPositive();
        }
    }

    @Test
    void manualBlock_redisDown_stillRecordedInOracle() {
        BlockService svc = new BlockService(repo,
                new BlockRedisWriter(BlockTestSupport.nodes(BlockTestSupport.deadNode("X")), "aegis:"),
                new NoopAlert(), Clock.systemUTC(), LONG_BLOCK_SECONDS);
        BlockRecord r = svc.manualBlock(Dimension.USER, HASH, null, "r", "op");
        assertThat(repo.findById(r.blockId())).isPresent();
    }

    @Test
    void manualBlock_validation() {
        assertThatThrownBy(() -> service.manualBlock(Dimension.USER, HASH, null, " ", "op"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.manualBlock(Dimension.USER, HASH, null, "r", ""))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.manualBlock(Dimension.USER, "", null, "r", "op"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.manualBlock(null, HASH, null, "r", "op"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.manualBlock(Dimension.USER, HASH, Duration.ZERO, "r", "op"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.manualBlock(Dimension.USER, HASH, Duration.ofMinutes(-1), "r", "op"))
                .isInstanceOf(IllegalArgumentException.class);
        // R24: byte length, not char length (Korean = 3 bytes/char): 200 chars = 600 bytes > 512
        assertThatThrownBy(() -> service.manualBlock(Dimension.USER, HASH, null, "가".repeat(200), "op"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("reason");
        assertThatThrownBy(() -> service.manualBlock(Dimension.USER, HASH, null, "r", "가".repeat(25)))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("operatorId");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class)).isZero();
        // 170 chars = 510 bytes fits
        service.manualBlock(Dimension.USER, HASH, null, "가".repeat(170), "op");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class)).isEqualTo(1);
    }

    // ------------------------------------------------------------------ release

    @Test
    void release_clearsCountersOnBothNodes() {
        BlockRecord r = service.manualBlock(Dimension.USER, HASH, Duration.ofHours(1), "r", "op1");
        for (NamedNode n : List.of(a, b)) {
            for (String f : List.of("bh", "vc", "mvc", "tc")) {
                BlockTestSupport.set(n, "aegis:" + f + ":" + KEY, "3");
            }
        }

        BlockRecord released = service.release(r.blockId(), "false positive", "op2");

        for (NamedNode n : List.of(a, b)) {
            for (String f : List.of("blk", "bh", "vc", "mvc", "tc")) {
                assertThat(exists(n, "aegis:" + f + ":" + KEY)).as("%s on %s", f, n.name()).isFalse();
            }
        }
        Map<String, Object> row = jdbc.queryForMap("SELECT * FROM DTC_BLOCK");
        assertThat(row.get("RELEASED_BY")).isEqualTo("op2");
        assertThat(row.get("RELEASE_REASON")).isEqualTo("false positive");
        assertThat(row.get("RELEASED_AT")).isNotNull();
        assertThat(released.releasedBy()).isEqualTo("op2");
        assertThat(repo.findActive(Instant.now())).isEmpty();
    }

    @Test
    void release_requiresReason() {
        BlockRecord r = service.manualBlock(Dimension.USER, HASH, null, "r", "op1");
        assertThatThrownBy(() -> service.release(r.blockId(), "  ", "op2"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.release(r.blockId(), null, "op2"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.release(r.blockId(), "x".repeat(513), "op2"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.release(r.blockId(), "ok", " "))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(repo.findActive(Instant.now())).hasSize(1);
        assertThat(get(a, "aegis:blk:" + KEY)).isEqualTo("5");
    }

    @Test
    void releaseTwice_fails() {
        BlockRecord r = service.manualBlock(Dimension.USER, HASH, null, "r", "op1");
        service.release(r.blockId(), "first", "op2");
        assertThatThrownBy(() -> service.release(r.blockId(), "second", "op3"))
                .isInstanceOf(IllegalStateException.class);
        assertThat(jdbc.queryForObject("SELECT RELEASED_BY FROM DTC_BLOCK", String.class)).isEqualTo("op2");
    }

    @Test
    void release_unknownId_isRejected() {
        assertThatThrownBy(() -> service.release("424242", "r", "op"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void release_expiredBlock_keepsNewerActiveBlockEnforced() {
        String id = repo.insert(new BlockRecord(null, Dimension.USER, HASH, Stage.TEMP_BLOCK, RuleId.R01,
                Instant.now().minusSeconds(900), Instant.now().minusSeconds(300), null, null, null, "SYSTEM", null,
                0));
        service.manualBlock(Dimension.USER, HASH, Duration.ofHours(1), "newer", "op1");
        service.release(id, "cleanup", "op");
        assertThat(get(a, "aegis:blk:" + KEY)).isEqualTo("5");
        assertThat(get(b, "aegis:blk:" + KEY)).isEqualTo("5");
    }

    // ------------------------------------------------------------------ system block

    @Test
    void systemBlock_recordedWithExpiry() {
        Instant before = Instant.now().minusSeconds(1);
        service.recordSystemBlock(Dimension.USER, HASH, Stage.TEMP_BLOCK, RuleId.R01, 600_000);

        Map<String, Object> row = jdbc.queryForMap("SELECT * FROM DTC_BLOCK");
        assertThat(row.get("CREATED_BY")).isEqualTo("SYSTEM");
        assertThat(row.get("BLOCK_TYPE")).isEqualTo("TEMP_BLOCK");
        assertThat(row.get("CAUSE_RULE")).isEqualTo("R01");
        BlockRecord r = repo.findActive(Instant.now()).get(0);
        assertThat(Duration.between(r.startedAt(), r.expiresAt())).isEqualTo(Duration.ofMinutes(10));
        assertThat(r.startedAt()).isAfter(before);
        // nothing written to Redis by the recorder
        assertThat(exists(a, "aegis:blk:" + KEY)).isFalse();
        assertThat(exists(b, "aegis:blk:" + KEY)).isFalse();
    }

    @Test
    void systemBlock_sameBlockReportedTwice_oneRow() {
        service.recordSystemBlock(Dimension.USER, HASH, Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        service.recordSystemBlock(Dimension.USER, HASH, Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class)).isEqualTo(1);
        service.recordSystemBlock(Dimension.USER, HASH, Stage.LONG_BLOCK, RuleId.R01, 86_400_000);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class)).isEqualTo(2);
    }

    @Test
    void timestampsAreUtcRegardlessOfJvmZone() {
        java.util.TimeZone old = java.util.TimeZone.getDefault();
        try {
            java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("Asia/Seoul"));
            Instant t = Instant.parse("2026-12-10T01:02:03Z");
            BlockService svc = new BlockService(repo, writer, new NoopAlert(), Clock.fixed(t, ZoneOffset.UTC),
                    LONG_BLOCK_SECONDS);
            svc.recordSystemBlock(Dimension.IP, "1.2.3.4", Stage.TEMP_BLOCK, RuleId.R03, 60_000);
            BlockRecord r = repo.findById(jdbc.queryForObject("SELECT BLOCK_ID FROM DTC_BLOCK", String.class))
                    .orElseThrow();
            assertThat(r.startedAt()).isEqualTo(t);
            assertThat(r.expiresAt()).isEqualTo(t.plusSeconds(60));
            assertThat(repo.findActive(t.plusSeconds(30))).hasSize(1);
            assertThat(repo.findActive(t.plusSeconds(61))).isEmpty();
        } finally {
            java.util.TimeZone.setDefault(old);
        }
    }

    // ------------------------------------------------------------------ search

    @Test
    void search_filtersAndPages() {
        for (int i = 0; i < 5; i++) {
            service.manualBlock(Dimension.USER, hex(100 + i), null, "r", "op");
        }
        BlockRecord ip = service.manualBlock(Dimension.IP, "9.9.9.9", Duration.ofHours(1), "r", "op");
        service.release(ip.blockId(), "done", "op");

        PageResponse<BlockRecord> all = repo.search(new BlockSearch(null, null, null, null, null, 0, 4));
        assertThat(all.total()).isEqualTo(6);
        assertThat(all.items()).hasSize(4);
        assertThat(repo.search(new BlockSearch(null, null, null, null, null, 1, 4)).items()).hasSize(2);
        assertThat(repo.search(new BlockSearch(Dimension.IP, null, null, null, null, 0, 10)).total()).isEqualTo(1);
        assertThat(repo.search(new BlockSearch(null, hex(103), null, null, null, 0, 10)).total()).isEqualTo(1);
        assertThat(repo.search(new BlockSearch(null, null, true, null, null, 0, 10)).total()).isEqualTo(5);
        assertThat(repo.search(new BlockSearch(null, null, false, null, null, 0, 10)).total()).isEqualTo(1);
        assertThat(repo.search(new BlockSearch(null, null, null, Instant.now().plusSeconds(60), null, 0, 10)).total())
                .isZero();
        assertThat(repo.search(new BlockSearch(null, null, null, null, Instant.now().minusSeconds(3600), 0, 10))
                .total()).isZero();
    }

    // ------------------------------------------------------------------ sync

    private BlockSyncJob job(Clock clock) {
        return new BlockSyncJob(repo, writer, new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "srv1"), clock,
                LONG_BLOCK_SECONDS, 60_000, null);
    }

    @Test
    void sync_restoresLongBlockAfterNodeFlush() {
        service.recordSystemBlock(Dimension.USER, HASH, Stage.LONG_BLOCK, RuleId.R01, 86_400_000);
        try (var c = b.factory().getConnection()) {
            c.serverCommands().flushAll();
        }
        assertThat(exists(b, "aegis:blk:" + KEY)).isFalse();

        job(Clock.systemUTC()).sync();

        assertThat(get(b, "aegis:blk:" + KEY)).isEqualTo("4");
        assertThat(get(a, "aegis:blk:" + KEY)).isEqualTo("4");
        assertThat(pttl(b, "aegis:blk:" + KEY)).isBetween(86_000_000L, 86_400_000L);
    }

    @Test
    void sync_restoresManualBlockWithRemainingTtl() {
        service.manualBlock(Dimension.USER, HASH, Duration.ofMinutes(30), "r", "op");
        RedisTestSupport.flushAll();
        job(Clock.systemUTC()).sync();
        assertThat(get(a, "aegis:blk:" + KEY)).isEqualTo("5");
        assertThat(get(b, "aegis:blk:" + KEY)).isEqualTo("5");
        assertThat(pttl(b, "aegis:blk:" + KEY)).isBetween(1_700_000L, 1_800_000L);
    }

    @Test
    void sync_doesNotRestoreTempBlockOrReleasedOrExpired() {
        service.recordSystemBlock(Dimension.USER, hex(201), Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        BlockRecord released = service.manualBlock(Dimension.USER, hex(202), null, "r", "op");
        service.release(released.blockId(), "r", "op");
        repo.insert(new BlockRecord(null, Dimension.USER, hex(203), Stage.LONG_BLOCK, RuleId.R01,
                Instant.now().minusSeconds(200), Instant.now().minusSeconds(100), null, null, null, "SYSTEM", null,
                0));
        RedisTestSupport.flushAll();

        job(Clock.systemUTC()).sync();

        for (String k : List.of("U:" + hex(201), "U:" + hex(202), "U:" + hex(203))) {
            assertThat(exists(a, "aegis:blk:" + k)).as(k).isFalse();
            assertThat(exists(b, "aegis:blk:" + k)).as(k).isFalse();
        }
    }

    @Test
    void sync_updatesHitCount() {
        service.recordSystemBlock(Dimension.USER, HASH, Stage.LONG_BLOCK, RuleId.R01, 86_400_000);
        BlockTestSupport.set(a, "aegis:bh:" + KEY, "7");

        job(Clock.systemUTC()).sync();

        assertThat(jdbc.queryForObject("SELECT HIT_COUNT FROM DTC_BLOCK", Long.class)).isEqualTo(7);
        // a lost counter (node restarted) must not reset the stored value
        BlockTestSupport.set(a, "aegis:bh:" + KEY, "3");
        job(Clock.systemUTC()).syncUnlocked();
        assertThat(jdbc.queryForObject("SELECT HIT_COUNT FROM DTC_BLOCK", Long.class)).isEqualTo(7);
    }

    @Test
    void sync_reappliesReleaseOnNodeThatWasDown() {
        // R25: block lands on both nodes, then the release happens while node B is unreachable
        BlockRecord r = service.manualBlock(Dimension.USER, HASH, null, "r", "op1");
        assertThat(get(b, "aegis:blk:" + KEY)).isEqualTo("5");
        BlockService degraded = new BlockService(repo,
                new BlockRedisWriter(BlockTestSupport.nodes(a, BlockTestSupport.deadNode("B")), "aegis:"),
                new NoopAlert(), Clock.systemUTC(), LONG_BLOCK_SECONDS);
        degraded.release(r.blockId(), "mistake", "op2");
        assertThat(exists(a, "aegis:blk:" + KEY)).isFalse();
        assertThat(get(b, "aegis:blk:" + KEY)).isEqualTo("5"); // still blocked on B

        job(Clock.systemUTC()).sync();

        assertThat(exists(b, "aegis:blk:" + KEY)).isFalse();
        assertThat(exists(a, "aegis:blk:" + KEY)).isFalse();
    }

    @Test
    void sync_releaseNotReappliedWhenSubjectBlockedAgain() {
        BlockRecord first = service.manualBlock(Dimension.USER, HASH, null, "r", "op1");
        service.release(first.blockId(), "mistake", "op2");
        service.manualBlock(Dimension.USER, HASH, null, "again", "op1");
        job(Clock.systemUTC()).sync();
        assertThat(get(a, "aegis:blk:" + KEY)).isEqualTo("5");
        assertThat(get(b, "aegis:blk:" + KEY)).isEqualTo("5");
    }

    @Test
    void sync_oldReleasesAreIgnored() {
        BlockRecord r = service.manualBlock(Dimension.USER, HASH, null, "r", "op1");
        service.release(r.blockId(), "x", "op2");
        BlockTestSupport.set(a, "aegis:blk:" + KEY, "3"); // unrelated fresh system block
        Clock later = Clock.fixed(Instant.now().plusSeconds(LONG_BLOCK_SECONDS + 3600), ZoneOffset.UTC);
        job(later).sync();
        assertThat(get(a, "aegis:blk:" + KEY)).isEqualTo("3");
    }

    @Test
    void sync_withLockHeldByOtherServer_doesNothing() {
        service.manualBlock(Dimension.USER, HASH, null, "r", "op1");
        RedisTestSupport.flushAll();
        assertThat(new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "other")
                .tryLock("block-sync", Duration.ofSeconds(30))).isTrue();
        job(Clock.systemUTC()).sync();
        assertThat(exists(a, "aegis:blk:" + KEY)).isFalse();
    }

    @Test
    void sync_oneNodeDown_stillAppliesToLiveNode() {
        service.manualBlock(Dimension.USER, HASH, null, "r", "op1");
        RedisTestSupport.flushAll();
        BlockRedisWriter degraded = new BlockRedisWriter(
                BlockTestSupport.nodes(BlockTestSupport.deadNode("A"), b), "aegis:");
        new BlockSyncJob(repo, degraded, new RedisJobLock(BlockTestSupport.nodes(b), "aegis:", "s"), Clock.systemUTC(),
                LONG_BLOCK_SECONDS, 60_000, null).sync();
        assertThat(get(b, "aegis:blk:" + KEY)).isEqualTo("5");
    }

    @Test
    void jobLock_secondCallerFails() {
        RedisJobLock one = new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "srv1");
        RedisJobLock two = new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "srv2");
        assertThat(one.tryLock("j", Duration.ofSeconds(30))).isTrue();
        assertThat(two.tryLock("j", Duration.ofSeconds(30))).isFalse();
        assertThat(get(a, "aegis:lock:j")).isEqualTo("srv1");
        assertThat(get(b, "aegis:lock:j")).isEqualTo("srv1");
    }

    // ------------------------------------------------------------------ fix round 1

    private BlockRecord activeOfType(Stage type) {
        return repo.findActive(Instant.now()).stream().filter(x -> x.blockType() == type).findFirst().orElseThrow();
    }

    @Test
    void sync_releaseBetweenSnapshotAndRestore_doesNotReBlock() {
        BlockRecord r = service.manualBlock(Dimension.USER, HASH, null, "r", "op1");
        java.util.concurrent.atomic.AtomicBoolean fired = new java.util.concurrent.atomic.AtomicBoolean();
        BlockRepository hooked = new BlockRepository(ds, DbTestSupport.tables()) {
            @Override
            public List<BlockRecord> findActive(Instant now) {
                List<BlockRecord> snapshot = super.findActive(now);
                if (!fired.getAndSet(true)) {
                    service.release(r.blockId(), "released mid-sync", "op2");
                }
                return snapshot;
            }
        };
        new BlockSyncJob(hooked, writer, new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "s"),
                Clock.systemUTC(), LONG_BLOCK_SECONDS, 60_000, null).sync();

        assertThat(fired).isTrue();
        assertThat(exists(a, "aegis:blk:" + KEY)).isFalse();
        assertThat(exists(b, "aegis:blk:" + KEY)).isFalse();
    }

    @Test
    void release_systemLong_whileManualActive_keepsManualEnforced() {
        service.manualBlock(Dimension.USER, HASH, Duration.ofHours(2), "r", "op1");
        service.recordSystemBlock(Dimension.USER, HASH, Stage.LONG_BLOCK, RuleId.R01, 86_400_000);
        service.release(activeOfType(Stage.LONG_BLOCK).blockId(), "not a bot", "op2");

        assertThat(get(a, "aegis:blk:" + KEY)).isEqualTo("5");
        assertThat(get(b, "aegis:blk:" + KEY)).isEqualTo("5");
        assertThat(pttl(a, "aegis:blk:" + KEY)).isBetween(6_000_000L, 7_200_000L);
    }

    @Test
    void release_manual_whileTempActive_restoresTempWithRemainingTtl() {
        service.recordSystemBlock(Dimension.USER, HASH, Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        BlockRecord manual = service.manualBlock(Dimension.USER, HASH, Duration.ofHours(1), "r", "op1");
        service.release(manual.blockId(), "oops", "op2");

        assertThat(get(a, "aegis:blk:" + KEY)).isEqualTo("3");
        assertThat(get(b, "aegis:blk:" + KEY)).isEqualTo("3");
        assertThat(pttl(b, "aegis:blk:" + KEY)).isBetween(1L, 600_000L);
        // counters of the subject are gone
        assertThat(exists(a, "aegis:vc:" + KEY)).isFalse();
    }

    @Test
    void manualBlock_doesNotShortenLongerExistingBlock() {
        service.manualBlock(Dimension.USER, HASH, null, "indefinite", "op1");
        service.manualBlock(Dimension.USER, HASH, Duration.ofMinutes(5), "short", "op1");
        assertThat(pttl(a, "aegis:blk:" + KEY)).isGreaterThan(80_000_000L);
        assertThat(pttl(b, "aegis:blk:" + KEY)).isGreaterThan(80_000_000L);
    }

    @Test
    void manualBlock_subjectFormat_r27() {
        String badHex = "A".repeat(64);
        for (String bad : List.of("h", "ab", badHex, "g".repeat(64), hex(1) + "0", "raw-ci-value")) {
            assertThatThrownBy(() -> service.manualBlock(Dimension.USER, bad, null, "r", "op"))
                    .as(bad).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> service.manualBlock(Dimension.DEVICE, bad, null, "r", "op"))
                    .as(bad).isInstanceOf(IllegalArgumentException.class);
        }
        for (String bad : List.of("example.com", "1.2.3", "256.1.1.1", "01.2.3.4x", " 1.2.3.4", "1.2.3.4/32", "::g",
                hex(1))) {
            assertThatThrownBy(() -> service.manualBlock(Dimension.IP, bad, null, "r", "op"))
                    .as(bad).isInstanceOf(IllegalArgumentException.class);
        }
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class)).isZero();
        service.manualBlock(Dimension.DEVICE, hex(2), null, "r", "op");
        service.manualBlock(Dimension.IP, "203.0.113.9", null, "r", "op");
        service.manualBlock(Dimension.IP, "2001:db8::1", null, "r", "op");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class)).isEqualTo(3);
    }

    @Test
    void manualBlock_hugeDuration_isIllegalArgument() {
        assertThatThrownBy(() -> service.manualBlock(Dimension.USER, HASH, Duration.ofSeconds(Long.MAX_VALUE), "r",
                "op")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.manualBlock(Dimension.USER, HASH, Duration.ofDays(36500), "r", "op"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class)).isZero();
    }

    @Test
    void systemBlock_newTempAfterExpiry_isNewRow_butRepeatWithinSeconds_isDuplicate() {
        Instant t0 = Instant.parse("2026-12-10T00:00:00Z");
        BlockService s0 = new BlockService(repo, writer, new NoopAlert(), Clock.fixed(t0, ZoneOffset.UTC),
                LONG_BLOCK_SECONDS);
        s0.recordSystemBlock(Dimension.USER, HASH, Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        BlockService s1 = new BlockService(repo, writer, new NoopAlert(),
                Clock.fixed(t0.plusSeconds(2), ZoneOffset.UTC), LONG_BLOCK_SECONDS);
        s1.recordSystemBlock(Dimension.USER, HASH, Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class)).isEqualTo(1);
        // first still active, but 60s later this is a different block
        new BlockService(repo, writer, new NoopAlert(), Clock.fixed(t0.plusSeconds(60), ZoneOffset.UTC),
                LONG_BLOCK_SECONDS).recordSystemBlock(Dimension.USER, HASH, Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class)).isEqualTo(2);
        // after both expired
        new BlockService(repo, writer, new NoopAlert(), Clock.fixed(t0.plusSeconds(1500), ZoneOffset.UTC),
                LONG_BLOCK_SECONDS).recordSystemBlock(Dimension.USER, HASH, Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_BLOCK", Integer.class)).isEqualTo(3);
    }

    @Test
    void hitCountIsMaxOverWriteNodes() {
        service.recordSystemBlock(Dimension.USER, HASH, Stage.LONG_BLOCK, RuleId.R01, 86_400_000);
        BlockTestSupport.set(a, "aegis:bh:" + KEY, "3");
        BlockTestSupport.set(b, "aegis:bh:" + KEY, "5");

        job(Clock.systemUTC()).sync();

        assertThat(jdbc.queryForObject("SELECT HIT_COUNT FROM DTC_BLOCK", Long.class)).isEqualTo(5);
    }

    @Test
    void hitCountSkipsDownNode() {
        service.recordSystemBlock(Dimension.USER, HASH, Stage.LONG_BLOCK, RuleId.R01, 86_400_000);
        BlockTestSupport.set(b, "aegis:bh:" + KEY, "4");
        BlockRedisWriter oneDown = new BlockRedisWriter(BlockTestSupport.nodes(BlockTestSupport.deadNode("X"), b),
                "aegis:");

        new BlockSyncJob(repo, oneDown, new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "s"),
                Clock.systemUTC(), LONG_BLOCK_SECONDS, 60_000, null).sync();

        assertThat(jdbc.queryForObject("SELECT HIT_COUNT FROM DTC_BLOCK", Long.class)).isEqualTo(4);
    }

    @Test
    void hitCountAllDownKeepsStored() {
        service.recordSystemBlock(Dimension.USER, HASH, Stage.LONG_BLOCK, RuleId.R01, 86_400_000);
        BlockTestSupport.set(a, "aegis:bh:" + KEY, "7");
        job(Clock.systemUTC()).sync();
        assertThat(jdbc.queryForObject("SELECT HIT_COUNT FROM DTC_BLOCK", Long.class)).isEqualTo(7);

        BlockRedisWriter allDown = new BlockRedisWriter(
                BlockTestSupport.nodes(BlockTestSupport.deadNode("X"), BlockTestSupport.deadNode("Y")), "aegis:");
        assertThatThrownBy(() -> allDown.readHitCount(KEY)).isInstanceOf(RuntimeException.class);
        new BlockSyncJob(repo, allDown, new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "s"),
                Clock.systemUTC(), LONG_BLOCK_SECONDS, 60_000, null).sync();

        assertThat(jdbc.queryForObject("SELECT HIT_COUNT FROM DTC_BLOCK", Long.class)).isEqualTo(7);
    }

    @Test
    void sync_hitCountFailureOnOneBlock_doesNotSkipOthers() {
        service.recordSystemBlock(Dimension.USER, hex(11), Stage.LONG_BLOCK, RuleId.R01, 86_400_000);
        service.recordSystemBlock(Dimension.USER, hex(12), Stage.LONG_BLOCK, RuleId.R01, 86_400_000);
        BlockTestSupport.set(a, "aegis:bh:U:" + hex(11), "5");
        BlockTestSupport.set(a, "aegis:bh:U:" + hex(12), "9");
        BlockRedisWriter flaky = new BlockRedisWriter(BlockTestSupport.bothNodes(), "aegis:") {
            @Override
            public long readHitCount(String subjectKey) {
                if (subjectKey.endsWith(hex(11))) {
                    throw new IllegalStateException("redis hiccup");
                }
                return super.readHitCount(subjectKey);
            }
        };
        new BlockSyncJob(repo, flaky, new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "s"),
                Clock.systemUTC(), LONG_BLOCK_SECONDS, 60_000, null).sync();
        assertThat(jdbc.queryForObject("SELECT HIT_COUNT FROM DTC_BLOCK WHERE SUBJECT_HASH = ?", Long.class,
                hex(12))).isEqualTo(9);
    }

    @Test
    void updateHitCount_isMonotonic() {
        service.recordSystemBlock(Dimension.USER, HASH, Stage.LONG_BLOCK, RuleId.R01, 86_400_000);
        String id = repo.findActive(Instant.now()).get(0).blockId();
        repo.updateHitCount(id, 7);
        repo.updateHitCount(id, 3);
        assertThat(repo.findById(id).orElseThrow().hitCount()).isEqualTo(7);
    }

    @Test
    void sync_restoreTtlIsComputedAtWriteTime() {
        Instant base = Instant.now();
        service.recordSystemBlock(Dimension.USER, HASH, Stage.LONG_BLOCK, RuleId.R01, 1_000_000);
        java.util.concurrent.atomic.AtomicInteger n = new java.util.concurrent.atomic.AtomicInteger();
        Clock stepping = new Clock() {
            @Override
            public java.time.ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return base.plusSeconds(400L * n.getAndIncrement());
            }
        };
        job(stepping).syncUnlocked();
        // snapshot at base (1000s left); the write happens at a later clock reading, so < 700s remain
        assertThat(pttl(a, "aegis:blk:" + KEY)).isBetween(1L, 700_000L);
    }

    // ------------------------------------------------------------------ fix round 2

    @Test
    void sync_longReleasedMidSync_whileTempActive_leavesTempLevelAndTtl() {
        service.recordSystemBlock(Dimension.USER, HASH, Stage.TEMP_BLOCK, RuleId.R01, 600_000);
        service.recordSystemBlock(Dimension.USER, HASH, Stage.LONG_BLOCK, RuleId.R01, 86_400_000);
        BlockRecord lng = activeOfType(Stage.LONG_BLOCK);
        java.util.concurrent.atomic.AtomicBoolean fired = new java.util.concurrent.atomic.AtomicBoolean();
        BlockRepository hooked = new BlockRepository(ds, DbTestSupport.tables()) {
            @Override
            public List<BlockRecord> findActive(Instant now) {
                List<BlockRecord> snapshot = super.findActive(now);
                if (!fired.getAndSet(true)) {
                    service.release(lng.blockId(), "released mid-sync", "op2");
                }
                return snapshot;
            }
        };
        new BlockSyncJob(hooked, writer, new RedisJobLock(BlockTestSupport.bothNodes(), "aegis:", "s"),
                Clock.systemUTC(), LONG_BLOCK_SECONDS, 60_000, null).sync();

        for (NamedNode n : List.of(a, b)) {
            assertThat(get(n, "aegis:blk:" + KEY)).isEqualTo("3");
            assertThat(pttl(n, "aegis:blk:" + KEY)).isBetween(1L, 600_000L);
        }
    }

    @Test
    void release_expiredRow_updatesOracleOnly_redisUntouched() {
        String id = repo.insert(new BlockRecord(null, Dimension.USER, HASH, Stage.TEMP_BLOCK, RuleId.R01,
                Instant.now().minusSeconds(900), Instant.now().minusSeconds(300), null, null, null, "SYSTEM", null,
                0));
        for (NamedNode n : List.of(a, b)) {
            for (String f : List.of("vc", "mvc", "tc", "bh")) {
                BlockTestSupport.set(n, "aegis:" + f + ":" + KEY, "2");
            }
        }
        BlockTestSupport.set(a, "aegis:blk:" + KEY, "3"); // set by Lua, row not recorded yet

        service.release(id, "cleanup", "op");

        assertThat(repo.findById(id).orElseThrow().releasedBy()).isEqualTo("op");
        for (NamedNode n : List.of(a, b)) {
            for (String f : List.of("vc", "mvc", "tc", "bh")) {
                assertThat(get(n, "aegis:" + f + ":" + KEY)).as("%s on %s", f, n.name()).isEqualTo("2");
            }
        }
        assertThat(get(a, "aegis:blk:" + KEY)).isEqualTo("3");
    }

    @Test
    void manualBlock_ipIsStoredCanonical_andMatchesEngineKey() throws Exception {
        BlockRecord r = service.manualBlock(Dimension.IP, "2001:0DB8:0:0:0:0:0:1", Duration.ofHours(1), "r", "op");
        assertThat(r.subjectHash()).isEqualTo("2001:db8::1");
        assertThat(jdbc.queryForObject("SELECT SUBJECT_HASH FROM DTC_BLOCK", String.class)).isEqualTo("2001:db8::1");
        assertThat(service.manualBlock(Dimension.IP, "::ffff:10.0.0.1", null, "r", "op").subjectHash())
                .isEqualTo("10.0.0.1");

        // what the engine would key for that remote address
        org.springframework.mock.web.MockHttpServletRequest req = new org.springframework.mock.web.MockHttpServletRequest();
        req.setRemoteAddr("2001:0db8:0:0:0:0:0:1");
        kr.co.hectofinancial.common.detection.identity.ClientIdentity id = new kr.co.hectofinancial.common.detection.identity.DefaultClientIdentityResolver(
                new kr.co.hectofinancial.common.detection.identity.SubjectHasher("s"),
                new kr.co.hectofinancial.common.detection.identity.ClientIpResolver(List.of()),
                new DetectionProperties.Identity()).resolve(req);
        String engineKey = id.subjectKey(Dimension.IP).orElseThrow();

        DetectionScriptRunner runner = new DetectionScriptRunner(new ObjectMapper(), "aegis:", EXECUTOR);
        EscalationPolicy policy = EscalationPolicy.from(new DetectionProperties.Escalation());
        SubjectResult s = runner.run(a, System.currentTimeMillis(),
                List.of(new SubjectCheck(engineKey, Dimension.IP, Stage.TEMP_BLOCK, List.of())), policy)
                .get(5, TimeUnit.SECONDS).subjects().get(0);
        assertThat(s.blockedStage()).isEqualTo(Stage.MANUAL_BLOCK);
    }

    private static class NoopAlert implements DetectionAlertNotifier {
        @Override
        public void blockStarted(Dimension d, String subjectHash, Stage stage, RuleId cause) {
        }

        @Override
        public void redisUnavailable(String detail) {
        }

        @Override
        public void evidenceFallback(int count, String reason) {
        }

        @Override
        public void ruleChanged(RuleId id, String operator) {
        }
    }
}
