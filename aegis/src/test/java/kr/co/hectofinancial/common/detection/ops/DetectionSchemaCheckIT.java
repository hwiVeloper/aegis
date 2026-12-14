package kr.co.hectofinancial.common.detection.ops;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import kr.co.hectofinancial.common.detection.block.BlockTestSupport;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.engine.NamedNode;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLTransientConnectionException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.sql.DataSource;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DelegatingDataSource;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Design 3.2 (user decision 2026-12-11): when the tables or columns the library uses are missing, aegis does not load
 * (startup still succeeds and the service runs untouched); when the check cannot decide, aegis stays active and
 * re-checks until it can.
 */
class DetectionSchemaCheckIT {

    static final String KEY = "schema-check-admin-key-0123456789";
    static final ListAppender<ILoggingEvent> LOGS = new ListAppender<>();

    /**
     * Boot re-initialises Logback when each context starts (dropping appenders), so the capture is attached from a
     * bean of the context itself: after logging is set up, before the table check runs.
     */
    static void captureLogs() {
        Logger logger = (Logger) LoggerFactory.getLogger(DetectionSchemaCheck.class);
        if (!LOGS.isStarted()) {
            LOGS.start();
        }
        if (logger.getAppender(LOGS.getName()) == null) {
            logger.addAppender(LOGS);
        }
    }

    static {
        LOGS.setName("schema-check-it");
    }

    static List<ILoggingEvent> logs(Level level, String containing) {
        return LOGS.list.stream().filter(e -> e.getLevel() == level)
                .filter(e -> e.getFormattedMessage().contains(containing)).toList();
    }

    /** Host app: tables {@code it.prefix}* with an optional defect, a DataSource that can simulate an outage. */
    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class App {

        @Bean
        FlakyDataSource dataSource(Environment env) throws SQLException {
            captureLogs();
            String prefix = env.getRequiredProperty("it.prefix");
            DataSource shared = DbTestSupport.dataSource("", prefix);
            try (Connection c = shared.getConnection(); Statement st = c.createStatement()) {
                switch (env.getProperty("it.defect", "none")) {
                    case "drop-event" -> st.execute("DROP TABLE IF EXISTS " + prefix + "EVENT");
                    case "drop-column" -> st.execute("ALTER TABLE " + prefix + "EVENT DROP COLUMN IF EXISTS TRACE_ID");
                    // a table made from the 1.1.0-POC template: numeric identity key
                    case "numeric-key" -> st.execute("ALTER TABLE " + prefix + "BLOCK ALTER COLUMN BLOCK_ID SET DATA TYPE NUMBER(19)");
                    default -> { }
                }
            }
            return new FlakyDataSource(shared, env.getProperty("it.flaky", Boolean.class, false));
        }

        @Bean
        DetectionRedisNodes detectionRedisNodes() {
            RedisTestSupport.flushAll(); // before anything of this context can touch Redis
            return BlockTestSupport.bothNodes();
        }

        @Bean
        RecordingAlert recordingAlert() {
            return new RecordingAlert();
        }

        @RestController
        static class Ping {
            @GetMapping("/ping")
            String ping() {
                return "pong";
            }
        }
    }

    /** Throws a connection error while {@link #failing} is set. */
    static final class FlakyDataSource extends DelegatingDataSource {
        volatile boolean failing;

        FlakyDataSource(DataSource target, boolean failing) {
            super(target);
            this.failing = failing;
        }

        @Override
        public Connection getConnection() throws SQLException {
            if (failing) {
                throw new SQLTransientConnectionException("simulated outage");
            }
            return super.getConnection();
        }
    }

    static final class RecordingAlert implements DetectionAlertNotifier {
        final List<String> inactive = new CopyOnWriteArrayList<>();
        final List<String> threads = new CopyOnWriteArrayList<>();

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

        @Override
        public void detectionInactive(String reason) {
            threads.add(Thread.currentThread().getName());
            inactive.add(reason);
        }
    }

    static long detKeys() {
        long n = 0;
        for (NamedNode node : List.of(RedisTestSupport.nodeA(), RedisTestSupport.nodeB())) {
            try (RedisConnection c = node.factory().getConnection()) {
                n += c.keyCommands().keys("aegis:*".getBytes(StandardCharsets.UTF_8)).size();
            }
        }
        return n;
    }

    static long rows(String table) {
        return new JdbcTemplate(DbTestSupport.dataSource()).queryForObject("SELECT COUNT(*) FROM " + table,
                Long.class);
    }

    /** Asserts the whole "aegis does not load" contract of design 3.2. */
    static void assertInactive(MockMvc mvc, DetectionActivation activation, DetectionScheduler scheduler,
            RecordingAlert alert, String prefix) throws Exception {
        assertThat(activation.isActive()).isFalse();
        // the alert reaches the service bean asynchronously, on the aegis-alert thread
        await().atMost(Duration.ofSeconds(10)).untilAsserted(() -> assertThat(alert.inactive).hasSize(1));
        assertThat(alert.threads).containsExactly("aegis-alert");
        assertThat(scheduler.taskNames()).isEmpty();
        assertThat(scheduler.isRunning()).isFalse();

        for (int i = 0; i < 600; i++) {
            mvc.perform(get("/ping").header("User-Agent", "curl/8.0")).andExpect(status().isOk());
        }
        assertThat(detKeys()).isZero();

        // admin API: access control first (normal 401/403, nothing revealed), 503 only for authorised callers
        String noKey = mvc.perform(get("/internal/detection/rules").header("X-Operator-Id", "op-kim"))
                .andExpect(status().isUnauthorized()).andReturn().getResponse().getContentAsString();
        assertThat(noKey).doesNotContain("INACTIVE").doesNotContain("tables");
        String foreign = mvc.perform(get("/internal/detection/rules").header("X-Admin-Api-Key", KEY)
                        .header("X-Operator-Id", "op-kim").with(r -> {
                            r.setRemoteAddr("10.9.9.9");
                            return r;
                        }))
                .andExpect(status().isForbidden()).andReturn().getResponse().getContentAsString();
        assertThat(foreign).doesNotContain("INACTIVE");
        mvc.perform(get("/internal/detection/rules").header("X-Admin-Api-Key", KEY)
                        .header("X-Operator-Id", "op-kim"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("DETECTION_INACTIVE"))
                .andExpect(jsonPath("$.message").exists());

        // nothing was written: no rule seed, no audit row
        assertThat(rows(prefix + "RULE")).isZero();
        assertThat(rows(prefix + "ADMIN_AUDIT")).isZero();
        // the alert reaches the service bean asynchronously, on the aegis-alert thread
        await().atMost(Duration.ofSeconds(10)).untilAsserted(() -> assertThat(alert.inactive).hasSize(1));
    }

    @Nested
    @SpringBootTest(classes = App.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
            "it.prefix=SCA_", "aegis.jdbc.table-prefix=SCA_", "aegis.hmac-secret=sc-hmac",
            "aegis.admin.api-key=" + KEY, "aegis.evidence.fallback-file=build/tmp/schema-check/a.log"})
    @AutoConfigureMockMvc
    @DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
    class CompleteSchema {
        @Autowired DetectionActivation activation;
        @Autowired DetectionScheduler scheduler;
        @Autowired RecordingAlert alert;
        @Autowired MockMvc mvc;

        @Test
        void staysActive_andRunsTheJobs() throws Exception {
            assertThat(activation.isActive()).isTrue();
            assertThat(alert.inactive).isEmpty();
            assertThat(scheduler.taskNames()).contains("rule-refresh", "block-sync").doesNotContain("schema-recheck");
            assertThat(rows("SCA_RULE")).isEqualTo(RuleId.values().length);
            mvc.perform(get("/internal/detection/rules").header("X-Admin-Api-Key", KEY)
                    .header("X-Operator-Id", "op-kim")).andExpect(status().isOk());
        }
    }

    @Nested
    @SpringBootTest(classes = App.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
            "it.prefix=SCB_", "it.defect=drop-event", "aegis.jdbc.table-prefix=SCB_",
            "aegis.hmac-secret=sc-hmac", "aegis.admin.api-key=" + KEY,
            "aegis.admin.allowed-ips=127.0.0.1", "aegis.evidence.fallback-file=build/tmp/schema-check/b.log"})
    @AutoConfigureMockMvc
    @DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
    class MissingEventTable {
        @Autowired DetectionActivation activation;
        @Autowired DetectionScheduler scheduler;
        @Autowired RecordingAlert alert;
        @Autowired MockMvc mvc;

        @Test
        void aegisDoesNotLoad_serviceRunsUntouched() throws Exception {
            assertInactive(mvc, activation, scheduler, alert, "SCB_");
            assertThat(logs(Level.ERROR, "SCB_EVENT")).hasSize(1);
            assertThat(alert.inactive.get(0)).contains("SCB_EVENT");
        }
    }

    @Nested
    @SpringBootTest(classes = App.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
            "it.prefix=SCC_", "it.defect=drop-column", "aegis.jdbc.table-prefix=SCC_",
            "aegis.hmac-secret=sc-hmac", "aegis.admin.api-key=" + KEY,
            "aegis.admin.allowed-ips=127.0.0.1", "aegis.evidence.fallback-file=build/tmp/schema-check/c.log"})
    @AutoConfigureMockMvc
    @DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
    class MissingEventColumn {
        @Autowired DetectionActivation activation;
        @Autowired DetectionScheduler scheduler;
        @Autowired RecordingAlert alert;
        @Autowired MockMvc mvc;

        @Test
        void aegisDoesNotLoad_logNamesTheColumn() throws Exception {
            assertInactive(mvc, activation, scheduler, alert, "SCC_");
            List<ILoggingEvent> errors = logs(Level.ERROR, "SCC_EVENT");
            assertThat(errors).hasSize(1);
            assertThat(errors.get(0).getFormattedMessage()).contains("TRACE_ID");
            assertThat(alert.inactive.get(0)).contains("TRACE_ID");
        }
    }

    @Nested
    @SpringBootTest(classes = App.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
            "it.prefix=SCN_", "it.defect=numeric-key", "aegis.jdbc.table-prefix=SCN_",
            "aegis.hmac-secret=sc-hmac", "aegis.admin.api-key=" + KEY,
            "aegis.admin.allowed-ips=127.0.0.1", "aegis.evidence.fallback-file=build/tmp/schema-check/n.log"})
    @AutoConfigureMockMvc
    @DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
    class NumericKeyColumn {
        @Autowired DetectionActivation activation;
        @Autowired DetectionScheduler scheduler;
        @Autowired RecordingAlert alert;
        @Autowired MockMvc mvc;

        @Test
        void aegisDoesNotLoad_logSaysToRecreateTheTable() throws Exception {
            assertInactive(mvc, activation, scheduler, alert, "SCN_");
            List<ILoggingEvent> errors = logs(Level.ERROR, "SCN_BLOCK");
            assertThat(errors).hasSize(1);
            assertThat(errors.get(0).getFormattedMessage()).contains("BLOCK_ID").contains("schema-oracle.sql");
            assertThat(alert.inactive.get(0)).contains("BLOCK_ID");
        }
    }

    @Nested
    @SpringBootTest(classes = App.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
            "it.prefix=SCD_", "it.defect=drop-event", "it.flaky=true", "aegis.jdbc.table-prefix=SCD_",
            "aegis.jdbc.schema-recheck-ms=100", "aegis.hmac-secret=sc-hmac", "aegis.admin.allowed-ips=127.0.0.1",
            "aegis.admin.api-key=" + KEY, "aegis.evidence.fallback-file=build/tmp/schema-check/d.log"})
    @AutoConfigureMockMvc
    @DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
    class UndecidedThenMissing {
        @Autowired DetectionActivation activation;
        @Autowired DetectionScheduler scheduler;
        @Autowired RecordingAlert alert;
        @Autowired FlakyDataSource dataSource;
        @Autowired MockMvc mvc;

        @Test
        void staysActiveWhileUndecided_thenSwitchesOff() throws Exception {
            assertThat(activation.isActive()).isTrue();
            assertThat(logs(Level.WARN, "SCD_")).isNotEmpty();
            assertThat(scheduler.taskNames()).contains("schema-recheck", "rule-refresh");
            Thread.sleep(300); // several rechecks while the database is still unreachable
            assertThat(activation.isActive()).isTrue();
            assertThat(alert.inactive).isEmpty();

            dataSource.failing = false;
            await().atMost(Duration.ofSeconds(10)).until(() -> !activation.isActive());
            await().atMost(Duration.ofSeconds(10)).until(() -> !scheduler.isRunning());
            assertThat(scheduler.taskNames()).isEmpty();
            // the alert reaches the service bean asynchronously, on the aegis-alert thread
        await().atMost(Duration.ofSeconds(10)).untilAsserted(() -> assertThat(alert.inactive).hasSize(1));
            assertThat(logs(Level.ERROR, "SCD_EVENT")).hasSize(1);
            RedisTestSupport.flushAll(); // jobs ran while active; from now on nothing may touch Redis
            assertInactive(mvc, activation, scheduler, alert, "SCD_");
        }
    }

    @Nested
    @SpringBootTest(classes = App.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK, properties = {
            "it.prefix=SCE_", "it.flaky=true", "aegis.jdbc.table-prefix=SCE_",
            "aegis.jdbc.schema-recheck-ms=100", "aegis.hmac-secret=sc-hmac",
            "aegis.admin.api-key=" + KEY, "aegis.evidence.fallback-file=build/tmp/schema-check/e.log"})
    @DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
    class UndecidedThenPresent {
        @Autowired DetectionActivation activation;
        @Autowired DetectionScheduler scheduler;
        @Autowired RecordingAlert alert;
        @Autowired FlakyDataSource dataSource;

        @Test
        void staysActive_andStopsRechecking() throws Exception {
            assertThat(activation.isActive()).isTrue();
            assertThat(scheduler.taskNames()).contains("schema-recheck");

            dataSource.failing = false;
            await().atMost(Duration.ofSeconds(10))
                    .until(() -> !scheduler.taskNames().contains("schema-recheck"));
            assertThat(activation.isActive()).isTrue();
            assertThat(scheduler.isRunning()).isTrue();
            assertThat(scheduler.taskNames()).contains("rule-refresh", "block-sync");
            assertThat(alert.inactive).isEmpty();
        }
    }

    /**
     * Host app whose own database initialisation (spring.sql.init) creates the aegis tables: no DataSource bean of
     * its own, no pre-applied schema. The check must wait for that initialisation, even with an embedded server whose
     * filter registrations are created early (onRefresh).
     */
    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class SqlInitApp {
        @Bean
        DetectionRedisNodes detectionRedisNodes() {
            return BlockTestSupport.bothNodes();
        }

        @Bean
        RecordingAlert recordingAlert() {
            return new RecordingAlert();
        }
    }

    @Nested
    @SpringBootTest(classes = SqlInitApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
            properties = {"aegis.jdbc.table-prefix=SQI_", "aegis.hmac-secret=sc-hmac",
                    "aegis.admin.api-key=" + KEY, "aegis.evidence.fallback-file=build/tmp/schema-check/f.log",
                    "spring.datasource.url=jdbc:h2:mem:aegis-sqlinit;MODE=Oracle;DB_CLOSE_DELAY=-1;"
                            + "DATABASE_TO_UPPER=TRUE",
                    "spring.datasource.username=sa", "spring.datasource.password=", "spring.sql.init.mode=always"})
    @DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
    class TablesCreatedByHostSqlInit {
        @Autowired DetectionActivation activation;
        @Autowired RecordingAlert alert;
        @Autowired DataSource dataSource;

        @DynamicPropertySource
        static void schema(DynamicPropertyRegistry r) throws java.io.IOException {
            java.nio.file.Path file = java.nio.file.Path.of("build/tmp/schema-check/sqlinit-schema.sql");
            java.nio.file.Files.createDirectories(file.getParent());
            java.nio.file.Files.writeString(file, DbTestSupport.renderedDdl("", "SQI_"), StandardCharsets.UTF_8);
            r.add("spring.sql.init.schema-locations", () -> file.toUri().toString());
        }

        @Test
        void checkWaitsForHostInitialisation_aegisActive() {
            assertThat(activation.isActive()).as(String.valueOf(activation.inactiveReason())).isTrue();
            assertThat(alert.inactive).isEmpty();
            assertThat(new JdbcTemplate(dataSource).queryForObject("SELECT COUNT(*) FROM SQI_RULE", Long.class))
                    .isEqualTo(RuleId.values().length);
        }
    }
}
