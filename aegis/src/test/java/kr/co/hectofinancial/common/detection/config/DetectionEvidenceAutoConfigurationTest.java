package kr.co.hectofinancial.common.detection.config;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.engine.DetectionEventSink;
import kr.co.hectofinancial.common.detection.evidence.AsyncEvidenceWriter;
import kr.co.hectofinancial.common.detection.evidence.EvidenceReimporter;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import java.nio.file.Path;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

class DetectionEvidenceAutoConfigurationTest {

    @Configuration(proxyBeanMethods = false)
    static class Ds {
        @Bean
        DataSource dataSource() {
            return DbTestSupport.dataSource();
        }
    }

    @TempDir
    Path dir;

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionJdbcAutoConfiguration.class,
                        DetectionEvidenceAutoConfiguration.class, DetectionFallbackAutoConfiguration.class))
                .withPropertyValues("detection.hmac-secret=s3cret",
                        "detection.evidence.fallback-file=" + dir.resolve("f.log").toString().replace('\\', '/'));
    }

    @Test
    void withDataSource_sinkIsAsyncEvidenceWriter() {
        runner().withUserConfiguration(Ds.class).run(ctx -> {
            assertThat(ctx).hasSingleBean(DetectionEventSink.class);
            assertThat(ctx.getBean(DetectionEventSink.class)).isInstanceOf(AsyncEvidenceWriter.class);
            assertThat(ctx).hasSingleBean(EvidenceReimporter.class);
            assertThat(ctx.getBean(AsyncEvidenceWriter.class).isRunning()).isTrue();
        });
    }

    @Test
    void withoutDataSource_sinkIsFallback() {
        runner().run(ctx -> {
            assertThat(ctx).hasSingleBean(DetectionEventSink.class);
            assertThat(ctx.getBean(DetectionEventSink.class)).isNotInstanceOf(AsyncEvidenceWriter.class);
            assertThat(ctx).doesNotHaveBean(EvidenceReimporter.class);
        });
    }

    @Test
    void defaultFallbackFile_includesServerId() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionJdbcAutoConfiguration.class,
                        DetectionEvidenceAutoConfiguration.class, DetectionFallbackAutoConfiguration.class))
                .withPropertyValues("detection.hmac-secret=s3cret", "detection.server-id=jeus 1")
                .withUserConfiguration(Ds.class).run(ctx -> {
                    var log = ctx.getBean(kr.co.hectofinancial.common.detection.evidence.EvidenceFallbackLog.class);
                    assertThat(log.file().toString().replace('\\', '/')).isEqualTo("logs/detection-evidence-jeus_1.log");
                });
    }

    @Configuration(proxyBeanMethods = false)
    static class StrictDs {
        @Bean
        DataSource dataSource() {
            return DbTestSupport.strictPool(DbTestSupport.dataSource());
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class ForeignTx {
        @Bean
        org.springframework.transaction.PlatformTransactionManager foreignTm() {
            return new org.springframework.jdbc.datasource.DataSourceTransactionManager(
                    new org.springframework.jdbc.datasource.DriverManagerDataSource(
                            "jdbc:h2:mem:foreign;DB_CLOSE_DELAY=-1", "sa", ""));
        }
    }

    @Test
    void foreignTransactionManager_doesNotAffectEvidenceCommit() {
        DbTestSupport.truncateAll();
        runner().withUserConfiguration(StrictDs.class, ForeignTx.class).run(ctx -> {
            var repo = ctx.getBean(kr.co.hectofinancial.common.detection.evidence.EvidenceJdbcRepository.class);
            repo.insertBatch(java.util.List.of(new kr.co.hectofinancial.common.detection.evidence.DetectionEvent("fx",
                    java.time.Instant.now(), null, null, null, null, null, null, null, null, null, null, null, null,
                    null, null, null, null, null, null, null, null, null)));
            assertThat(new org.springframework.jdbc.core.JdbcTemplate(DbTestSupport.dataSource())
                    .queryForObject("SELECT COUNT(*) FROM DTC_EVENT", Long.class)).isEqualTo(1L);
        });
    }

    // R38: every server reimports its own fallback file on a schedule, no operator call needed
    @Test
    void scheduledReimport_runsWithoutOperator() throws Exception {
        DbTestSupport.truncateAll();
        Path file = dir.resolve("f.log");
        new kr.co.hectofinancial.common.detection.evidence.EvidenceFallbackLog(file,
                kr.co.hectofinancial.common.detection.evidence.EvidenceFallbackLog.newObjectMapper())
                .write(java.util.List.of(new kr.co.hectofinancial.common.detection.evidence.DetectionEvent("scheduled-1",
                        java.time.Instant.now(), null, null, null, null, null, null, null, null, null, null, null,
                        null, null, null, null, null, null, null, null, null, null)));
        runner().withUserConfiguration(Ds.class)
                .withPropertyValues("detection.evidence.reimport-ms=100", "detection.server-id=srv-r38")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    var jdbc = new org.springframework.jdbc.core.JdbcTemplate(DbTestSupport.dataSource());
                    long deadline = System.currentTimeMillis() + 10_000;
                    while (jdbc.queryForObject("SELECT COUNT(*) FROM DTC_EVENT WHERE EVENT_ID = 'scheduled-1'",
                            Long.class) == 0 && System.currentTimeMillis() < deadline) {
                        Thread.sleep(50);
                    }
                    assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM DTC_EVENT WHERE EVENT_ID = 'scheduled-1'",
                            Long.class)).isEqualTo(1L);
                    assertThat(ctx.getBean(EvidenceReimporter.class).reimport().serverId()).isEqualTo("srv-r38");
                });
    }

    @Test
    void reimportInterval_defaultsToFiveMinutes() {
        assertThat(new DetectionProperties().getEvidence().getReimportMs()).isEqualTo(300_000L);
    }
}
