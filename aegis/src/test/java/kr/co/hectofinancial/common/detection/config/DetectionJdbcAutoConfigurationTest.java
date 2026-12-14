package kr.co.hectofinancial.common.detection.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.RuleMode;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.engine.DetectionEventSink;
import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;
import kr.co.hectofinancial.common.detection.evidence.AsyncEvidenceWriter;
import kr.co.hectofinancial.common.detection.evidence.DetectionDatabase;
import kr.co.hectofinancial.common.detection.evidence.DetectionIdGenerator;
import kr.co.hectofinancial.common.detection.evidence.DetectionTables;
import kr.co.hectofinancial.common.detection.evidence.IdFormat;
import kr.co.hectofinancial.common.detection.evidence.IdTable;
import java.util.Map;
import kr.co.hectofinancial.common.detection.evidence.EvidenceJdbcRepository;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import java.nio.file.Path;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.AutoConfigureOrder;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.core.Ordered;
import org.springframework.jdbc.datasource.DelegatingDataSource;

@ExtendWith(OutputCaptureExtension.class)
class DetectionJdbcAutoConfigurationTest {

    /** Distinct instances over the same H2 database, so "which bean was chosen" is observable by identity. */
    static DataSource wrap() {
        return new DelegatingDataSource(DbTestSupport.dataSource());
    }

    @Configuration(proxyBeanMethods = false)
    static class One {
        @Bean
        DataSource only() {
            return wrap();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class TwoWithPrimary {
        @Bean
        DataSource first() {
            return wrap();
        }

        @Bean
        @Primary
        DataSource second() {
            return wrap();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class TwoWithoutPrimary {
        @Bean
        DataSource first() {
            return wrap();
        }

        @Bean
        DataSource second() {
            return wrap();
        }
    }

    /**
     * A DataSource from another auto-configuration (e.g. a company common module) with the default order whose name
     * sorts after DetectionJdbcAutoConfiguration: without an explicit aegis order it would be processed later.
     */
    @Configuration(proxyBeanMethods = false)
    static class OtherModuleDataSourceAutoConfiguration {
        @Bean
        DataSource commonDataSource() {
            return wrap();
        }
    }

    /** A DataSource registered by an auto-configuration that insists on running last. */
    @Configuration(proxyBeanMethods = false)
    @AutoConfigureOrder(Ordered.LOWEST_PRECEDENCE)
    static class LastDataSourceAutoConfiguration {
        @Bean
        DataSource lastDataSource() {
            return wrap();
        }
    }

    @TempDir
    Path dir;

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionJdbcAutoConfiguration.class, DetectionEvidenceAutoConfiguration.class,
                        DetectionRuleAutoConfiguration.class, DetectionFallbackAutoConfiguration.class))
                .withPropertyValues("aegis.hmac-secret=s3cret",
                        "aegis.evidence.fallback-file=" + dir.resolve("f.log").toString().replace('\\', '/'));
    }

    @Test
    void singleDataSource_isUsed_withDefaultTables() {
        runner().withUserConfiguration(One.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            DetectionDatabase db = ctx.getBean(DetectionDatabase.class);
            assertThat(db.dataSource()).isSameAs(ctx.getBean("only"));
            assertThat(db.tables()).isEqualTo(DetectionTables.of("", "DTC_"));
            assertThat(ctx).hasSingleBean(EvidenceJdbcRepository.class);
        });
    }

    @Test
    void twoDataSources_withPrimary_usesPrimary() {
        runner().withUserConfiguration(TwoWithPrimary.class).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(DetectionDatabase.class).dataSource()).isSameAs(ctx.getBean("second"));
        });
    }

    @Test
    void twoDataSources_withoutPrimary_failsStartupNamingTheProperty() {
        runner().withUserConfiguration(TwoWithoutPrimary.class).run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(ctx.getStartupFailure()).rootCause().hasMessageContaining("aegis.jdbc.data-source")
                    .hasMessageContaining("first").hasMessageContaining("second");
        });
    }

    @Test
    void namedDataSource_isUsedEvenWithoutPrimary() {
        runner().withUserConfiguration(TwoWithoutPrimary.class)
                .withPropertyValues("aegis.jdbc.data-source=second").run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(DetectionDatabase.class).dataSource()).isSameAs(ctx.getBean("second"));
                });
    }

    @Test
    void namedDataSource_overridesPrimary() {
        runner().withUserConfiguration(TwoWithPrimary.class)
                .withPropertyValues("aegis.jdbc.data-source=first").run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(DetectionDatabase.class).dataSource()).isSameAs(ctx.getBean("first"));
                });
    }

    @Test
    void unknownDataSourceName_failsStartupNamingPropertyAndBean() {
        runner().withUserConfiguration(TwoWithPrimary.class)
                .withPropertyValues("aegis.jdbc.data-source=nope").run(ctx -> {
                    assertThat(ctx).hasFailed();
                    assertThat(ctx.getStartupFailure()).rootCause().hasMessageContaining("aegis.jdbc.data-source")
                            .hasMessageContaining("nope");
                });
    }

    @Test
    void invalidPrefix_failsStartup() {
        runner().withUserConfiguration(One.class).withPropertyValues("aegis.jdbc.table-prefix=A;DROP")
                .run(ctx -> {
                    assertThat(ctx).hasFailed();
                    assertThat(ctx.getStartupFailure()).rootCause()
                            .hasMessageContaining("aegis.jdbc.table-prefix");
                });
    }

    @Test
    void prefixAndSchema_areApplied() {
        DbTestSupport.dataSource("AEGIS_CFG", "CF_");
        runner().withUserConfiguration(One.class)
                .withPropertyValues("aegis.jdbc.table-prefix=CF_", "aegis.jdbc.schema=AEGIS_CFG")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(DetectionDatabase.class).tables())
                            .isEqualTo(DetectionTables.of("AEGIS_CFG", "CF_"));
                });
    }

    @Test
    void noDataSource_noDatabaseBean_fallbackSinkKept() {
        runner().run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(DetectionDatabase.class);
            assertThat(ctx).doesNotHaveBean(EvidenceJdbcRepository.class);
            assertThat(ctx).hasSingleBean(DetectionEventSink.class);
            assertThat(ctx.getBean(DetectionEventSink.class)).isNotInstanceOf(AsyncEvidenceWriter.class);
        });
    }

    @Test
    void noDataSource_warnsThatEvidenceIsOnlyLogged(CapturedOutput output) {
        runner().run(ctx -> assertThat(ctx).hasNotFailed());
        assertThat(output.getAll()).contains("증적 DB 미설정").contains("로그로만");
    }

    @Test
    void noDataSource_fallbackSinkLogsEachEventAtInfo(CapturedOutput output) {
        runner().run(ctx -> ctx.getBean(DetectionEventSink.class).publish(new DetectionEvent("ev-1",
                java.time.Instant.parse("2026-12-11T00:00:00Z"), "srv", Dimension.USER, "a".repeat(64), "1.2.3.4",
                null, null, "ua", "GET", "/p", RuleId.R01, RuleMode.MONITOR, 11.0, 10.0, Stage.NORMAL, Stage.NORMAL,
                Action.MONITOR_ONLY, null, "t", null)));
        assertThat(output.getAll()).containsPattern("INFO .*detection event \\(no evidence DB\\).*ev-1");
    }

    @Test
    void noDataSource_fallbackSinkLog_cannotBeForgedByClientText(CapturedOutput output) {
        String evil = "\r\nFORGED\u2028x\u202E";
        runner().run(ctx -> ctx.getBean(DetectionEventSink.class).publish(new DetectionEvent("ev-forge",
                java.time.Instant.parse("2026-12-11T00:00:00Z"), "srv", Dimension.USER, "a".repeat(64), "1.2.3.4",
                null, java.util.Map.of("X-App-Version", "v" + evil), "ua" + evil, "GET", "/p" + evil, RuleId.R01,
                RuleMode.MONITOR, 11.0, 10.0, Stage.NORMAL, Stage.NORMAL, Action.MONITOR_ONLY, null, "t",
                "d" + evil)));
        String line = output.getAll().lines().filter(l -> l.contains("detection event (no evidence DB)"))
                .findFirst().orElseThrow();
        assertThat(line).contains("ev-forge").contains("uaFORGEDx").contains("/pFORGEDx").doesNotContain("\u2028")
                .doesNotContain("\u202E");
        assertThat(output.getAll()).doesNotContain("\nFORGED").doesNotContain("\rFORGED");
    }

    @Test
    void withDataSource_noDatabaseWarning(CapturedOutput output) {
        runner().withUserConfiguration(One.class).run(ctx -> assertThat(ctx).hasNotFailed());
        assertThat(output.getAll()).doesNotContain("증적 DB 미설정");
    }

    @Test
    void namedDataSource_withoutAnyDataSource_failsStartup() {
        runner().withPropertyValues("aegis.jdbc.data-source=mainDs").run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(ctx.getStartupFailure()).hasMessageContaining("aegis.jdbc.data-source=mainDs")
                    .hasMessageContaining("no DataSource bean with that name");
        });
    }

    @Test
    void dataSourceFromAnotherAutoConfiguration_isSeenWhateverItsName() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionJdbcAutoConfiguration.class, DetectionEvidenceAutoConfiguration.class,
                        DetectionRuleAutoConfiguration.class, DetectionFallbackAutoConfiguration.class,
                        OtherModuleDataSourceAutoConfiguration.class))
                .withPropertyValues("aegis.hmac-secret=s3cret",
                        "aegis.evidence.fallback-file=" + dir.resolve("f.log").toString().replace('\\', '/'))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(DetectionDatabase.class);
                    assertThat(ctx.getBean(DetectionDatabase.class).dataSource())
                            .isSameAs(ctx.getBean("commonDataSource"));
                    assertThat(ctx.getBean(DetectionEventSink.class)).isInstanceOf(AsyncEvidenceWriter.class);
                });
    }

    @Test
    void dataSourceRegisteredAfterAegis_isReportedByName(CapturedOutput output) {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionJdbcAutoConfiguration.class, DetectionEvidenceAutoConfiguration.class,
                        DetectionRuleAutoConfiguration.class, DetectionFallbackAutoConfiguration.class,
                        LastDataSourceAutoConfiguration.class))
                .withPropertyValues("aegis.hmac-secret=s3cret")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).doesNotHaveBean(DetectionDatabase.class);
                });
        assertThat(output.getAll()).contains("증적 DB 미설정").contains("lastDataSource")
                .contains("DetectionJdbcAutoConfiguration");
    }

    @Test
    void namedDataSource_registeredAfterAegis_failsStartup() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionJdbcAutoConfiguration.class, DetectionFallbackAutoConfiguration.class,
                        LastDataSourceAutoConfiguration.class))
                .withPropertyValues("aegis.hmac-secret=s3cret", "aegis.jdbc.data-source=lastDataSource")
                .run(ctx -> {
                    assertThat(ctx).hasFailed();
                    assertThat(ctx.getStartupFailure())
                            .hasMessageContaining("aegis.jdbc.data-source=lastDataSource")
                            .hasMessageContaining("DetectionJdbcAutoConfiguration");
                });
    }

    /** aegis imported the way a host gets it (import selector), so exclusions are recorded in the condition report. */
    @Configuration(proxyBeanMethods = false)
    @ImportAutoConfiguration({DetectionAutoConfiguration.class, DetectionJdbcAutoConfiguration.class,
            DetectionEvidenceAutoConfiguration.class, DetectionRuleAutoConfiguration.class,
            DetectionFallbackAutoConfiguration.class})
    static class ImportedAegis {
    }

    private ApplicationContextRunner jdbcExcluded() {
        return new ApplicationContextRunner()
                .withUserConfiguration(ImportedAegis.class, One.class)
                .withPropertyValues("aegis.hmac-secret=s3cret",
                        "aegis.evidence.fallback-file=" + dir.resolve("f.log").toString().replace('\\', '/'),
                        "spring.autoconfigure.exclude=" + DetectionJdbcAutoConfiguration.class.getName());
    }

    @Test
    void jdbcAutoConfigurationExcluded_warnsAboutTheExclusion_notLateRegistration(CapturedOutput output) {
        jdbcExcluded().run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(DetectionDatabase.class);
            assertThat(ctx.getBean(DetectionEventSink.class)).isNotInstanceOf(AsyncEvidenceWriter.class);
        });
        assertThat(output.getAll()).contains("증적 DB 미사용: DetectionJdbcAutoConfiguration 이 제외되어 증적은 로그로만 남음")
                .doesNotContain("증적 DB 미설정");
    }

    @Test
    void jdbcAutoConfigurationExcluded_namedDataSource_failsNamingTheExclusion() {
        jdbcExcluded().withPropertyValues("aegis.jdbc.data-source=only").run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(ctx.getStartupFailure()).hasMessageContaining(
                    "aegis.jdbc.data-source=only is set but DetectionJdbcAutoConfiguration is excluded");
        });
    }

    @Test
    void jdbcAutoConfigurationImportedNotExcluded_usesTheDataSource(CapturedOutput output) {
        new ApplicationContextRunner()
                .withUserConfiguration(ImportedAegis.class, One.class)
                .withPropertyValues("aegis.hmac-secret=s3cret",
                        "aegis.evidence.fallback-file=" + dir.resolve("f.log").toString().replace('\\', '/'))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(DetectionDatabase.class);
                });
        assertThat(output.getAll()).doesNotContain("증적 DB 미사용").doesNotContain("증적 DB 미설정");
    }

    @Test
    void detectionDisabled_noDatabaseWarning(CapturedOutput output) {
        runner().withPropertyValues("aegis.enabled=false", "aegis.jdbc.data-source=x")
                .run(ctx -> assertThat(ctx).hasNotFailed());
        assertThat(output.getAll()).doesNotContain("증적 DB 미설정");
    }

    @Test
    void defaults_areDocumentedValues() {
        DetectionProperties.Jdbc jdbc = new DetectionProperties().getJdbc();
        assertThat(jdbc.getTablePrefix()).isEqualTo("DTC_");
        assertThat(jdbc.getSchema()).isEmpty();
        assertThat(jdbc.getDataSource()).isEmpty();
        assertThat(jdbc.getSchemaRecheckMs()).isEqualTo(60_000L);
    }

    @Test
    void idOverridesApplyPerTable() {
        runner().withUserConfiguration(One.class).withPropertyValues("aegis.jdbc.id.prefix=ABC",
                "aegis.jdbc.id.tables.block.prefix=BLK", "aegis.jdbc.id.tables.admin-audit.date-format=yyyyMMdd")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    Map<IdTable, IdFormat> f = DetectionJdbcAutoConfiguration.idFormats(DetectionTables.of("", "DTC_"),
                            ctx.getBean(DetectionProperties.class).getJdbc().getId());
                    assertThat(f.get(IdTable.BLOCK).prefix()).isEqualTo("BLK");
                    assertThat(f.get(IdTable.RULE_HIST).prefix()).isEqualTo("ABC");
                    assertThat(f.get(IdTable.ADMIN_AUDIT).prefix()).isEqualTo("ABC");
                    assertThat(f.get(IdTable.ADMIN_AUDIT).dateFormat()).isEqualTo("yyyyMMdd");
                    assertThat(f.get(IdTable.BLOCK).sequence()).isEqualTo("DTC_BL_SQ");
                    assertThat(ctx.getBean(DetectionDatabase.class).ids().next(IdTable.BLOCK)).matches("BLK\\d{10}");
                });
    }

    @Test
    void idOverrideSequenceGetsSchema() {
        DetectionProperties.Jdbc.Id id = new DetectionProperties.Jdbc.Id();
        id.getTables().getBlock().setSequence("SQ_BLOCK");
        id.getTables().getRuleHist().setDigits(12);
        Map<IdTable, IdFormat> f = DetectionJdbcAutoConfiguration.idFormats(DetectionTables.of("OWNER", "DTC_"), id);
        assertThat(f.get(IdTable.BLOCK).sequence()).isEqualTo("OWNER.SQ_BLOCK");
        assertThat(f.get(IdTable.RULE_HIST).sequence()).isEqualTo("OWNER.DTC_RH_SQ");
        assertThat(f.get(IdTable.RULE_HIST).digits()).isEqualTo(12);
        assertThat(f.get(IdTable.BLOCK).digits()).isEqualTo(10);
    }

    @Test
    void invalidIdSetting_failsStartupNamingTheProperty() {
        runner().withUserConfiguration(One.class).withPropertyValues("aegis.jdbc.id.tables.rule-hist.prefix=A B")
                .run(ctx -> {
                    assertThat(ctx).hasFailed();
                    assertThat(ctx.getStartupFailure()).rootCause()
                            .hasMessageContaining("aegis.jdbc.id.tables.rule-hist.prefix");
                });
        runner().withUserConfiguration(One.class).withPropertyValues("aegis.jdbc.id.digits=0")
                .run(ctx -> assertThat(ctx.getStartupFailure()).rootCause().hasMessageContaining("aegis.jdbc.id.digits"));
    }

    @Test
    void applicationIdGenerator_isUsed() {
        runner().withUserConfiguration(One.class).withBean(DetectionIdGenerator.class, () -> t -> "X1")
                .run(ctx -> assertThat(ctx.getBean(DetectionDatabase.class).ids().next(IdTable.BLOCK)).isEqualTo("X1"));
    }

    @Test
    void applicationIdGenerator_outputIsChecked() {
        runner().withUserConfiguration(One.class).withBean(DetectionIdGenerator.class, () -> t -> "BLK.1")
                .run(ctx -> assertThatThrownBy(() -> ctx.getBean(DetectionDatabase.class).ids().next(IdTable.BLOCK))
                        .isInstanceOf(kr.co.hectofinancial.common.detection.evidence.IdGenerationException.class));
    }
}
