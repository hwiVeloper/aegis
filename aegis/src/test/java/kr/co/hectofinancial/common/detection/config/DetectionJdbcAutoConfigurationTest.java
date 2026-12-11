package kr.co.hectofinancial.common.detection.config;

import static org.assertj.core.api.Assertions.assertThat;

import kr.co.hectofinancial.common.detection.engine.DetectionEventSink;
import kr.co.hectofinancial.common.detection.evidence.AsyncEvidenceWriter;
import kr.co.hectofinancial.common.detection.evidence.DetectionDatabase;
import kr.co.hectofinancial.common.detection.evidence.DetectionTables;
import kr.co.hectofinancial.common.detection.evidence.EvidenceJdbcRepository;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import java.nio.file.Path;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.datasource.DelegatingDataSource;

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

    @TempDir
    Path dir;

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(DetectionAutoConfiguration.class,
                        DetectionJdbcAutoConfiguration.class, DetectionEvidenceAutoConfiguration.class,
                        DetectionRuleAutoConfiguration.class, DetectionFallbackAutoConfiguration.class))
                .withPropertyValues("detection.hmac-secret=s3cret",
                        "detection.evidence.fallback-file=" + dir.resolve("f.log").toString().replace('\\', '/'));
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
            assertThat(ctx.getStartupFailure()).rootCause().hasMessageContaining("detection.jdbc.data-source")
                    .hasMessageContaining("first").hasMessageContaining("second");
        });
    }

    @Test
    void namedDataSource_isUsedEvenWithoutPrimary() {
        runner().withUserConfiguration(TwoWithoutPrimary.class)
                .withPropertyValues("detection.jdbc.data-source=second").run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(DetectionDatabase.class).dataSource()).isSameAs(ctx.getBean("second"));
                });
    }

    @Test
    void namedDataSource_overridesPrimary() {
        runner().withUserConfiguration(TwoWithPrimary.class)
                .withPropertyValues("detection.jdbc.data-source=first").run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(DetectionDatabase.class).dataSource()).isSameAs(ctx.getBean("first"));
                });
    }

    @Test
    void unknownDataSourceName_failsStartupNamingPropertyAndBean() {
        runner().withUserConfiguration(TwoWithPrimary.class)
                .withPropertyValues("detection.jdbc.data-source=nope").run(ctx -> {
                    assertThat(ctx).hasFailed();
                    assertThat(ctx.getStartupFailure()).rootCause().hasMessageContaining("detection.jdbc.data-source")
                            .hasMessageContaining("nope");
                });
    }

    @Test
    void invalidPrefix_failsStartup() {
        runner().withUserConfiguration(One.class).withPropertyValues("detection.jdbc.table-prefix=A;DROP")
                .run(ctx -> {
                    assertThat(ctx).hasFailed();
                    assertThat(ctx.getStartupFailure()).rootCause()
                            .hasMessageContaining("detection.jdbc.table-prefix");
                });
    }

    @Test
    void prefixAndSchema_areApplied() {
        DbTestSupport.dataSource("AEGIS_CFG", "CF_");
        runner().withUserConfiguration(One.class)
                .withPropertyValues("detection.jdbc.table-prefix=CF_", "detection.jdbc.schema=AEGIS_CFG")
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
    void defaults_areDocumentedValues() {
        DetectionProperties.Jdbc jdbc = new DetectionProperties().getJdbc();
        assertThat(jdbc.getTablePrefix()).isEqualTo("DTC_");
        assertThat(jdbc.getSchema()).isEmpty();
        assertThat(jdbc.getDataSource()).isEmpty();
        assertThat(jdbc.getSchemaRecheckMs()).isEqualTo(60_000L);
    }
}
