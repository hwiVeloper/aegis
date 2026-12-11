package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.evidence.DetectionDatabase;
import kr.co.hectofinancial.common.detection.evidence.DetectionTables;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.ops.CompositeAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionAlertNotifier;
import kr.co.hectofinancial.common.detection.ops.DetectionSchemaCheck;
import kr.co.hectofinancial.common.detection.ops.DetectionScheduler;
import kr.co.hectofinancial.common.detection.ops.LoggingAlertNotifier;
import java.util.Arrays;
import javax.sql.DataSource;
import org.springframework.beans.factory.BeanNotOfRequiredTypeException;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureOrder;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.sql.init.dependency.DependsOnDatabaseInitialization;
import org.springframework.context.annotation.Bean;

/**
 * Selects the {@link DataSource} of the library ({@code detection.jdbc.data-source}, else the only or the
 * {@code @Primary} one) and resolves the table names ({@code detection.jdbc.table-prefix},
 * {@code detection.jdbc.schema}) into the {@link DetectionDatabase} bean that every JDBC component is built from.
 * Without any DataSource nothing is registered and the log-only fallbacks stay in place; that, and a
 * {@code detection.jdbc.data-source} that could not be used, is reported at startup by
 * {@link DetectionDatabaseStartupReport}. Like every aegis auto-configuration it is ordered late
 * ({@link DetectionAutoConfiguration#ORDER}), so the class-level {@code @ConditionalOnBean} also sees a DataSource
 * registered by another default-order auto-configuration.
 *
 * <p>Also runs the startup table check (design 3.2) while creating {@link DetectionActivation}: every component that
 * does library work at startup or per request depends on that bean, so the check always comes first. Missing tables
 * or columns leave aegis inactive (startup still succeeds). Both beans are {@link DependsOnDatabaseInitialization}: the
 * host's own database initialisation (Flyway, Liquibase, {@code spring.sql.init}) runs first, even when an embedded
 * server pulls in the filter registrations early, so tables created there are never reported missing.
 */
@AutoConfigureOrder(DetectionAutoConfiguration.ORDER)
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, JdbcTemplateAutoConfiguration.class},
        before = {DetectionEvidenceAutoConfiguration.class, DetectionRuleAutoConfiguration.class,
                DetectionBlockAutoConfiguration.class, DetectionPurgeAutoConfiguration.class,
                DetectionAdminAutoConfiguration.class, DetectionFallbackAutoConfiguration.class})
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(prefix = "detection", name = "enabled", matchIfMissing = true)
@ConditionalOnBean(DataSource.class)
public class DetectionJdbcAutoConfiguration {

    static final String DATA_SOURCE_PROPERTY = "detection.jdbc.data-source";

    @Bean
    @ConditionalOnMissingBean
    DetectionDatabase detectionDatabase(ListableBeanFactory beans, ObjectProvider<DataSource> dataSources,
            DetectionProperties props) {
        DetectionProperties.Jdbc jdbc = props.getJdbc();
        DetectionTables tables = DetectionTables.of(jdbc.getSchema(), jdbc.getTablePrefix());
        return new DetectionDatabase(select(beans, dataSources, jdbc.getDataSource()), tables);
    }

    @Bean
    @ConditionalOnMissingBean
    @DependsOnDatabaseInitialization
    DetectionSchemaCheck detectionSchemaCheck(DetectionDatabase db, ObjectProvider<CompositeAlertNotifier> alert,
            ObjectProvider<DetectionScheduler> scheduler, DetectionProperties props) {
        return new DetectionSchemaCheck(db, new DetectionActivation(), orLogging(alert.getIfAvailable()),
                scheduler.getIfAvailable(), props.getJdbc().getSchemaRecheckMs());
    }

    private static DetectionAlertNotifier orLogging(DetectionAlertNotifier n) {
        return n != null ? n : new LoggingAlertNotifier();
    }

    /** Created only after the startup table check has decided (or scheduled its re-checks). */
    @Bean
    @ConditionalOnMissingBean
    @DependsOnDatabaseInitialization
    DetectionActivation detectionActivation(DetectionSchemaCheck check) {
        check.checkAtStartup();
        return check.activation();
    }

    private static DataSource select(ListableBeanFactory beans, ObjectProvider<DataSource> dataSources, String name) {
        String[] names = beans.getBeanNamesForType(DataSource.class);
        if (name != null && !name.isBlank()) {
            try {
                return beans.getBean(name.trim(), DataSource.class);
            } catch (NoSuchBeanDefinitionException | BeanNotOfRequiredTypeException e) {
                throw new IllegalStateException(DATA_SOURCE_PROPERTY + "=" + name.trim()
                        + ": no DataSource bean with that name (DataSource beans: " + Arrays.toString(names) + ")");
            }
        }
        DataSource unique = dataSources.getIfUnique();
        if (unique == null) {
            throw new IllegalStateException("Several DataSource beans " + Arrays.toString(names)
                    + " and none is @Primary: set " + DATA_SOURCE_PROPERTY + " to the bean name detection must use");
        }
        return unique;
    }
}
