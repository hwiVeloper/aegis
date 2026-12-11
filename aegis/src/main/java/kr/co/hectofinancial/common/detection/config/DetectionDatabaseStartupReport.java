package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.evidence.DetectionDatabase;
import java.util.Arrays;
import java.util.List;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.condition.ConditionEvaluationReport;

/**
 * Startup check of the evidence database wiring, run once every singleton exists. When no {@link DetectionDatabase}
 * was created, detection still runs but keeps evidence only in the log (no block history, rule table, admin API or
 * retention purge): that is reported with one WARN. A {@code aegis.jdbc.data-source} that could not be used is a
 * present-but-wrong setting and fails startup, both when no bean has that name and when the bean was registered too
 * late (by an auto-configuration ordered after {@link DetectionJdbcAutoConfiguration}) to be seen by it. When the host
 * excluded {@link DetectionJdbcAutoConfiguration} (found in the condition evaluation report), that exclusion is named
 * as the cause instead: a WARN, or a startup failure when {@code aegis.jdbc.data-source} is set.
 */
final class DetectionDatabaseStartupReport implements SmartInitializingSingleton {

    private static final Logger LOG = LoggerFactory.getLogger(DetectionDatabaseStartupReport.class);

    private final ListableBeanFactory beans;
    private final ObjectProvider<DetectionProperties> props;

    DetectionDatabaseStartupReport(ListableBeanFactory beans, ObjectProvider<DetectionProperties> props) {
        this.beans = beans;
        this.props = props;
    }

    @Override
    public void afterSingletonsInstantiated() {
        if (beans.getBeanNamesForType(DetectionDatabase.class, true, false).length > 0) {
            return;
        }
        List<String> dataSources = Arrays.asList(beans.getBeanNamesForType(DataSource.class, true, false));
        DetectionProperties p = props.getIfAvailable();
        String named = p == null || p.getJdbc().getDataSource() == null ? "" : p.getJdbc().getDataSource().trim();
        if (jdbcAutoConfigurationExcluded()) {
            if (!named.isEmpty()) {
                throw new IllegalStateException(DetectionJdbcAutoConfiguration.DATA_SOURCE_PROPERTY + "=" + named
                        + " is set but DetectionJdbcAutoConfiguration is excluded (spring.autoconfigure.exclude or"
                        + " @SpringBootApplication(exclude = ...)), so detection uses no database; remove the"
                        + " exclusion or the property");
            }
            LOG.warn("증적 DB 미사용: DetectionJdbcAutoConfiguration 이 제외되어 증적은 로그로만 남음(차단 이력·룰 테이블·운영 API·"
                    + "보관 정리 없음). DB 에 남기려면 spring.autoconfigure.exclude 또는 @SpringBootApplication(exclude) 에서 "
                    + "DetectionJdbcAutoConfiguration 을 빼세요");
            return;
        }
        if (!named.isEmpty()) {
            if (!dataSources.contains(named)) {
                throw new IllegalStateException(DetectionJdbcAutoConfiguration.DATA_SOURCE_PROPERTY + "=" + named
                        + ": no DataSource bean with that name (DataSource beans: " + dataSources + ")");
            }
            throw new IllegalStateException(DetectionJdbcAutoConfiguration.DATA_SOURCE_PROPERTY + "=" + named
                    + ": the bean is registered after DetectionJdbcAutoConfiguration, so detection cannot use it;"
                    + " declare the auto-configuration that registers it with before = "
                    + "DetectionJdbcAutoConfiguration.class (or register it in a regular @Configuration)");
        }
        if (dataSources.isEmpty()) {
            LOG.warn("증적 DB 미설정: DataSource 빈이 없어 증적은 로그로만 남음(차단 이력·룰 테이블·운영 API·보관 정리 없음). "
                    + "DataSource 를 등록하세요(여러 개면 {} 로 지정)", DetectionJdbcAutoConfiguration.DATA_SOURCE_PROPERTY);
        } else {
            LOG.warn("증적 DB 미설정: DataSource 빈 {} 이 DetectionJdbcAutoConfiguration 보다 늦게 등록되어 쓰지 못함, "
                    + "증적은 로그로만 남음. 그 빈을 등록하는 자동 구성에 before = DetectionJdbcAutoConfiguration.class 를 "
                    + "지정하거나 일반 @Configuration 에서 등록하세요", dataSources);
        }
    }

    /** Whether the host excluded the JDBC auto-configuration, as recorded by Spring Boot's condition report. */
    private boolean jdbcAutoConfigurationExcluded() {
        if (!(beans instanceof ConfigurableListableBeanFactory factory)) {
            return false;
        }
        ConditionEvaluationReport report = ConditionEvaluationReport.find(factory);
        return report != null && report.getExclusions().contains(DetectionJdbcAutoConfiguration.class.getName());
    }
}
