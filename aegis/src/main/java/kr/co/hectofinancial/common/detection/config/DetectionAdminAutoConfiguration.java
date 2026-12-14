package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.admin.AdminAccessFilter;
import kr.co.hectofinancial.common.detection.admin.AdminAuditRepository;
import kr.co.hectofinancial.common.detection.admin.AdminExceptionHandler;
import kr.co.hectofinancial.common.detection.admin.DetectionAdminController;
import kr.co.hectofinancial.common.detection.block.BlockRepository;
import kr.co.hectofinancial.common.detection.block.BlockService;
import kr.co.hectofinancial.common.detection.evidence.EvidenceJdbcRepository;
import kr.co.hectofinancial.common.detection.evidence.EvidenceReimporter;
import kr.co.hectofinancial.common.detection.identity.ClientIpResolver;
import kr.co.hectofinancial.common.detection.identity.SubjectHasher;
import kr.co.hectofinancial.common.detection.ops.DetectionActivation;
import kr.co.hectofinancial.common.detection.ops.CompositeAlertNotifier;
import kr.co.hectofinancial.common.detection.rule.RuleAdminService;
import kr.co.hectofinancial.common.detection.rule.RuleProvider;
import jakarta.servlet.DispatcherType;
import java.time.Clock;
import kr.co.hectofinancial.common.detection.evidence.DetectionDatabase;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureOrder;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;

/**
 * Operations API (R30i). Needs only a {@link DetectionDatabase} (for the audit trail); the backing services are
 * resolved lazily by the controller, so a deployment without e.g. {@link BlockService} still gets the other
 * endpoints. Ordered after the rule/block/evidence configurations and the fallbacks so it sees their beans.
 */
@AutoConfigureOrder(DetectionAutoConfiguration.ORDER)
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, JdbcTemplateAutoConfiguration.class,
        DetectionAutoConfiguration.class, DetectionJdbcAutoConfiguration.class, DetectionRuleAutoConfiguration.class,
        DetectionBlockAutoConfiguration.class,
        DetectionEvidenceAutoConfiguration.class, DetectionFallbackAutoConfiguration.class})
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(name = {"aegis.enabled", "aegis.admin.enabled"}, matchIfMissing = true)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnBean(DetectionDatabase.class)
public class DetectionAdminAutoConfiguration {

    private static final Logger LOG = LoggerFactory.getLogger(DetectionAdminAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean
    AdminAuditRepository detectionAdminAuditRepository(DetectionDatabase db, CompositeAlertNotifier alert,
            ObjectProvider<Clock> clock) {
        return new AdminAuditRepository(db.dataSource(), db.tables(), alert, clock.getIfAvailable(Clock::systemUTC),
                db.ids());
    }

    @Bean
    @ConditionalOnMissingBean
    DetectionAdminController detectionAdminController(ObjectProvider<EvidenceJdbcRepository> events,
            ObjectProvider<BlockRepository> blockRepo, ObjectProvider<BlockService> blockService,
            ObjectProvider<RuleAdminService> ruleAdmin, ObjectProvider<RuleProvider> ruleProvider,
            ObjectProvider<EvidenceReimporter> reimporter, SubjectHasher hasher, AdminAuditRepository audit) {
        return new DetectionAdminController(events, blockRepo, blockService, ruleAdmin, ruleProvider, reimporter,
                hasher, audit);
    }

    @Bean
    @ConditionalOnMissingBean
    AdminExceptionHandler detectionAdminExceptionHandler(AdminAuditRepository audit, DetectionProperties props) {
        return new AdminExceptionHandler(audit, props.getAdmin().getBasePath());
    }

    /** Just before the detection filter, so operators never reach (or get throttled by) detection. */
    @Bean
    FilterRegistrationBean<AdminAccessFilter> detectionAdminAccessFilter(DetectionProperties props,
            ClientIpResolver ipResolver, AdminAuditRepository audit, DetectionActivation activation) {
        DetectionProperties.Admin admin = props.getAdmin();
        if (admin.getApiKey() == null || admin.getApiKey().isBlank()) {
            LOG.warn("aegis.admin.enabled=true but aegis.admin.api-key is not set: every request to {} is "
                    + "refused with 401 ADMIN_KEY_NOT_CONFIGURED", admin.getBasePath());
        }
        String base = AdminAccessFilter.normalize(admin.getBasePath());
        FilterRegistrationBean<AdminAccessFilter> reg = new FilterRegistrationBean<>(new AdminAccessFilter(base,
                admin.getApiKey(), admin.getAllowedIps(), ipResolver, audit, activation));
        reg.setName("detectionAdminAccessFilter");
        reg.addUrlPatterns(base, base + "/*");
        reg.setDispatcherTypes(DispatcherType.REQUEST);
        reg.setOrder(props.getWeb().getFilterOrder() - 1);
        return reg;
    }
}
