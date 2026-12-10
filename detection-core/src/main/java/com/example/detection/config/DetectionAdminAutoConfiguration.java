package com.example.detection.config;

import com.example.detection.admin.AdminAccessFilter;
import com.example.detection.admin.AdminAuditRepository;
import com.example.detection.admin.AdminExceptionHandler;
import com.example.detection.admin.DetectionAdminController;
import com.example.detection.block.BlockRepository;
import com.example.detection.block.BlockService;
import com.example.detection.evidence.EvidenceJdbcRepository;
import com.example.detection.evidence.EvidenceReimporter;
import com.example.detection.identity.ClientIpResolver;
import com.example.detection.identity.SubjectHasher;
import com.example.detection.ops.DetectionAlertNotifier;
import com.example.detection.rule.RuleAdminService;
import com.example.detection.rule.RuleProvider;
import jakarta.servlet.DispatcherType;
import java.time.Clock;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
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
 * Operations API (R30i). Needs only a {@link DataSource} (for the audit trail); the backing services are resolved
 * lazily by the controller, so a deployment without e.g. {@link BlockService} still gets the other endpoints. Ordered
 * after the rule/block/evidence configurations and the fallbacks so it sees their beans.
 */
@AutoConfiguration(after = {DataSourceAutoConfiguration.class, JdbcTemplateAutoConfiguration.class,
        DetectionAutoConfiguration.class, DetectionRuleAutoConfiguration.class, DetectionBlockAutoConfiguration.class,
        DetectionEvidenceAutoConfiguration.class, DetectionFallbackAutoConfiguration.class})
@EnableConfigurationProperties(DetectionProperties.class)
@ConditionalOnProperty(name = {"detection.enabled", "detection.admin.enabled"}, matchIfMissing = true)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnBean(DataSource.class)
public class DetectionAdminAutoConfiguration {

    private static final Logger LOG = LoggerFactory.getLogger(DetectionAdminAutoConfiguration.class);

    @Bean
    @ConditionalOnMissingBean
    AdminAuditRepository detectionAdminAuditRepository(DataSource dataSource, DetectionAlertNotifier alert,
            ObjectProvider<Clock> clock) {
        return new AdminAuditRepository(dataSource, alert, clock.getIfAvailable(Clock::systemUTC));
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
            ClientIpResolver ipResolver, AdminAuditRepository audit) {
        DetectionProperties.Admin admin = props.getAdmin();
        if (admin.getApiKey() == null || admin.getApiKey().isBlank()) {
            LOG.warn("detection.admin.enabled=true but detection.admin.api-key is not set: every request to {} is "
                    + "refused with 401 ADMIN_KEY_NOT_CONFIGURED", admin.getBasePath());
        }
        String base = AdminAccessFilter.normalize(admin.getBasePath());
        FilterRegistrationBean<AdminAccessFilter> reg = new FilterRegistrationBean<>(new AdminAccessFilter(base,
                admin.getApiKey(), admin.getAllowedIps(), ipResolver, audit));
        reg.setName("detectionAdminAccessFilter");
        reg.addUrlPatterns(base, base + "/*");
        reg.setDispatcherTypes(DispatcherType.REQUEST);
        reg.setOrder(props.getWeb().getFilterOrder() - 1);
        return reg;
    }
}
