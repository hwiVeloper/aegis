package kr.co.hectofinancial.common.detection.config;

import kr.co.hectofinancial.common.detection.web.AegisUserCheck;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureOrder;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;

/**
 * An always-allowing {@link AegisUserCheck} when aegis supplies no real one ({@code aegis.enabled=false}, or no detection
 * engine because Redis is missing), so a service that injects it still starts. Not tied to {@code aegis.enabled}.
 */
@AutoConfigureOrder(DetectionAutoConfiguration.ORDER)
@AutoConfiguration(after = {DetectionAutoConfiguration.class, DetectionFallbackAutoConfiguration.class})
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class DetectionUserCheckAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    AegisUserCheck aegisUserCheck() {
        return AegisUserCheck.disabled();
    }
}
