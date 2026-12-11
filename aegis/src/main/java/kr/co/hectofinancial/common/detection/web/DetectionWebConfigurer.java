package kr.co.hectofinancial.common.detection.web;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/** Registers the post-auth interceptor, leaving the admin API alone. */
public class DetectionWebConfigurer implements WebMvcConfigurer {

    private final PostAuthDetectionInterceptor interceptor;
    private final DetectionProperties props;

    public DetectionWebConfigurer(PostAuthDetectionInterceptor interceptor, DetectionProperties props) {
        this.interceptor = interceptor;
        this.props = props;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        String base = props.getAdmin().getBasePath();
        String trimmed = base.endsWith("/") ? base.substring(0, base.length() - 1) : base;
        registry.addInterceptor(interceptor)
                .order(props.getWeb().getInterceptorOrder())
                .excludePathPatterns(trimmed, trimmed + "/**");
    }
}
