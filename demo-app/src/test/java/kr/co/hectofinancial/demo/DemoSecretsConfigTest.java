package kr.co.hectofinancial.demo;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import kr.co.hectofinancial.common.detection.identity.SubjectHasher;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.ClassPathResource;

/** M14: the default profile ships no fallback secrets; only the local profile has demo values. */
class DemoSecretsConfigTest {

    private static StandardEnvironment envWith(String... files) throws Exception {
        StandardEnvironment env = new StandardEnvironment();
        env.getPropertySources().remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);
        env.getPropertySources().remove(StandardEnvironment.SYSTEM_PROPERTIES_PROPERTY_SOURCE_NAME);
        for (String f : files) {
            List<PropertySource<?>> loaded = new YamlPropertySourceLoader().load(f, new ClassPathResource(f));
            loaded.forEach(ps -> env.getPropertySources().addFirst(ps));
        }
        return env;
    }

    @Test
    void defaultProfile_noFallbackSecrets_failsFastWithClearMessage() throws Exception {
        StandardEnvironment env = envWith("application.yml");
        String secret = env.getProperty("detection.hmac-secret");
        assertThat(secret).isEmpty();
        assertThat(env.getProperty("detection.admin.api-key")).isEmpty();
        assertThatThrownBy(() -> new SubjectHasher(secret)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("detection.hmac-secret must be set");
    }

    @Test
    void localProfile_hasDemoValues() throws Exception {
        StandardEnvironment env = envWith("application.yml", "application-local.yml");
        assertThat(env.getProperty("detection.hmac-secret")).isEqualTo("demo-only-secret");
        assertThat(env.getProperty("detection.admin.api-key")).isEqualTo("demo-admin-key");
    }
}
