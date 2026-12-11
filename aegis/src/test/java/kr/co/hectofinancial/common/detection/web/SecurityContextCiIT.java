package kr.co.hectofinancial.common.detection.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;
import kr.co.hectofinancial.common.detection.block.BlockTestSupport;
import kr.co.hectofinancial.common.detection.engine.DetectionRedisNodes;
import kr.co.hectofinancial.common.detection.identity.EncryptedCiResolver;
import kr.co.hectofinancial.common.detection.identity.SubjectHasher;
import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import kr.co.hectofinancial.common.detection.support.RedisTestSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Design 3.4: the host's {@link EncryptedCiResolver} is consulted only after authentication (MVC interceptor), never in
 * the pre-auth filter that runs before Spring Security, so a forged unverified token cannot name another customer.
 */
class SecurityContextCiIT {

    static final String SECRET = "sec-ctx-hmac";

    /** Host app: Spring Security chain that verifies {@code X-Test-Token: valid:<ci>} and answers 401 otherwise. */
    @SpringBootConfiguration
    @EnableAutoConfiguration
    @EnableWebSecurity
    static class BaseApp {

        /**
         * The RULE table is shared with other ITs of the JVM and only seeded when empty: clear it so this context's
         * {@code detection.rules.*} seed applies, and again on close so it leaves nothing behind for later contexts.
         */
        @Bean
        DataSource dataSource() {
            new JdbcTemplate(DbTestSupport.dataSource()).update("DELETE FROM DTC_RULE");
            return DbTestSupport.dataSource();
        }

        @Bean
        org.springframework.beans.factory.DisposableBean ruleTableCleanup() {
            return () -> new JdbcTemplate(DbTestSupport.dataSource()).update("DELETE FROM DTC_RULE");
        }

        @Bean
        DetectionRedisNodes detectionRedisNodes() {
            RedisTestSupport.flushAll();
            return BlockTestSupport.bothNodes();
        }

        @Bean
        SecurityFilterChain chain(HttpSecurity http) throws Exception {
            http.csrf(c -> c.disable())
                    .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                    .addFilterBefore(new TokenFilter(), UsernamePasswordAuthenticationFilter.class)
                    .authorizeHttpRequests(a -> a.anyRequest().authenticated())
                    .exceptionHandling(e -> e.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)));
            return http.build();
        }

        @RestController
        static class Ping {
            @GetMapping("/ping")
            String ping() {
                return "pong";
            }
        }
    }

    static final class TokenFilter extends OncePerRequestFilter {
        @Override
        protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
                throws ServletException, IOException {
            String t = req.getHeader("X-Test-Token");
            if (t != null && t.startsWith("valid:")) {
                SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                        t.substring("valid:".length()), null, AuthorityUtils.createAuthorityList("ROLE_USER")));
            }
            chain.doFilter(req, res);
        }
    }

    static final class CountingSecurityContextResolver implements EncryptedCiResolver {
        final AtomicInteger calls = new AtomicInteger();

        @Override
        public String resolve(HttpServletRequest request) {
            calls.incrementAndGet();
            var auth = SecurityContextHolder.getContext().getAuthentication();
            return auth != null && auth.isAuthenticated() && auth.getPrincipal() instanceof String s ? s : null;
        }
    }

    /** Reads the unverified Authorization header: exactly what must never be asked before authentication. */
    static final class MaliciousHeaderResolver implements EncryptedCiResolver {
        final AtomicInteger calls = new AtomicInteger();

        @Override
        public String resolve(HttpServletRequest request) {
            calls.incrementAndGet();
            String h = request.getHeader("Authorization");
            return h != null && h.startsWith("Bearer ") ? h.substring("Bearer ".length()) : null;
        }
    }

    static List<String> userEventSubjects(JdbcTemplate jdbc) {
        return jdbc.queryForList("SELECT SUBJECT_HASH FROM DTC_EVENT WHERE DIMENSION = 'USER'", String.class);
    }

    @Nested
    @SpringBootTest(classes = SecurityResolverApp.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK,
            properties = {"spring.autoconfigure.exclude=", "detection.hmac-secret=" + SECRET, "detection.rules.R02.threshold=3",
                    "detection.rules.R02.window-seconds=60",
                    "detection.evidence.fallback-file=build/tmp/sec-ctx/a.log"})
    @AutoConfigureMockMvc
    @DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
    class AuthenticatedRequests {
        @Autowired MockMvc mvc;
        @Autowired CountingSecurityContextResolver resolver;

        @BeforeEach
        void clean() {
            new JdbcTemplate(DbTestSupport.dataSource()).update("DELETE FROM DTC_EVENT");
        }

        @Test
        void securityContextPrincipal_countsTheUserDimension_withoutAnyInterceptorOrdering() throws Exception {
            for (int i = 0; i < 8; i++) {
                mvc.perform(get("/ping").header("X-Test-Token", "valid:ci-A")).andExpect(status().isOk());
            }
            JdbcTemplate jdbc = new JdbcTemplate(DbTestSupport.dataSource());
            await().atMost(Duration.ofSeconds(10)).untilAsserted(
                    () -> assertThat(userEventSubjects(jdbc)).isNotEmpty());
            assertThat(userEventSubjects(jdbc)).containsOnly(new SubjectHasher(SECRET).hash("ci-A"));
            assertThat(resolver.calls.get()).isPositive();
        }
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class SecurityResolverApp extends BaseApp {
        @Bean
        CountingSecurityContextResolver encryptedCiResolver() {
            return new CountingSecurityContextResolver();
        }
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class MaliciousApp extends BaseApp {
        @Bean
        MaliciousHeaderResolver encryptedCiResolver() {
            return new MaliciousHeaderResolver();
        }
    }

    @Nested
    @SpringBootTest(classes = MaliciousApp.class, webEnvironment = SpringBootTest.WebEnvironment.MOCK,
            properties = {"spring.autoconfigure.exclude=", "detection.hmac-secret=" + SECRET, "detection.rules.R02.threshold=3",
                    "detection.rules.R02.window-seconds=60",
                    "detection.evidence.fallback-file=build/tmp/sec-ctx/b.log"})
    @AutoConfigureMockMvc
    @DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
    class ForgedTokenBeforeAuthentication {
        @Autowired MockMvc mvc;
        @Autowired MaliciousHeaderResolver resolver;

        @Test
        void rejectedRequests_neverReachTheResolver_andForgeNoUserEvents() throws Exception {
            for (int i = 0; i < 12; i++) {
                mvc.perform(get("/ping").header("Authorization", "Bearer ci-victim")).andExpect(status().isUnauthorized());
            }
            Thread.sleep(500);
            assertThat(resolver.calls.get()).isZero();
            assertThat(userEventSubjects(new JdbcTemplate(DbTestSupport.dataSource()))).isEmpty();
        }
    }
}
