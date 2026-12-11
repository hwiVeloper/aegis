package kr.co.hectofinancial.demo.config;

import kr.co.hectofinancial.common.detection.config.DetectionProperties;
import kr.co.hectofinancial.common.detection.evidence.DetectionTables;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import javax.sql.DataSource;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.context.EnvironmentAware;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.EncodedResource;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import redis.embedded.RedisServer;

/**
 * Local run without external infrastructure: two embedded Redis servers and an in-memory H2 (Oracle mode) with the
 * DDL template {@code detection/schema-oracle.sql} of aegis rendered for {@code detection.jdbc.schema} /
 * {@code detection.jdbc.table-prefix} (the demo's application.yml sets {@code TB_DTC_}, so the tables are
 * {@code TB_DTC_EVENT} ...) and applied, as a DBA would apply the rendered file to Oracle. Active only with
 * {@code --spring.profiles.active=local}; the two libraries are {@code developmentOnly}, so this class is inert (and
 * never loaded) in the WAR.
 */
@Configuration(proxyBeanMethods = false)
@Profile("local")
@ConditionalOnClass(name = {"redis.embedded.RedisServer", "org.h2.Driver"})
public class LocalInfraConfig {

    /** A bean factory post-processor so the servers are up before any Lettuce factory is created. */
    @Bean
    static LocalRedisServers localRedisServers() {
        return new LocalRedisServers();
    }

    @Bean
    DataSource dataSource(Environment env) throws Exception {
        DriverManagerDataSource ds = new DriverManagerDataSource(
                "jdbc:h2:mem:detection;MODE=Oracle;DB_CLOSE_DELAY=-1;DATABASE_TO_UPPER=TRUE", "sa", "");
        String schema = env.getProperty("detection.jdbc.schema", "");
        String prefix = env.getProperty("detection.jdbc.table-prefix", DetectionProperties.Jdbc.DEFAULT_TABLE_PREFIX);
        String template = new ClassPathResource("detection/schema-oracle.sql").getContentAsString(StandardCharsets.UTF_8);
        String ddl = DetectionTables.renderDdl(template, schema, prefix); // also validates both values
        try (var c = ds.getConnection()) {
            if (!schema.isBlank()) {
                try (var st = c.createStatement()) {
                    st.execute("CREATE SCHEMA IF NOT EXISTS " + schema);
                }
            }
            ScriptUtils.executeSqlScript(c,
                    new EncodedResource(new ByteArrayResource(ddl.getBytes(StandardCharsets.UTF_8)), "UTF-8"));
        }
        return ds;
    }

    static final class LocalRedisServers implements BeanFactoryPostProcessor, EnvironmentAware, DisposableBean {

        private Environment env;
        private RedisServer first;
        private RedisServer second;

        @Override
        public void setEnvironment(Environment environment) {
            this.env = environment;
        }

        @Override
        public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) {
            try {
                // redisConnectionFactory (VIP) and redisConnectionFactory1 share the first node,
                // redisConnectionFactory2 is the second node
                first = start(env.getProperty("demo.redis.write1.port", Integer.class, 16379));
                second = start(env.getProperty("demo.redis.write2.port", Integer.class, 16380));
            } catch (IOException e) {
                throw new IllegalStateException("cannot start embedded Redis for the local profile", e);
            }
        }

        private static RedisServer start(int port) throws IOException {
            RedisServer s = RedisServer.newRedisServer().port(port).bind("127.0.0.1").build();
            s.start();
            return s;
        }

        @Override
        public void destroy() throws IOException {
            for (RedisServer s : new RedisServer[] {first, second}) {
                if (s != null && s.isActive()) {
                    s.stop();
                }
            }
        }
    }
}
