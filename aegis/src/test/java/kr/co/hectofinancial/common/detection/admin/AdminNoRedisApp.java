package kr.co.hectofinancial.common.detection.admin;

import kr.co.hectofinancial.common.detection.support.DbTestSupport;
import javax.sql.DataSource;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Bean;

/** Host without detection Redis nodes: block beans (and the engine) are absent. */
@SpringBootConfiguration
@EnableAutoConfiguration
public class AdminNoRedisApp {

    @Bean
    DataSource dataSource() {
        return DbTestSupport.dataSource();
    }
}
