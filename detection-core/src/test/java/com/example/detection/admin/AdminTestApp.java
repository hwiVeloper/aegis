package com.example.detection.admin;

import com.example.detection.block.BlockTestSupport;
import com.example.detection.engine.DetectionRedisNodes;
import com.example.detection.support.DbTestSupport;
import javax.sql.DataSource;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Test-only host: H2 (Oracle mode) + two embedded Redis nodes + one ordinary endpoint. */
@SpringBootConfiguration
@EnableAutoConfiguration
public class AdminTestApp {

    @Bean
    DataSource dataSource() {
        return DbTestSupport.dataSource();
    }

    @Bean
    DetectionRedisNodes detectionRedisNodes() {
        return BlockTestSupport.bothNodes();
    }

    /** Registered automatically as a member class of this configuration. */
    @RestController
    static class Ping {
        @GetMapping("/ping")
        String ping() {
            return "pong";
        }
    }
}
