package kr.co.hectofinancial.demo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.data.redis.RedisReactiveAutoConfiguration;
import org.springframework.boot.autoconfigure.data.redis.RedisRepositoriesAutoConfiguration;

// Three Redis connection factories exist (see RedisNodesConfig) and none is @Primary; Boot's reactive template and
// Redis repositories need a single one, so they are excluded.
@SpringBootApplication(exclude = {RedisReactiveAutoConfiguration.class, RedisRepositoriesAutoConfiguration.class})
public class DemoApplication {
    public static void main(String[] args) {
        SpringApplication.run(DemoApplication.class, args);
    }
}
