package kr.co.hectofinancial.common.detection.admin;

import java.util.Map;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.context.annotation.Import;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/** Host with its own catch-all advice that echoes exception messages; the admin API must not be affected. */
@SpringBootConfiguration
@EnableAutoConfiguration
@Import(AdminTestApp.class)
public class AdminHostAdviceApp {

    @RestControllerAdvice
    static class HostAdvice {
        @ExceptionHandler(Exception.class)
        ResponseEntity<Map<String, String>> any(Exception e) {
            return ResponseEntity.status(418).body(Map.of("hostError", String.valueOf(e.getMessage())));
        }
    }
}
