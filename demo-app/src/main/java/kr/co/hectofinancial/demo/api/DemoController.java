package kr.co.hectofinancial.demo.api;

import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/** Dummy business endpoints the detection rules are demonstrated against. */
@RestController
public class DemoController {

    @GetMapping("/api/accounts")
    public List<Map<String, Object>> accounts() {
        return List.of(Map.of("id", 1, "name", "checking"), Map.of("id", 2, "name", "savings"));
    }

    @GetMapping("/api/accounts/{id}")
    public Map<String, Object> account(@PathVariable("id") String id) {
        return Map.of("id", id, "balance", 1000);
    }

    @GetMapping("/api/transactions")
    public List<Map<String, Object>> transactions() {
        return List.of(Map.of("id", 1, "amount", 100));
    }

    @PostMapping("/api/transfer")
    public Map<String, Object> transfer() {
        return Map.of("status", "accepted");
    }

    /** Web-view page: opened by the in-app browser without the native app headers (R07 exempt path). */
    @GetMapping("/web/home")
    public Map<String, Object> webHome() {
        return Map.of("page", "home");
    }
}
