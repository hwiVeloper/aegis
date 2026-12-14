package kr.co.hectofinancial.common.detection.config;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** The annotation processor output is what IDEs show as help text; every aegis.* key must be documented. */
class ConfigurationMetadataTest {

    private static final Map<String, String> DESCRIPTIONS = new TreeMap<>();

    @BeforeAll
    static void load() throws Exception {
        try (InputStream in = ConfigurationMetadataTest.class.getClassLoader()
                .getResourceAsStream("META-INF/spring-configuration-metadata.json")) {
            assertThat(in).as("spring-configuration-metadata.json on the classpath").isNotNull();
            JsonNode root = new ObjectMapper().readTree(in);
            for (JsonNode p : root.get("properties")) {
                String name = p.get("name").asText();
                if (name.startsWith("aegis.")) {
                    DESCRIPTIONS.put(name, p.has("description") ? p.get("description").asText() : "");
                }
            }
        }
    }

    @Test
    void keyPropertiesAreDocumented() {
        List<String> keys = List.of(
                "aegis.redis.write-connection-factories", "aegis.redis.key-prefix",
                "aegis.jdbc.table-prefix", "aegis.jdbc.schema", "aegis.jdbc.data-source",
                "aegis.jdbc.schema-recheck-ms",
                "aegis.jdbc.id.prefix", "aegis.jdbc.id.date-format", "aegis.jdbc.id.digits",
                "aegis.jdbc.id.tables.block.sequence", "aegis.jdbc.id.tables.admin-audit.prefix",
                "aegis.identity.device-id-header", "aegis.identity.required-headers",
                "aegis.identity.evidence-headers", "aegis.identity.encrypted-ci-attribute",
                "aegis.web.defer-device-throttle");
        for (String k : keys) {
            assertThat(DESCRIPTIONS).as(k).containsKey(k);
            assertThat(DESCRIPTIONS.get(k)).as("description of " + k).isNotBlank();
        }
    }

    @Test
    void noDetectionPropertyLacksDescription() {
        List<String> missing = new ArrayList<>();
        DESCRIPTIONS.forEach((k, v) -> {
            if (v.isBlank()) {
                missing.add(k);
            }
        });
        assertThat(DESCRIPTIONS).isNotEmpty();
        assertThat(missing).as("aegis.* properties without description").isEmpty();
    }
}
