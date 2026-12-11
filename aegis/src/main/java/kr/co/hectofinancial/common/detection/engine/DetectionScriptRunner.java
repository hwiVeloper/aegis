package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.lettuce.core.RedisNoScriptException;
import io.lettuce.core.ScriptOutputType;
import io.lettuce.core.cluster.api.async.RedisClusterAsyncCommands;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;

/**
 * Runs {@code detection/evaluate.lua} atomically on one Redis node. Never blocks the calling thread: the whole run,
 * connection acquisition included, starts on the dedicated executor and every failure surfaces as a failed future.
 */
public class DetectionScriptRunner {

    public static final String SCRIPT_LOCATION = "detection/evaluate.lua";
    public static final int DEFAULT_POOL_SIZE = 8;
    public static final int DEFAULT_QUEUE_CAPACITY = 1000;

    private static final byte[][] NO_KEYS = new byte[0][];

    private final ObjectMapper om;
    private final String keyPrefix;
    private final Executor executor;
    private final byte[] script;
    private final String sha;

    public DetectionScriptRunner(ObjectMapper om, String keyPrefix, Executor executor) {
        this.om = om;
        this.keyPrefix = keyPrefix;
        this.executor = executor;
        this.script = loadScript();
        this.sha = sha1Hex(script);
    }

    /** Daemon fixed thread pool for {@link #run}. */
    public static ExecutorService newDefaultExecutor() {
        return newDaemonExecutor(DEFAULT_POOL_SIZE);
    }

    public static ExecutorService newDaemonExecutor(int threads) {
        return newDaemonExecutor(threads, DEFAULT_QUEUE_CAPACITY);
    }

    /** Bounded queue + AbortPolicy: saturation rejects, which {@link #run} turns into a failed future (fail-open). */
    public static ExecutorService newDaemonExecutor(int threads, int queueCapacity) {
        AtomicInteger seq = new AtomicInteger();
        ThreadFactory tf = r -> {
            Thread t = new Thread(r, "detection-redis-" + seq.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
        return new ThreadPoolExecutor(threads, threads, 0L, TimeUnit.MILLISECONDS,
                new LinkedBlockingQueue<>(queueCapacity), tf, new ThreadPoolExecutor.AbortPolicy());
    }

    public String scriptSha() {
        return sha;
    }

    public CompletableFuture<NodeResult> run(NamedNode node, long nowMs, List<SubjectCheck> checks, EscalationPolicy p) {
        try {
            return CompletableFuture.supplyAsync(() -> start(node, nowMs, checks, p), executor)
                    .thenCompose(stage -> stage)
                    .thenApply(raw -> new NodeResult(node.name(), parse(raw)));
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    private CompletionStage<byte[]> start(NamedNode node, long nowMs, List<SubjectCheck> checks, EscalationPolicy p) {
        if (!(node.factory() instanceof LettuceConnectionFactory factory)) {
            throw new IllegalStateException("Detection node '" + node.name() + "' requires a LettuceConnectionFactory but was "
                    + (node.factory() == null ? "null" : node.factory().getClass().getName()));
        }
        byte[] arg = toJson(nowMs, checks, p);
        RedisConnection connection = factory.getConnection();
        try {
            @SuppressWarnings("unchecked")
            RedisClusterAsyncCommands<byte[], byte[]> commands =
                    (RedisClusterAsyncCommands<byte[], byte[]>) connection.getNativeConnection();
            CompletableFuture<byte[]> result = commands.<byte[]>evalsha(sha, ScriptOutputType.VALUE, NO_KEYS, arg)
                    .toCompletableFuture()
                    .handle((value, error) -> {
                        if (error == null) {
                            return CompletableFuture.completedFuture(value);
                        }
                        if (unwrap(error) instanceof RedisNoScriptException) {
                            return commands.<byte[]>eval(script, ScriptOutputType.VALUE, NO_KEYS, arg).toCompletableFuture();
                        }
                        return CompletableFuture.<byte[]>failedFuture(unwrap(error));
                    })
                    .thenCompose(stage -> stage);
            return result.whenComplete((value, error) -> closeQuietly(connection));
        } catch (RuntimeException e) {
            closeQuietly(connection);
            throw e;
        }
    }

    // ------------------------------------------------------------------ JSON in

    private byte[] toJson(long nowMs, List<SubjectCheck> checks, EscalationPolicy p) {
        ObjectNode root = om.createObjectNode();
        root.put("now", nowMs);
        root.put("prefix", keyPrefix);
        ObjectNode esc = root.putObject("esc");
        esc.put("throttleAt", p.throttleAt());
        esc.put("tempBlockAt", p.tempBlockAt());
        esc.put("violationWindowSeconds", p.violationWindowSeconds());
        esc.put("tempBlockSeconds", p.tempBlockSeconds());
        esc.put("longBlockAfterTemps", p.longBlockAfterTemps());
        esc.put("tempCountWindowSeconds", p.tempCountWindowSeconds());
        esc.put("longBlockSeconds", p.longBlockSeconds());
        ArrayNode subjects = root.putArray("subjects");
        for (SubjectCheck s : checks) {
            ObjectNode subject = subjects.addObject();
            subject.put("key", s.subjectKey());
            subject.put("cap", s.cap().level());
            ArrayNode list = subject.putArray("checks");
            for (CheckSpec c : s.checks()) {
                ObjectNode check = list.addObject();
                check.put("rule", c.rule().name());
                check.put("type", c.type().name());
                check.put("enforce", c.enforce());
                check.put("threshold", c.threshold());
                check.put("window", c.windowSeconds());
                // nulls are omitted: cjson would decode JSON null as a truthy sentinel
                if (c.value() != null) {
                    check.put("value", c.value());
                }
                if (c.seqThreshold() != null) {
                    check.put("seq", c.seqThreshold());
                }
                if (c.samples() != null) {
                    check.put("samples", c.samples());
                }
                if (c.cvThreshold() != null) {
                    check.put("cv", c.cvThreshold());
                }
                if (c.maxMeanMs() != null) {
                    check.put("maxMean", c.maxMeanMs());
                }
            }
        }
        try {
            return om.writeValueAsBytes(root);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Cannot serialise detection script input", e);
        }
    }

    // ------------------------------------------------------------------ JSON out

    private List<SubjectResult> parse(byte[] raw) {
        if (raw == null) {
            throw new IllegalStateException("Detection script returned nil");
        }
        JsonNode root;
        try {
            root = om.readTree(raw);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot parse detection script output", e);
        }
        List<SubjectResult> out = new ArrayList<>();
        // cjson encodes an empty table as {} - an object in place of an array means "empty"
        for (JsonNode s : arrayOrEmpty(root.get("subjects"))) {
            List<Violation> violations = new ArrayList<>();
            for (JsonNode v : arrayOrEmpty(s.get("violations"))) {
                violations.add(new Violation(
                        RuleId.valueOf(v.get("rule").asText()),
                        v.get("enforce").asBoolean(),
                        v.get("first").asBoolean(),
                        v.get("observed").asDouble(),
                        v.get("threshold").asDouble()));
            }
            out.add(new SubjectResult(
                    s.get("key").asText(),
                    Stage.ofLevel(s.get("blocked").asInt()),
                    s.get("blockTtl").asLong(),
                    Stage.ofLevel(s.get("prev").asInt()),
                    Stage.ofLevel(s.get("stage").asInt()),
                    Stage.ofLevel(s.get("shadow").asInt()),
                    violations,
                    // absent only from a script older than R36 (rolling deploy): treat as "created nothing"
                    Stage.ofLevel(s.path("created").asInt(0))));
        }
        return out;
    }

    private static Iterable<JsonNode> arrayOrEmpty(JsonNode node) {
        return node != null && node.isArray() ? node : List.of();
    }

    // ------------------------------------------------------------------ helpers

    private static Throwable unwrap(Throwable t) {
        Throwable current = t;
        while ((current instanceof CompletionException || current instanceof ExecutionException)
                && current.getCause() != null) {
            current = current.getCause();
        }
        return current;
    }

    private static void closeQuietly(RedisConnection connection) {
        try {
            connection.close();
        } catch (RuntimeException ignored) {
            // releasing a shared/pooled connection must not mask the script result
        }
    }

    private static byte[] loadScript() {
        ClassLoader cl = DetectionScriptRunner.class.getClassLoader();
        try (InputStream in = cl.getResourceAsStream(SCRIPT_LOCATION)) {
            if (in == null) {
                throw new IllegalStateException("Missing classpath resource " + SCRIPT_LOCATION);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read " + SCRIPT_LOCATION, e);
        }
    }

    private static String sha1Hex(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-1").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 unavailable", e);
        }
    }
}
