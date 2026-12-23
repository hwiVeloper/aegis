package kr.co.hectofinancial.common.detection.admin;

import kr.co.hectofinancial.common.detection.admin.dto.ManualBlockRequest;
import kr.co.hectofinancial.common.detection.admin.dto.ReleaseRequest;
import kr.co.hectofinancial.common.detection.admin.dto.RuleUpdateRequest;
import kr.co.hectofinancial.common.detection.block.BlockRecord;
import kr.co.hectofinancial.common.detection.block.BlockRepository;
import kr.co.hectofinancial.common.detection.block.BlockSearch;
import kr.co.hectofinancial.common.detection.block.BlockService;
import kr.co.hectofinancial.common.detection.core.Action;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.PageResponse;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;
import kr.co.hectofinancial.common.detection.evidence.EvidenceJdbcRepository;
import kr.co.hectofinancial.common.detection.evidence.EvidenceJdbcRepository.EventSearch;
import kr.co.hectofinancial.common.detection.evidence.EvidenceReimporter;
import kr.co.hectofinancial.common.detection.identity.IpCanonicalizer;
import kr.co.hectofinancial.common.detection.identity.SubjectHasher;
import kr.co.hectofinancial.common.detection.rule.RuleAdminService;
import kr.co.hectofinancial.common.detection.rule.RuleDefinition;
import kr.co.hectofinancial.common.detection.rule.RuleProvider;
import kr.co.hectofinancial.common.detection.rule.RuleUpdate;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import java.util.regex.Pattern;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Operations API. Every method is audited, reads included, success or failure (see {@link AdminAuditRepository});
 * the raw encrypted CI is only ever hashed: it is not stored, echoed or written to the audit trail ({@code
 * encryptedCi=***}). Backing beans are looked up lazily so a missing one only disables its own endpoints (503).
 */
@RestController
@RequestMapping("${aegis.admin.base-path:/internal/detection}")
public class DetectionAdminController {

    /** Format of a BLOCK_ID in a request path ({@code aegis.jdbc.id} keys are at most 40 such characters). */
    private static final java.util.regex.Pattern BLOCK_ID =
            kr.co.hectofinancial.common.detection.evidence.DetectionIdGenerator.KEY;

    static final String ATTR_AUDITED = "aegis.adminAudited";
    static final int MAX_PAGE_SIZE = 200;
    static final int MAX_CI_BYTES = 4096;
    static final String CI_HEADER = "X-Encrypted-Ci";
    static final long MAX_EVENT_OFFSET = 10_000;
    static final Duration MAX_EVENT_WINDOW = Duration.ofDays(31);
    private static final long MAX_DURATION_MINUTES = BlockService.MAX_MANUAL_DURATION.toMinutes();
    private static final Pattern HEX64 = Pattern.compile("[0-9a-f]{64}");

    private final ObjectProvider<EvidenceJdbcRepository> events;
    private final ObjectProvider<BlockRepository> blockRepo;
    private final ObjectProvider<BlockService> blockService;
    private final ObjectProvider<RuleAdminService> ruleAdmin;
    private final ObjectProvider<RuleProvider> ruleProvider;
    private final ObjectProvider<EvidenceReimporter> reimporter;
    private final SubjectHasher hasher;
    private final AdminAuditRepository audit;

    public DetectionAdminController(ObjectProvider<EvidenceJdbcRepository> events,
            ObjectProvider<BlockRepository> blockRepo, ObjectProvider<BlockService> blockService,
            ObjectProvider<RuleAdminService> ruleAdmin, ObjectProvider<RuleProvider> ruleProvider,
            ObjectProvider<EvidenceReimporter> reimporter, SubjectHasher hasher, AdminAuditRepository audit) {
        this.events = events;
        this.blockRepo = blockRepo;
        this.blockService = blockService;
        this.ruleAdmin = ruleAdmin;
        this.ruleProvider = ruleProvider;
        this.reimporter = reimporter;
        this.hasher = hasher;
        this.audit = audit;
    }

    // ---- events -----------------------------------------------------------------------------------------------

    @GetMapping("/events")
    public PageResponse<DetectionEvent> events(HttpServletRequest req,
            @RequestParam(name = "from", required = false) Instant from, @RequestParam(name = "to", required = false) Instant to,
            @RequestParam(name = "ruleId", required = false) RuleId ruleId, @RequestParam(name = "dimension", required = false) Dimension dimension,
            @RequestParam(name = "subjectHash", required = false) String subjectHash, @RequestParam(name = "encryptedCi", required = false) String ciInUrl,
            @RequestHeader(name = CI_HEADER, required = false) String encryptedCi,
            @RequestParam(name = "action", required = false) Action action, @RequestParam(name = "page", defaultValue = "0") int page,
            @RequestParam(name = "size", defaultValue = "50") int size) {
        String summary = summary("from", from, "to", to, "ruleId", ruleId, "dimension", dimension, "subjectHash",
                safeSubject(subjectHash), "encryptedCi", encryptedCi == null && ciInUrl == null ? null : "***", "action", action, "page",
                page, "size", size);
        return audited(req, "EVENT_SEARCH", "/events", summary, ctx -> {
            EvidenceJdbcRepository repo = require(events, "event search");
            rejectCiInUrl(ciInUrl);
            checkPaging(page, size);
            if ((long) page * size > MAX_EVENT_OFFSET) {
                throw new IllegalArgumentException("page * size must not exceed " + MAX_EVENT_OFFSET
                        + "; narrow the filter instead of paging deeper");
            }
            Instant effectiveTo = to != null ? to : Instant.now();
            if (from != null && Duration.between(from, effectiveTo).compareTo(MAX_EVENT_WINDOW) > 0) {
                throw new IllegalArgumentException("the time window must not exceed " + MAX_EVENT_WINDOW.toDays()
                        + " days");
            }
            String subject = searchSubject(dimension, subjectHash, encryptedCi);
            return repo.search(new EventSearch(from, to, ruleId, dimension, subject, action, page, size));
        });
    }

    // ---- blocks -----------------------------------------------------------------------------------------------

    @GetMapping("/blocks")
    public PageResponse<BlockRecord> blocks(HttpServletRequest req,
            @RequestParam(name = "activeOnly", required = false) Boolean activeOnly, @RequestParam(name = "dimension", required = false) Dimension dimension,
            @RequestParam(name = "subjectHash", required = false) String subjectHash, @RequestParam(name = "encryptedCi", required = false) String ciInUrl,
            @RequestHeader(name = CI_HEADER, required = false) String encryptedCi,
            @RequestParam(name = "page", defaultValue = "0") int page, @RequestParam(name = "size", defaultValue = "50") int size) {
        String summary = summary("activeOnly", activeOnly, "dimension", dimension, "subjectHash",
                safeSubject(subjectHash), "encryptedCi", encryptedCi == null && ciInUrl == null ? null : "***", "page", page, "size", size);
        return audited(req, "BLOCK_SEARCH", "/blocks", summary, ctx -> {
            BlockRepository repo = require(blockRepo, "block search");
            rejectCiInUrl(ciInUrl);
            checkPaging(page, size);
            String subject = searchSubject(dimension, subjectHash, encryptedCi);
            return repo.search(new BlockSearch(dimension, subject, activeOnly, null, null, page, size));
        });
    }

    @PostMapping("/blocks")
    public ResponseEntity<BlockRecord> manualBlock(HttpServletRequest req, @RequestBody ManualBlockRequest body) {
        String summary = summary("dimension", body.dimension(), "subjectHash", safeSubject(body.subjectHash()),
                "encryptedCi", body.encryptedCi() == null ? null : "***", "ip", safeSubject(body.ip()),
                "durationMinutes", body.durationMinutes(), "reason", abbreviate(body.reason()));
        BlockRecord created = audited(req, "MANUAL_BLOCK", body.dimension() == null ? "?" : body.dimension().name(),
                summary, ctx -> {
                    BlockService svc = require(blockService, "manual block");
                    Dimension d = body.dimension();
                    if (d == null) {
                        throw new IllegalArgumentException("dimension is required");
                    }
                    String subject = blockSubject(d, body);
                    Duration duration = duration(body.durationMinutes());
                    BlockRecord r = svc.manualBlock(d, subject, duration, body.reason(), operator(req));
                    ctx.target = "block:" + r.blockId() + " " + d.name();
                    return r;
                });
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PostMapping("/blocks/{id}/release")
    public BlockRecord release(HttpServletRequest req, @PathVariable("id") String id,
            @RequestBody ReleaseRequest body) {
        return audited(req, "RELEASE", "block:" + id, summary("reason", abbreviate(body.reason())), ctx -> {
            if (id == null || !BLOCK_ID.matcher(id).matches()) {
                throw new IllegalArgumentException("block id must match [A-Za-z0-9_-]{1,40}");
            }
            BlockService svc = require(blockService, "block release");
            BlockRepository repo = require(blockRepo, "block release");
            if (body.reason() == null || body.reason().isBlank()) {
                throw new IllegalArgumentException("reason is required");
            }
            repo.findById(id).orElseThrow(() -> AdminException.notFound("block " + id));
            return svc.release(id, body.reason(), operator(req));
        });
    }

    // ---- rules ------------------------------------------------------------------------------------------------

    @GetMapping("/rules")
    public List<RuleDefinition> rules(HttpServletRequest req) {
        return audited(req, "RULE_LIST", "/rules", null, ctx -> require(ruleProvider, "rule list").latest());
    }

    // POST does the same as PUT: some networks let only GET and POST through.
    @RequestMapping(path = "/rules/{ruleId}", method = {RequestMethod.PUT, RequestMethod.POST})
    public RuleDefinition updateRule(HttpServletRequest req, @PathVariable("ruleId") RuleId ruleId,
            @RequestBody RuleUpdateRequest body) {
        String summary = summary("enabled", body.enabled(), "mode", body.mode(), "threshold", body.threshold(),
                "windowSeconds", body.windowSeconds(), "params", body.params() == null ? null : "<given>", "reason",
                abbreviate(body.reason()));
        return audited(req, "RULE_UPDATE", "rule:" + ruleId, summary, ctx -> {
            RuleAdminService svc = require(ruleAdmin, "rule update");
            if (body.enabled() == null && body.mode() == null && body.threshold() == null
                    && body.windowSeconds() == null && body.params() == null) {
                throw new IllegalArgumentException("no change requested");
            }
            return svc.update(ruleId, new RuleUpdate(body.enabled(), body.mode(), body.threshold(),
                    body.windowSeconds(), body.params()), operator(req), body.reason());
        });
    }

    // ---- evidence ---------------------------------------------------------------------------------------------

    @PostMapping("/evidence/reimport")
    public EvidenceReimporter.Result reimport(HttpServletRequest req) {
        return audited(req, "REIMPORT", "/evidence/reimport", null,
                ctx -> require(reimporter, "evidence reimport").reimport());
    }

    // ---- helpers ----------------------------------------------------------------------------------------------

    /** Mutable audit target, set by the action once it knows more (e.g. the new block id). */
    static final class Ctx {
        String target;
    }

    private <T> T audited(HttpServletRequest req, String type, String target, String summary,
            Function<Ctx, T> action) {
        String operator = operator(req);
        String ip = clientIp(req);
        Ctx ctx = new Ctx();
        ctx.target = target;
        try {
            T result = action.apply(ctx);
            req.setAttribute(ATTR_AUDITED, Boolean.TRUE);
            audit.record(operator, type, ctx.target, summary, "OK", ip);
            return result;
        } catch (RuntimeException e) {
            req.setAttribute(ATTR_AUDITED, Boolean.TRUE);
            audit.record(operator, type, ctx.target, summary, AdminExceptionHandler.classify(e).result(), ip);
            throw e;
        }
    }

    private static String operator(HttpServletRequest req) {
        if (req.getAttribute(AdminAccessFilter.ATTR_OPERATOR) instanceof String s) {
            return s;
        }
        throw AdminException.denied(); // the access filter did not run (e.g. an internal forward): refuse
    }

    private static String clientIp(HttpServletRequest req) {
        return req.getAttribute(AdminAccessFilter.ATTR_CLIENT_IP) instanceof String s ? s : req.getRemoteAddr();
    }

    private static <T> T require(ObjectProvider<T> provider, String feature) {
        T bean = provider.getIfAvailable();
        if (bean == null) {
            throw AdminException.unavailable(feature);
        }
        return bean;
    }

    /** R31: URLs end up in access logs, so the ciphertext is only accepted in a header (or the POST body). */
    private static void rejectCiInUrl(String ciInUrl) {
        if (ciInUrl != null) {
            throw new IllegalArgumentException("encryptedCi must be sent in the " + CI_HEADER
                    + " header, never in the URL");
        }
    }

    private static void checkPaging(int page, int size) {
        if (page < 0) {
            throw new IllegalArgumentException("page must be >= 0");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw new IllegalArgumentException("size must be between 1 and " + MAX_PAGE_SIZE);
        }
    }

    /** Resolves the optional subject filter of a search to the stored form (hash, or canonical IP). */
    private String searchSubject(Dimension dimension, String subjectHash, String encryptedCi) {
        if (subjectHash != null && encryptedCi != null) {
            throw new IllegalArgumentException("give either subjectHash or encryptedCi, not both");
        }
        if (encryptedCi != null) {
            if (dimension != null && dimension != Dimension.USER) {
                throw new IllegalArgumentException("encryptedCi can only be combined with dimension USER");
            }
            return hashCi(encryptedCi);
        }
        if (subjectHash == null) {
            return null;
        }
        if (subjectHash.isBlank()) {
            throw new IllegalArgumentException("subjectHash must not be blank");
        }
        if (dimension == Dimension.IP) {
            return canonicalIp(subjectHash, "subjectHash");
        }
        if (HEX64.matcher(subjectHash).matches()) {
            return subjectHash;
        }
        if (dimension == null && IpCanonicalizer.canonicalize(subjectHash) != null) {
            return IpCanonicalizer.canonicalize(subjectHash);
        }
        throw new IllegalArgumentException(dimension == null
                ? "subjectHash must be 64 lowercase hex characters or an IP address"
                : "subjectHash must be 64 lowercase hex characters (HMAC-SHA256)");
    }

    private String blockSubject(Dimension d, ManualBlockRequest b) {
        switch (d) {
            case IP -> {
                if (b.subjectHash() != null || b.encryptedCi() != null) {
                    throw new IllegalArgumentException("dimension IP takes only 'ip'");
                }
                if (b.ip() == null || b.ip().isBlank()) {
                    throw new IllegalArgumentException("ip is required for dimension IP");
                }
                return canonicalIp(b.ip(), "ip");
            }
            case USER -> {
                requireNoIp(b);
                if (b.subjectHash() != null && b.encryptedCi() != null) {
                    throw new IllegalArgumentException("give either subjectHash or encryptedCi, not both");
                }
                if (b.encryptedCi() != null) {
                    return hashCi(b.encryptedCi());
                }
                return requireHash(b.subjectHash());
            }
            case DEVICE -> {
                requireNoIp(b);
                if (b.encryptedCi() != null) {
                    throw new IllegalArgumentException("encryptedCi is only valid for dimension USER");
                }
                return requireHash(b.subjectHash());
            }
            default -> throw new IllegalArgumentException("unsupported dimension");
        }
    }

    private static void requireNoIp(ManualBlockRequest b) {
        if (b.ip() != null) {
            throw new IllegalArgumentException("'ip' is only valid for dimension IP");
        }
    }

    private static String requireHash(String h) {
        if (h == null || h.isBlank()) {
            throw new IllegalArgumentException("subjectHash is required");
        }
        if (!HEX64.matcher(h).matches()) {
            throw new IllegalArgumentException(
                    "subjectHash must be 64 lowercase hex characters (HMAC-SHA256), never a raw identifier");
        }
        return h;
    }

    private String hashCi(String ci) {
        if (ci.isBlank()) {
            throw new IllegalArgumentException("encryptedCi must not be blank");
        }
        if (ci.getBytes(StandardCharsets.UTF_8).length > MAX_CI_BYTES) {
            throw new IllegalArgumentException("encryptedCi is too long");
        }
        return hasher.hash(ci);
    }

    private static String canonicalIp(String ip, String field) {
        String c = IpCanonicalizer.canonicalize(ip.trim());
        if (c == null) {
            throw new IllegalArgumentException(field + " must be an IPv4/IPv6 literal");
        }
        return c;
    }

    private static Duration duration(Long minutes) {
        if (minutes == null) {
            return null;
        }
        if (minutes <= 0 || minutes > MAX_DURATION_MINUTES) {
            throw new IllegalArgumentException("durationMinutes must be between 1 and " + MAX_DURATION_MINUTES
                    + " (" + BlockService.MAX_MANUAL_DURATION.toDays() + " days)");
        }
        return Duration.ofMinutes(minutes);
    }

    /** Audit-safe form of a subject input: the value only if it has a valid subject format, never an arbitrary string. */
    private static String safeSubject(String v) {
        if (v == null) {
            return null;
        }
        if (HEX64.matcher(v).matches()) {
            return v;
        }
        String ip = IpCanonicalizer.canonicalize(v.trim());
        return ip != null ? ip : "<invalid>";
    }

    private static String abbreviate(String s) {
        if (s == null) {
            return null;
        }
        return s.length() <= 200 ? s : s.substring(0, 200) + "...";
    }

    /** {@code k=v, k=v}; null values are skipped. Pairs are given as alternating key, value. */
    private static String summary(Object... kv) {
        List<String> parts = new ArrayList<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            if (kv[i + 1] != null) {
                parts.add(kv[i] + "=" + kv[i + 1]);
            }
        }
        return String.join(", ", parts);
    }
}
