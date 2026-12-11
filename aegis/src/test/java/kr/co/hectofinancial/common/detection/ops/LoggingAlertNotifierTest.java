package kr.co.hectofinancial.common.detection.ops;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import kr.co.hectofinancial.common.detection.core.Dimension;
import kr.co.hectofinancial.common.detection.core.RuleId;
import kr.co.hectofinancial.common.detection.core.Stage;
import kr.co.hectofinancial.common.detection.support.TestClock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

class LoggingAlertNotifierTest {

    private final TestClock clock = new TestClock(Instant.parse("2026-12-10T00:00:00Z"));
    private final LoggingAlertNotifier notifier = new LoggingAlertNotifier(clock);
    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private Logger logger;

    @BeforeEach
    void attach() {
        logger = (Logger) LoggerFactory.getLogger("detection.alert");
        appender.start();
        logger.addAppender(appender);
        logger.setLevel(Level.WARN);
    }

    @AfterEach
    void detach() {
        logger.detachAppender(appender);
    }

    private List<String> messages() {
        return appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
    }

    @Test
    void sameAlertTypeEmitsOncePerMinute_andReportsSuppressedCount() {
        for (int i = 0; i < 5; i++) {
            notifier.redisUnavailable("down " + i);
        }
        assertThat(messages()).hasSize(1);
        assertThat(messages().get(0)).contains("down 0").doesNotContain("suppressed");

        clock.advance(Duration.ofSeconds(59));
        notifier.redisUnavailable("down 5");
        assertThat(messages()).hasSize(1);

        clock.advance(Duration.ofSeconds(1));
        notifier.redisUnavailable("down 6");
        assertThat(messages()).hasSize(2);
        assertThat(messages().get(1)).contains("down 6").contains("5 similar").contains("suppressed");

        clock.advance(Duration.ofSeconds(60));
        notifier.redisUnavailable("down 7");
        assertThat(messages()).hasSize(3);
        assertThat(messages().get(2)).doesNotContain("suppressed");
    }

    @Test
    void differentAlertTypesAreThrottledIndependently() {
        notifier.redisUnavailable("x");
        notifier.evidenceFallback(3, "DB_ERROR");
        notifier.blockStarted(Dimension.IP, "h", Stage.TEMP_BLOCK, RuleId.R01);
        notifier.ruleChanged(RuleId.R01, "op");
        notifier.adminAuditFailed("d");
        assertThat(messages()).hasSize(5);
        notifier.evidenceFallback(1, "DB_ERROR");
        assertThat(messages()).hasSize(5);
    }

    @Test
    void securityAndAuditAlertsAreNeverThrottled() {
        for (int i = 0; i < 3; i++) {
            notifier.blockStarted(Dimension.IP, "h" + i, Stage.TEMP_BLOCK, RuleId.R01);
            notifier.ruleChanged(RuleId.R01, "op" + i);
        }
        assertThat(messages()).hasSize(6).noneMatch(m -> m.contains("suppressed"));
    }

    @Test
    void manualBlockAndRelease_areBothLogged_neverThrottled() {
        var rec = new kr.co.hectofinancial.common.detection.block.BlockRecord(7, Dimension.USER, "h", Stage.MANUAL_BLOCK,
                null, Instant.parse("2026-12-10T00:00:00Z"), null, null, null, null, "op1", "why", 0);
        notifier.manualBlockChanged(rec, false, "op1");
        notifier.manualBlockChanged(rec, true, "op2");
        assertThat(messages()).hasSize(2);
        assertThat(messages().get(0)).contains("manual block started").contains("block=7").contains("operator=op1");
        assertThat(messages().get(1)).contains("manual block released").contains("operator=op2");
    }

    @Test
    void detected_isDebugOnly_notOnInfo() {
        var e = new kr.co.hectofinancial.common.detection.evidence.DetectionEvent("e1",
                Instant.parse("2026-12-10T00:00:00Z"), "srv", Dimension.USER, "a".repeat(64), "1.2.3.4", null, null,
                "ua", "GET", "/p", RuleId.R01, kr.co.hectofinancial.common.detection.core.RuleMode.MONITOR, 11.0, 10.0,
                Stage.NORMAL, Stage.NORMAL, kr.co.hectofinancial.common.detection.core.Action.MONITOR_ONLY, null, "t",
                null);
        logger.setLevel(Level.INFO);
        notifier.detected(e);
        assertThat(messages()).isEmpty();
        logger.setLevel(Level.DEBUG);
        notifier.detected(e);
        assertThat(appender.list).singleElement().satisfies(ev -> {
            assertThat(ev.getLevel()).isEqualTo(Level.DEBUG);
            assertThat(ev.getFormattedMessage()).contains("detected rule=R01");
        });
    }
}
