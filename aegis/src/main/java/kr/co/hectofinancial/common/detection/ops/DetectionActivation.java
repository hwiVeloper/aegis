package kr.co.hectofinancial.common.detection.ops;

import java.util.concurrent.atomic.AtomicReference;

/**
 * Whether aegis is active. It starts active and can only be switched off, once, by the startup table check
 * ({@link DetectionSchemaCheck}) when tables or columns of the library are missing; only a restart switches it on
 * again. The request hooks, the evidence writer, the rule loader, the admin API and the scheduler all consult it, so
 * an inactive aegis evaluates nothing, writes nothing and calls neither Redis nor the database.
 */
public class DetectionActivation {

    private final AtomicReference<String> inactiveReason = new AtomicReference<>();

    public boolean isActive() {
        return inactiveReason.get() == null;
    }

    /** Why aegis is inactive, or null while it is active. */
    public String inactiveReason() {
        return inactiveReason.get();
    }

    /** @return true when this call switched aegis off (false when it already was) */
    public boolean deactivate(String reason) {
        return inactiveReason.compareAndSet(null, reason == null || reason.isBlank() ? "inactive" : reason);
    }

    @Override
    public String toString() {
        String r = inactiveReason.get();
        return r == null ? "DetectionActivation[active]" : "DetectionActivation[inactive: " + r + "]";
    }
}
