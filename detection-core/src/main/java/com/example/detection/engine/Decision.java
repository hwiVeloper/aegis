package com.example.detection.engine;

import com.example.detection.core.Action;
import com.example.detection.core.ResponseCode;

/** Outcome for a request. {@code code == null} means the request proceeds (ALLOW or WARN). */
public record Decision(Action action, ResponseCode code, long retryAfterSeconds) {

    private static final Decision ALLOW = new Decision(Action.ALLOW, null, 0);

    public static Decision allow() {
        return ALLOW;
    }

    public boolean rejects() {
        return code != null;
    }
}
