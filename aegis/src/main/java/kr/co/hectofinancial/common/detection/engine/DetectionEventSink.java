package kr.co.hectofinancial.common.detection.engine;

import kr.co.hectofinancial.common.detection.evidence.DetectionEvent;

/** Receives evidence events; implementations must not block the request path. */
public interface DetectionEventSink {
    void publish(DetectionEvent e);
}
