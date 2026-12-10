package com.example.detection.engine;

import com.example.detection.evidence.DetectionEvent;

/** Receives evidence events; implementations must not block the request path. */
public interface DetectionEventSink {
    void publish(DetectionEvent e);
}
