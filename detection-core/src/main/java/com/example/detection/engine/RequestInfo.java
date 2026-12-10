package com.example.detection.engine;

/** Minimal request facts the engine needs. */
public record RequestInfo(String method, String path, String traceId) {
}
