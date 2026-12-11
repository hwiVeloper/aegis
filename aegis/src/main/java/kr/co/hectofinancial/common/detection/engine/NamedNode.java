package kr.co.hectofinancial.common.detection.engine;

import org.springframework.data.redis.connection.RedisConnectionFactory;

/** A Redis write node; {@code factory} must be a {@code LettuceConnectionFactory}. */
public record NamedNode(String name, RedisConnectionFactory factory) {
}
