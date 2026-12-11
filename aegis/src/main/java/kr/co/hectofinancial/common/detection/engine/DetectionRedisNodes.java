package kr.co.hectofinancial.common.detection.engine;

import java.util.List;
import org.springframework.data.redis.connection.RedisConnectionFactory;

/** The Redis servers used by detection: every write node receives each evaluation, one node serves reads. */
public interface DetectionRedisNodes {

    List<NamedNode> writeNodes();

    RedisConnectionFactory readNode();
}
