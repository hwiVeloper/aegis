package kr.co.hectofinancial.common.detection.engine;

import java.util.List;

/** The Redis write nodes used by detection: every node receives each evaluation. */
public interface DetectionRedisNodes {

    List<NamedNode> writeNodes();
}
