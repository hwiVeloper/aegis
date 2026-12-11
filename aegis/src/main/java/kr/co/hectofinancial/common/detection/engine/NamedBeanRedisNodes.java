package kr.co.hectofinancial.common.detection.engine;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;

/**
 * Write nodes taken from the host's existing {@link LettuceConnectionFactory} beans, selected by bean name
 * ({@code detection.redis.write-connection-factories}); the node name is the bean name.
 */
public final class NamedBeanRedisNodes implements DetectionRedisNodes {

    public static final String PROPERTY = "detection.redis.write-connection-factories";

    private final List<NamedNode> nodes;

    private NamedBeanRedisNodes(List<NamedNode> nodes) {
        this.nodes = List.copyOf(nodes);
    }

    /** @throws IllegalStateException naming the property and the bean when a name is blank, duplicate, missing or not Lettuce */
    public static NamedBeanRedisNodes resolve(List<String> names, BeanFactory beans) {
        List<NamedNode> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String raw : names) {
            String name = raw == null ? "" : raw.trim();
            if (name.isEmpty()) {
                throw new IllegalStateException(PROPERTY + " contains a blank bean name: " + names);
            }
            if (!seen.add(name)) {
                throw new IllegalStateException(PROPERTY + " lists bean '" + name + "' more than once: " + names);
            }
            RedisConnectionFactory factory;
            try {
                factory = beans.getBean(name, RedisConnectionFactory.class);
            } catch (BeansException e) {
                throw new IllegalStateException(PROPERTY + " names bean '" + name
                        + "' but no RedisConnectionFactory bean with that name exists: " + e.getMessage(), e);
            }
            if (!(factory instanceof LettuceConnectionFactory)) {
                throw new IllegalStateException(PROPERTY + " names bean '" + name
                        + "' which must be a LettuceConnectionFactory but is " + factory.getClass().getName());
            }
            out.add(new NamedNode(name, factory));
        }
        return new NamedBeanRedisNodes(out);
    }

    @Override
    public List<NamedNode> writeNodes() {
        return nodes;
    }
}
