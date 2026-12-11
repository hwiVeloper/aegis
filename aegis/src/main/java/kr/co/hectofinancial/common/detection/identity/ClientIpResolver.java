package kr.co.hectofinancial.common.detection.identity;

import kr.co.hectofinancial.common.detection.core.SafeText;
import jakarta.servlet.http.HttpServletRequest;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

/** Resolves the client IP, honouring X-Forwarded-For only when the direct peer is a trusted proxy. */
public final class ClientIpResolver {
    private final List<Cidr> trusted = new ArrayList<>();

    public ClientIpResolver(List<String> trustedProxyCidrs) {
        if (trustedProxyCidrs != null) {
            for (String c : trustedProxyCidrs) {
                if (c != null && !c.isBlank()) {
                    trusted.add(Cidr.parse(c.trim()));
                }
            }
        }
    }

    /**
     * The client address in canonical form (R29). An unparsable remote address (a host's RemoteIpValve or
     * ForwardedHeaderFilter can copy unvalidated X-Forwarded-For text into it) is kept, but stripped of control and
     * format characters and capped at 45 bytes: it becomes the IP subject and reaches logs and DB rows.
     */
    public String resolve(HttpServletRequest req) {
        String ip = resolveRaw(req);
        String canonical = IpCanonicalizer.canonicalize(ip);
        return canonical != null ? canonical : SafeText.of(ip, 45);
    }

    private String resolveRaw(HttpServletRequest req) {
        String remote = req.getRemoteAddr();
        if (trusted.isEmpty() || !isTrusted(remote)) {
            return remote;
        }
        String xff = req.getHeader("X-Forwarded-For");
        if (xff == null || xff.isBlank()) {
            return remote;
        }
        String[] parts = xff.split(",");
        String leftmost = null;
        for (int i = parts.length - 1; i >= 0; i--) {
            String ip = parts[i].trim();
            if (ip.isEmpty()) {
                continue;
            }
            if (literalBytes(ip) == null) {
                continue;
            }
            if (!isTrusted(ip)) {
                return ip;
            }
            leftmost = ip;
        }
        return leftmost != null ? leftmost : remote;
    }

    private boolean isTrusted(String ip) {
        byte[] addr = literalBytes(ip);
        if (addr == null) {
            return false;
        }
        for (Cidr c : trusted) {
            if (c.matches(addr)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Matcher for a list of single IPs and CIDR blocks (e.g. an allow-list). Single IPs are canonicalised (R29), so the
     * canonical addresses {@link #resolve} returns match.
     *
     * @throws IllegalArgumentException for an entry that is neither an IP literal nor a CIDR
     */
    public static java.util.function.Predicate<String> matcher(List<String> entries) {
        List<Cidr> cidrs = new ArrayList<>();
        for (String e : entries) {
            if (e == null || e.isBlank()) {
                continue;
            }
            String t = e.trim();
            if (t.indexOf('/') < 0) {
                String canonical = IpCanonicalizer.canonicalize(t);
                if (canonical == null) {
                    throw new IllegalArgumentException("Invalid IP address: " + t);
                }
                t = canonical;
            }
            cidrs.add(Cidr.parse(t));
        }
        return ip -> {
            byte[] b = literalBytes(ip);
            return b != null && cidrs.stream().anyMatch(c -> c.matches(b));
        };
    }

    /** True for a strict IPv4/IPv6 literal (no host names, no DNS lookup, no CIDR). */
    public static boolean isIpLiteral(String s) {
        return literalBytes(s) != null;
    }

    /** Strictly parses an IP literal; returns null otherwise. Never performs a DNS lookup. */
    static byte[] literalBytes(String s) {
        if (s == null || s.isEmpty() || s.length() > 45) {
            return null;
        }
        try {
            if (s.indexOf(':') < 0) {
                return ipv4(s);
            }
            for (int i = 0; i < s.length(); i++) {
                char ch = s.charAt(i);
                if (Character.digit(ch, 16) < 0 && ch != ':' && ch != '.') {
                    return null;
                }
            }
            // A string containing ':' is always parsed as an IPv6 literal by the JDK (no resolver query).
            return InetAddress.getByName(s).getAddress();
        } catch (UnknownHostException | RuntimeException e) {
            return null;
        }
    }

    private static byte[] ipv4(String s) {
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 3) {
                return null;
            }
            int v = 0;
            for (int j = 0; j < p.length(); j++) {
                char ch = p.charAt(j);
                if (ch < '0' || ch > '9') {
                    return null;
                }
                v = v * 10 + (ch - '0');
            }
            if (v > 255) {
                return null;
            }
            out[i] = (byte) v;
        }
        return out;
    }

    private record Cidr(byte[] network, int prefixLen) {
        static Cidr parse(String text) {
            int slash = text.indexOf('/');
            String host = slash < 0 ? text : text.substring(0, slash);
            byte[] net = literalBytes(host);
            if (net == null) {
                throw new IllegalArgumentException("Invalid trusted proxy CIDR: " + text);
            }
            int len = slash < 0 ? net.length * 8 : Integer.parseInt(text.substring(slash + 1));
            if (len < 0 || len > net.length * 8) {
                throw new IllegalArgumentException("Invalid prefix length in CIDR: " + text);
            }
            return new Cidr(net, len);
        }

        boolean matches(byte[] addr) {
            if (addr.length != network.length) {
                return false;
            }
            int fullBytes = prefixLen / 8;
            for (int i = 0; i < fullBytes; i++) {
                if (addr[i] != network[i]) {
                    return false;
                }
            }
            int rem = prefixLen % 8;
            if (rem == 0) {
                return true;
            }
            int mask = (0xFF << (8 - rem)) & 0xFF;
            return (addr[fullBytes] & mask) == (network[fullBytes] & mask);
        }
    }
}
