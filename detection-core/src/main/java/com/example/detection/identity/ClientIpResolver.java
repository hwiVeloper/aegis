package com.example.detection.identity;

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

    public String resolve(HttpServletRequest req) {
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
            leftmost = ip;
            if (!isTrusted(ip)) {
                return ip;
            }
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

    /** Parses an IP literal only (never triggers a DNS lookup); null if not a literal. */
    private static byte[] literalBytes(String s) {
        if (s == null || s.isEmpty()) {
            return null;
        }
        boolean v6 = s.indexOf(':') >= 0;
        if (!v6) {
            for (int i = 0; i < s.length(); i++) {
                char ch = s.charAt(i);
                if (ch != '.' && (ch < '0' || ch > '9')) {
                    return null;
                }
            }
        } else {
            for (int i = 0; i < s.length(); i++) {
                char ch = s.charAt(i);
                if (Character.digit(ch, 16) < 0 && ch != ':' && ch != '.' && ch != '%') {
                    return null;
                }
            }
        }
        try {
            return InetAddress.getByName(s).getAddress();
        } catch (UnknownHostException e) {
            return null;
        }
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
