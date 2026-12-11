package kr.co.hectofinancial.common.detection.identity;

/**
 * Canonical text form of an IP literal (R29): IPv4 dotted decimal without leading zeros; IPv6 lowercase, compressed
 * per RFC 5952 (longest run of two or more zero groups, first on a tie); IPv4-mapped IPv6 becomes plain IPv4.
 * Pure string/bytes work, never a DNS lookup.
 */
public final class IpCanonicalizer {

    private IpCanonicalizer() {
    }

    /** @return the canonical form, or null when {@code ip} is not a strict IP literal */
    public static String canonicalize(String ip) {
        byte[] b = ClientIpResolver.literalBytes(ip);
        if (b == null) {
            return null;
        }
        if (b.length == 4) {
            return v4(b, 0);
        }
        boolean mapped = true;
        for (int i = 0; i < 10; i++) {
            mapped &= b[i] == 0;
        }
        if (mapped && (b[10] & 0xff) == 0xff && (b[11] & 0xff) == 0xff) {
            return v4(b, 12);
        }
        int[] g = new int[8];
        for (int i = 0; i < 8; i++) {
            g[i] = ((b[2 * i] & 0xff) << 8) | (b[2 * i + 1] & 0xff);
        }
        int bestStart = -1;
        int bestLen = 0;
        for (int i = 0; i < 8; ) {
            if (g[i] != 0) {
                i++;
                continue;
            }
            int j = i;
            while (j < 8 && g[j] == 0) {
                j++;
            }
            if (j - i > bestLen) {
                bestStart = i;
                bestLen = j - i;
            }
            i = j;
        }
        if (bestLen < 2) {
            bestStart = -1;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                sb.append("::");
                i += bestLen - 1;
                continue;
            }
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != ':') {
                sb.append(':');
            }
            sb.append(Integer.toHexString(g[i]));
        }
        return sb.toString();
    }

    private static String v4(byte[] b, int off) {
        return (b[off] & 0xff) + "." + (b[off + 1] & 0xff) + "." + (b[off + 2] & 0xff) + "." + (b[off + 3] & 0xff);
    }
}
