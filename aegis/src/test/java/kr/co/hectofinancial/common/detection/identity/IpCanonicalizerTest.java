package kr.co.hectofinancial.common.detection.identity;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class IpCanonicalizerTest {

    private static String c(String s) {
        return IpCanonicalizer.canonicalize(s);
    }

    @Test
    void ipv4_dottedDecimalWithoutLeadingZeros() {
        assertThat(c("203.0.113.9")).isEqualTo("203.0.113.9");
        assertThat(c("010.000.001.009")).isEqualTo("10.0.1.9");
    }

    @Test
    void ipv6_compressedLowercase() {
        assertThat(c("0:0:0:0:0:0:0:1")).isEqualTo("::1");
        assertThat(c("2001:0db8:0:0:0:0:0:1")).isEqualTo("2001:db8::1");
        assertThat(c("2001:DB8::1")).isEqualTo("2001:db8::1");
        assertThat(c("0:0:0:0:0:0:0:0")).isEqualTo("::");
        assertThat(c("fd00::1")).isEqualTo("fd00::1");
    }

    @Test
    void ipv6_longestZeroRunWins_firstOnTie_singleZeroNotCompressed() {
        assertThat(c("2001:0:0:1:0:0:0:1")).isEqualTo("2001:0:0:1::1");
        assertThat(c("2001:db8:0:0:1:0:0:1")).isEqualTo("2001:db8::1:0:0:1");
        assertThat(c("2001:db8:0:1:1:1:1:1")).isEqualTo("2001:db8:0:1:1:1:1:1");
        assertThat(c("1:0:0:0:0:0:0:0")).isEqualTo("1::");
    }

    @Test
    void ipv4MappedIpv6_becomesIpv4() {
        assertThat(c("::ffff:10.0.0.1")).isEqualTo("10.0.0.1");
        assertThat(c("0:0:0:0:0:ffff:a00:1")).isEqualTo("10.0.0.1");
        assertThat(c("::FFFF:0A00:0001")).isEqualTo("10.0.0.1");
    }

    @Test
    void nonLiterals_returnNull() {
        for (String bad : new String[] {null, "", "example.com", "1.2.3", "256.1.1.1", "1.2.3.4/32", "::g", " 1.2.3.4",
                "fe80::1%eth0"}) {
            assertThat(c(bad)).as(String.valueOf(bad)).isNull();
        }
    }
}
