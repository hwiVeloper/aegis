package kr.co.hectofinancial.common.detection.identity;

import kr.co.hectofinancial.common.detection.core.Dimension;

/**
 * Optional bean that turns the raw value behind a USER or DEVICE subject into display text for operator alerts, so an
 * alert can say which customer or device was detected or blocked instead of only the HMAC hash.
 *
 * <p>The raw value is the customer value the service gave aegis (the argument of {@code AegisUserCheck.check}, or what
 * its {@link EncryptedCiResolver} returned) or the device id header. The service decides what to show: the value
 * itself, a masked form, an internal customer number looked up from it.
 *
 * <ul>
 *   <li>Called on the request thread, only when a detection or a block alert is raised for USER or DEVICE (at most once
 *       per subject and request), never for IP and never when the raw value is unknown or blank. Keep it fast: avoid
 *       remote calls.</li>
 *   <li>The result reaches the service's {@code DetectionAlertNotifier} beans only, through
 *       {@code detected(event, subjectLabel)} and {@code blockStarted(..., subjectLabel)}. aegis never stores it in
 *       evidence or Redis and never logs it. It is cleaned of control, line-break and formatting characters and cut to
 *       128 UTF-8 bytes; return {@code null} for no label.</li>
 *   <li>If it throws, the alert is sent without a label (the exception class name is logged, never its message).</li>
 *   <li>A device id is chosen by the client: do not trust it beyond display.</li>
 * </ul>
 *
 * <p>알림에 보일 대상 표시 문자열을 서비스가 정한다. 탐지·차단 알림이 날 때만 요청 스레드에서 호출되며, 결과는 서비스 알림 구현체에만
 * 전달되고 증적·Redis·로그에는 남지 않는다.
 */
@FunctionalInterface
public interface SubjectLabeler {

    /**
     * @param dimension USER or DEVICE
     * @param rawValue  the raw customer value or device id, never null or blank
     * @return display text for alerts, or {@code null} for none
     */
    String label(Dimension dimension, String rawValue);
}
