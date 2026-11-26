package ro.wifianalyzer.audit;

import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class NetworkEnrichmentService {

    private static final Map<Integer, String> WELL_KNOWN_PORTS = Map.ofEntries(
            Map.entry(20, "FTP-Data"),
            Map.entry(21, "FTP"),
            Map.entry(22, "SSH"),
            Map.entry(23, "Telnet"),
            Map.entry(25, "SMTP"),
            Map.entry(53, "DNS"),
            Map.entry(80, "HTTP"),
            Map.entry(110, "POP3"),
            Map.entry(123, "NTP"),
            Map.entry(143, "IMAP"),
            Map.entry(443, "HTTPS"),
            Map.entry(445, "SMB"),
            Map.entry(587, "SMTP-TLS"),
            Map.entry(993, "IMAPS"),
            Map.entry(3306, "MySQL"),
            Map.entry(3389, "RDP"),
            Map.entry(5432, "PostgreSQL"),
            Map.entry(8080, "HTTP-Alt")
    );

    private final Map<String, String> dnsCache = new ConcurrentHashMap<>();
    private final Map<String, String> geoCache = new ConcurrentHashMap<>();
    private final Set<String> pendingIps = ConcurrentHashMap.newKeySet();

    private final HttpClient httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .build();

    public String getPortType(int port) {
        if (port <= 0) return "-";
        return WELL_KNOWN_PORTS.getOrDefault(port, "Port " + port);
    }

    public String getReverseDns(String ip) {
        if (isLocalOrInvalidIp(ip)) {
            return "Local";
        }
        String cached = dnsCache.get(ip);
        if (cached != null) {
            return cached;
        }
        triggerAsyncLookup(ip);
        return "...";
    }

    public String getGeoLocation(String ip) {
        if (isLocalOrInvalidIp(ip)) {
            return "Local Network";
        }
        String cached = geoCache.get(ip);
        if (cached != null) {
            return cached;
        }
        triggerAsyncLookup(ip);
        return "...";
    }

    // porneste asincron pe virtual thread interogarile de reverse dns si geoip (ip-api.com) cu cache local
    private void triggerAsyncLookup(String ip) {
        // pendingips evita sa lansam 10 cereri simultane pentru acelasi ip pana se umple cache-ul
        if (!pendingIps.add(ip)) {
            return;
        }
        Thread.ofVirtual().start(() -> {
            try {
                // reverse dns
                try {
                    String host = InetAddress.getByName(ip).getCanonicalHostName();
                    dnsCache.put(ip, host.equals(ip) ? "-" : host);
                } catch (Exception e) {
                    dnsCache.put(ip, "-");
                }

                // geoip prin ip-api.com
                try {
                    HttpRequest req = HttpRequest.newBuilder()
                            .uri(URI.create("http://ip-api.com/json/" + ip + "?fields=status,country,city"))
                            .timeout(Duration.ofSeconds(3))
                            .GET()
                            .build();
                    HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
                    if (resp.statusCode() == 200 && resp.body().contains("\"success\"")) {
                        String country = extractJsonField(resp.body(), "country");
                        String city = extractJsonField(resp.body(), "city");
                        String loc = (!country.isEmpty() && !city.isEmpty())
                                ? country + ", " + city
                                : (!country.isEmpty() ? country : "Unknown");
                        geoCache.put(ip, loc);
                    } else {
                        geoCache.put(ip, "Unknown");
                    }
                } catch (Exception e) {
                    geoCache.put(ip, "Unknown");
                }
            } finally {
                pendingIps.remove(ip);
            }
        });
    }

    private boolean isLocalOrInvalidIp(String ip) {
        if (ip == null || ip.isBlank() || ip.equals("*") || ip.equals("0.0.0.0") || ip.equals("::")) {
            return true;
        }
        try {
            InetAddress addr = InetAddress.getByName(ip);
            return addr.isAnyLocalAddress() || addr.isLoopbackAddress()
                    || addr.isLinkLocalAddress() || addr.isSiteLocalAddress()
                    || addr.isMulticastAddress();
        } catch (Exception e) {
            return true;
        }
    }

    private String extractJsonField(String json, String field) {
        Matcher m = Pattern.compile("\"" + field + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : "";
    }
}