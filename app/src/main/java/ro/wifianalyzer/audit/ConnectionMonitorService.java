package ro.wifianalyzer.audit;

import ro.wifianalyzer.audit.TrafficMeterService.FlowSnapshot;
import ro.wifianalyzer.model.ActiveConnection;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public class ConnectionMonitorService {

    private final NetworkEnrichmentService enrichment = new NetworkEnrichmentService();
    private final Map<Long, String> processNameCache = new ConcurrentHashMap<>();

    public List<ActiveConnection> getActiveConnections() throws IOException, InterruptedException {
        return getActiveConnections(Collections.emptyList());
    }

    // ruleaza netstat -ano pentru conexiunile active cu pid si le combina cu fluxurile live din pcap4j
    public List<ActiveConnection> getActiveConnections(List<FlowSnapshot> liveFlows)
            throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder("netstat", "-ano");
        pb.redirectErrorStream(true);
        Process process = pb.start();

        List<String> lines = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                lines.add(line);
            }
        }
        process.waitFor();

        return parseAndMerge(lines, liveFlows);
    }

    // combina lista de socket-uri din netstat (care au pid) cu fluxurile live din pcap4j (care au bps real)
    // pentru udp windows raporteaza *:* in netstat, asa ca potrivim dupa portul local -> pid
    private List<ActiveConnection> parseAndMerge(List<String> lines, List<FlowSnapshot> liveFlows) {
        List<ActiveConnection> results = new ArrayList<>();
        Map<Integer, Long> udpPortToPid = new HashMap<>();
        Map<Integer, Long> tcpPortToPid = new HashMap<>();

        Map<String, FlowSnapshot> flowByKey = new HashMap<>();
        Map<String, FlowSnapshot> flowByPorts = new HashMap<>();
        for (FlowSnapshot f : liveFlows) {
            flowByKey.put(f.key(), f);
            flowByPorts.put(f.protocol() + ":" + f.localPort() + ":" + f.remotePort(), f);
        }

        Set<String> matchedFlowKeys = new HashSet<>();

        for (String raw : lines) {
            String line = raw.trim();
            if (!line.startsWith("TCP") && !line.startsWith("UDP")) {
                continue;
            }
            String[] parts = line.split("\\s+");
            if (parts.length < 4) {
                continue;
            }

            String protocol = parts[0];
            String[] local = splitHostPort(parts[1]);
            String[] foreign = splitHostPort(parts[2]);

            String state = protocol.equals("TCP") && parts.length >= 5 ? parts[3] : "ACTIVE";
            if (state.equals("TIME_WAIT") || state.equals("LISTENING")) {
                continue;
            }
            long pid = parseLongSafe(parts[parts.length - 1]);

            String srcIp = TrafficMeterService.normalizeIp(local[0]);
            int srcPort = parseIntSafe(local[1]);
            String dstIp = TrafficMeterService.normalizeIp(foreign[0]);
            int dstPort = parseIntSafe(foreign[1]);

            if (protocol.equals("UDP")) {
                if (srcPort > 0 && pid > 0) {
                    udpPortToPid.put(srcPort, pid);
                }
            } else if (srcPort > 0 && pid > 0) {
                tcpPortToPid.put(srcPort, pid);
            }

            // pentru udp pe windows, netstat afiseaza *:* la destinatie; le reconstruim mai jos din fluxurile pcap
            if (dstIp.equals("*") || dstIp.equals("0.0.0.0") || dstIp.equals("::")) {
                continue;
            }

            String key = TrafficMeterService.canonicalKey(protocol, srcIp, srcPort, dstIp, dstPort);
            FlowSnapshot snap = flowByKey.get(key);
            if (snap == null) {
                snap = flowByPorts.get(protocol + ":" + srcPort + ":" + dstPort);
            }

            double bps = 0.0;
            if (snap != null) {
                bps = snap.bps();
                matchedFlowKeys.add(snap.key());
            }

            String procName = resolveProcessName(pid);
            String portType = enrichment.getPortType(dstPort);
            String rdns = enrichment.getReverseDns(dstIp);
            String geo = enrichment.getGeoLocation(dstIp);

            results.add(new ActiveConnection(
                    protocol, srcIp, srcPort, dstIp, dstPort,
                    state, pid, procName, portType, rdns, geo, bps
            ));
        }

        // adaugam fluxurile active udp/quic (ex: youtube 4k in brave pe udp 443) si tcp vazute pe placa de retea
        for (FlowSnapshot f : liveFlows) {
            if (matchedFlowKeys.contains(f.key()) || f.bps() <= 0.0) {
                continue;
            }
            // ignoram pachetele multicast/broadcast
            if (f.remoteIp().startsWith("224.") || f.remoteIp().startsWith("239.")
                    || f.remoteIp().endsWith(".255") || f.remoteIp().startsWith("ff02:")) {
                continue;
            }

            long pid = f.protocol().equals("UDP")
                    ? udpPortToPid.getOrDefault(f.localPort(), -1L)
                    : tcpPortToPid.getOrDefault(f.localPort(), -1L);

            String procName = pid > 0 ? resolveProcessName(pid) : "Network Flow";
            String portType = (f.protocol().equals("UDP") && f.remotePort() == 443)
                    ? "QUIC/HTTPS"
                    : enrichment.getPortType(f.remotePort());
            String rdns = enrichment.getReverseDns(f.remoteIp());
            String geo = enrichment.getGeoLocation(f.remoteIp());

            results.add(new ActiveConnection(
                    f.protocol(), f.localIp(), f.localPort(), f.remoteIp(), f.remotePort(),
                    "ACTIVE", Math.max(0, pid), procName, portType, rdns, geo, f.bps()
            ));
        }

        return results;
    }

    // mapeaza pid-ul la numele executabilului (ex: chrome.exe) folosind java processhandle api
    private String resolveProcessName(long pid) {
        if (pid <= 0) return "System Idle";
        if (pid == 4) return "System";

        return processNameCache.computeIfAbsent(pid, p ->
                ProcessHandle.of(p)
                        .flatMap(ph -> ph.info().command())
                        .map(cmd -> {
                            int idx = Math.max(cmd.lastIndexOf('\\'), cmd.lastIndexOf('/'));
                            return idx >= 0 ? cmd.substring(idx + 1) : cmd;
                        })
                        .orElse("PID " + p)
        );
    }

    private String[] splitHostPort(String addr) {
        int lastColon = addr.lastIndexOf(':');
        if (lastColon == -1) {
            return new String[]{addr, "0"};
        }
        String host = addr.substring(0, lastColon).replace("[", "").replace("]", "");
        String port = addr.substring(lastColon + 1);
        return new String[]{host, port};
    }

    private int parseIntSafe(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private long parseLongSafe(String s) {
        try {
            return Long.parseLong(s);
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
