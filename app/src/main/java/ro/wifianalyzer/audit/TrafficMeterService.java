package ro.wifianalyzer.audit;

import org.pcap4j.core.BpfProgram;
import org.pcap4j.core.PcapAddress;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import ro.wifianalyzer.model.EthernetHeader;
import ro.wifianalyzer.model.Ipv4Header;
import ro.wifianalyzer.sniffer.ManualPacketParser;
import ro.wifianalyzer.sniffer.PacketCaptureService;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

public class TrafficMeterService {

    public record FlowSnapshot(
            String key,
            String protocol,
            String localIp,
            int localPort,
            String remoteIp,
            int remotePort,
            double bps
    ) {
    }

    private static class FlowEntry {
        final String key;
        final String protocol;
        final String localIp;
        final int localPort;
        final String remoteIp;
        final int remotePort;
        final LongAdder bytes = new LongAdder();
        volatile double smoothedBps = 0.0;
        volatile long lastActiveMs = System.currentTimeMillis();

        FlowEntry(String key, String protocol, String localIp, int localPort, String remoteIp, int remotePort) {
            this.key = key;
            this.protocol = protocol;
            this.localIp = localIp;
            this.localPort = localPort;
            this.remoteIp = remoteIp;
            this.remotePort = remotePort;
        }
    }

    private final ManualPacketParser parser = new ManualPacketParser();
    private final Map<String, FlowEntry> flows = new ConcurrentHashMap<>();
    private final LongAdder totalBytes = new LongAdder();
    private final Set<String> localIps = ConcurrentHashMap.newKeySet();

    private volatile boolean running = false;
    private PcapHandle activeHandle;
    private long lastSampleNanos = System.nanoTime();

    // porneste captura usoara in fundal (ipv4 + ipv6) pentru a numara octetii pe fiecare conexiune
    public void start() {
        if (running) {
            return;
        }
        PacketCaptureService helper = new PacketCaptureService();
        List<PcapNetworkInterface> devs = helper.listInterfaces();
        PcapNetworkInterface nif = helper.findDefaultInterface(devs);
        if (nif == null) {
            return;
        }

        localIps.clear();
        for (PcapAddress addr : nif.getAddresses()) {
            if (addr.getAddress() != null) {
                localIps.add(normalizeIp(addr.getAddress().getHostAddress()));
            }
        }

        running = true;
        lastSampleNanos = System.nanoTime();

        Thread.ofVirtual().start(() -> {
            try (PcapHandle handle = nif.openLive(256, PromiscuousMode.PROMISCUOUS, 10)) {
                activeHandle = handle;
                handle.setFilter("ip or ip6", BpfProgram.BpfCompileMode.OPTIMIZE);

                while (running) {
                    byte[] raw = handle.getNextRawPacket();
                    if (raw == null) {
                        continue;
                    }

                    EthernetHeader eth = parser.parseEthernet(raw);
                    if (eth == null) {
                        continue;
                    }

                    if (eth.etherType() == 0x0800) {
                        // ramura ipv4: lungimea headerului variaza (ihl * 4), de obicei 20 octeti
                        Ipv4Header ip = parser.parseIpv4(raw, ManualPacketParser.ETHERNET_HEADER_LEN);
                        if (ip == null) {
                            continue;
                        }
                        int packetBytes = ManualPacketParser.ETHERNET_HEADER_LEN + ip.totalLength();
                        totalBytes.add(packetBytes);

                        if (ip.protocol() == 6 || ip.protocol() == 17) {
                            String proto = ip.protocol() == 6 ? "TCP" : "UDP";
                            int l4Offset = ManualPacketParser.ETHERNET_HEADER_LEN + ip.headerLengthBytes();
                            recordL4Packet(raw, l4Offset, proto, ip.srcIp(), ip.dstIp(), packetBytes);
                        }
                    } else if (eth.etherType() == 0x86DD && raw.length >= 58) {
                        // ramura ipv6: headerul are mereu fix 40 octeti (offset 14..53), deci l4 incepe la 54
                        // necesar pe windows deoarece youtube/google folosesc ipv6 + quic/udp pe port 443
                        ByteBuffer buf = ByteBuffer.wrap(raw);
                        int payloadLen = buf.getShort(14 + 4) & 0xFFFF;
                        int nextHeader = buf.get(14 + 6) & 0xFF;
                        int packetBytes = ManualPacketParser.ETHERNET_HEADER_LEN + 40 + payloadLen;
                        totalBytes.add(packetBytes);

                        if (nextHeader == 6 || nextHeader == 17) {
                            String proto = nextHeader == 6 ? "TCP" : "UDP";
                            String srcIp = InetAddress.getByAddress(Arrays.copyOfRange(raw, 14 + 8, 14 + 24)).getHostAddress();
                            String dstIp = InetAddress.getByAddress(Arrays.copyOfRange(raw, 14 + 24, 14 + 40)).getHostAddress();
                            recordL4Packet(raw, 54, proto, srcIp, dstIp, packetBytes);
                        }
                    }
                }
            } catch (Exception ignored) {
            } finally {
                running = false;
                activeHandle = null;
            }
        });
    }

    // extrage porturile sursa/destinatie (primii 4 octeti ai headerului l4) si aduna octetii in flowentry
    private void recordL4Packet(byte[] raw, int l4Offset, String proto, String srcIp, String dstIp, int packetBytes) {
        if (raw.length < l4Offset + 4) {
            return;
        }
        ByteBuffer buf = ByteBuffer.wrap(raw);
        int srcPort = buf.getShort(l4Offset) & 0xFFFF;
        int dstPort = buf.getShort(l4Offset + 2) & 0xFFFF;

        String normSrc = normalizeIp(srcIp);
        String normDst = normalizeIp(dstIp);

        boolean srcIsLocal = localIps.contains(normSrc) || normSrc.startsWith("192.168.") || normSrc.startsWith("10.");
        String localIp = srcIsLocal ? normSrc : normDst;
        int localPort = srcIsLocal ? srcPort : dstPort;
        String remoteIp = srcIsLocal ? normDst : normSrc;
        int remotePort = srcIsLocal ? dstPort : srcPort;

        String key = canonicalKey(proto, localIp, localPort, remoteIp, remotePort);
        FlowEntry entry = flows.computeIfAbsent(key,
                k -> new FlowEntry(k, proto, localIp, localPort, remoteIp, remotePort));
        entry.bytes.add(packetBytes);
        entry.lastActiveMs = System.currentTimeMillis();
    }

    // calculeaza rata in bps (octeti * 8 / secunde) de la ultima citire si reseteaza contoarele
    public List<FlowSnapshot> snapshotAndResetBps(double[] outTotalBps) {
        long nowNanos = System.nanoTime();
        double elapsedSec = Math.max(0.1, (nowNanos - lastSampleNanos) / 1_000_000_000.0);
        lastSampleNanos = nowNanos;

        outTotalBps[0] = (totalBytes.sumThenReset() * 8.0) / elapsedSec;

        long nowMs = System.currentTimeMillis();
        List<FlowSnapshot> result = new ArrayList<>();
        Set<String> expired = new HashSet<>();

        flows.forEach((key, entry) -> {
            long b = entry.bytes.sumThenReset();
            double instantBps = (b * 8.0) / elapsedSec;

            // medie mobila exponentiala ca sa nu dispara instant intre burst-urile video 4k
            if (instantBps > 0) {
                entry.smoothedBps = entry.smoothedBps > 0
                        ? (entry.smoothedBps * 0.4 + instantBps * 0.6)
                        : instantBps;
            } else {
                entry.smoothedBps *= 0.55;
                if (entry.smoothedBps < 80.0) {
                    entry.smoothedBps = 0.0;
                }
            }

            if (nowMs - entry.lastActiveMs > 12_000 && entry.smoothedBps == 0.0) {
                expired.add(key);
            } else {
                result.add(new FlowSnapshot(
                        entry.key, entry.protocol,
                        entry.localIp, entry.localPort,
                        entry.remoteIp, entry.remotePort,
                        entry.smoothedBps
                ));
            }
        });

        expired.forEach(flows::remove);
        return result;
    }

    public static String canonicalKey(String proto, String ip1, int port1, String ip2, int port2) {
        String a = normalizeIp(ip1) + ":" + port1;
        String b = normalizeIp(ip2) + ":" + port2;
        return proto + "|" + (a.compareTo(b) <= 0 ? a + "|" + b : b + "|" + a);
    }

    public static String normalizeIp(String ip) {
        if (ip == null) {
            return "";
        }
        int scopeIdx = ip.indexOf('%');
        String clean = scopeIdx >= 0 ? ip.substring(0, scopeIdx) : ip;
        if (clean.contains(":")) {
            try {
                return InetAddress.getByName(clean).getHostAddress();
            } catch (Exception ignored) {
            }
        }
        return clean;
    }

    public void stop() {
        running = false;
        PcapHandle h = activeHandle;
        if (h != null && h.isOpen()) {
            try {
                h.breakLoop();
            } catch (Exception ignored) {
            }
        }
    }
}
