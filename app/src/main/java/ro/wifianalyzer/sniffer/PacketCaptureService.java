package ro.wifianalyzer.sniffer;

import org.pcap4j.core.BpfProgram;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.core.Pcaps;
import ro.wifianalyzer.model.ParsedPacket;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

public class PacketCaptureService {

    private final ManualPacketParser parser = new ManualPacketParser();
    private final AtomicLong packetCounter = new AtomicLong(0);

    private volatile boolean running = false;
    private PcapHandle activeHandle;

    public List<PcapNetworkInterface> listInterfaces() {
        try {
            List<PcapNetworkInterface> devs = Pcaps.findAllDevs();
            return devs != null ? devs : Collections.emptyList();
        } catch (PcapNativeException e) {
            return Collections.emptyList();
        }
    }

    public PcapNetworkInterface findDefaultInterface(List<PcapNetworkInterface> devs) {
        for (PcapNetworkInterface nif : devs) {
            boolean hasRoutableIp = nif.getAddresses().stream()
                    .anyMatch(a -> a.getAddress() != null
                            && !a.getAddress().isLinkLocalAddress()
                            && !a.getAddress().isLoopbackAddress());
            if (!nif.isLoopBack() && hasRoutableIp) {
                return nif;
            }
        }
        return devs.isEmpty() ? null : devs.get(0);
    }

    public void startCapture(PcapNetworkInterface nif, String bpfFilter,
                             Consumer<ParsedPacket> onPacket, Consumer<String> onError) {
        if (running || nif == null) {
            return;
        }
        running = true;
        packetCounter.set(0);

        Thread.ofVirtual().start(() -> {
            try (PcapHandle handle = nif.openLive(65536, PromiscuousMode.PROMISCUOUS, 10)) {
                activeHandle = handle;
                if (bpfFilter != null && !bpfFilter.isBlank()) {
                    handle.setFilter(bpfFilter.trim(), BpfProgram.BpfCompileMode.OPTIMIZE);
                }

                int dlt = handle.getDlt() != null ? handle.getDlt().value() : ManualPacketParser.DLT_EN10MB;
                while (running) {
                    byte[] raw = handle.getNextRawPacket();
                    if (raw == null) {
                        continue;
                    }
                    long num = packetCounter.incrementAndGet();
                    ParsedPacket parsed = parser.parsePacket(num, raw, dlt);
                    onPacket.accept(parsed);
                }
            } catch (Exception e) {
                if (running) {
                    onError.accept(e.getMessage());
                }
            } finally {
                running = false;
                activeHandle = null;
            }
        });
    }

    public void stopCapture() {
        running = false;
        PcapHandle h = activeHandle;
        if (h != null && h.isOpen()) {
            try {
                h.breakLoop();
            } catch (Exception ignored) {
            }
        }
    }

    public boolean isRunning() {
        return running;
    }
}