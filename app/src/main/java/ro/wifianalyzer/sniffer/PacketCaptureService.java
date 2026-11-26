package ro.wifianalyzer.sniffer;

import org.pcap4j.core.BpfProgram;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.core.Pcaps;
import ro.wifianalyzer.model.ParsedPacket;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

public class PacketCaptureService {

    private final ManualPacketParser parser = new ManualPacketParser();
    private final AtomicLong packetCounter = new AtomicLong(0);

    private volatile boolean running = false;
    private PcapHandle activeHandle;

    // listeaza toate interfetele de retea detectate de npcap
    public List<PcapNetworkInterface> listInterfaces() {
        try {
            List<PcapNetworkInterface> devs = Pcaps.findAllDevs();
            return devs != null ? devs : Collections.emptyList();
        } catch (PcapNativeException e) {
            return Collections.emptyList();
        }
    }

    // alege automat placa wi-fi/ethernet activa spre internet (evita adaptoarele virtuale virtualbox/wsl)
    public PcapNetworkInterface findDefaultInterface(List<PcapNetworkInterface> devs) {
        String activeIp = detectActiveOutboundIp();
        if (activeIp != null) {
            for (PcapNetworkInterface nif : devs) {
                boolean matchesActiveIp = nif.getAddresses().stream()
                        .anyMatch(a -> a.getAddress() != null
                                && activeIp.equals(a.getAddress().getHostAddress()));
                if (matchesActiveIp) {
                    return nif;
                }
            }
        }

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

    // intreaba tabela de rutare a os-ului ce ip local este folosit spre internet (fara sa trimita pachete)
    private String detectActiveOutboundIp() {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.connect(InetAddress.getByName("8.8.8.8"), 53);
            InetAddress local = socket.getLocalAddress();
            if (local != null && !local.isAnyLocalAddress() && !local.isLoopbackAddress()) {
                return local.getHostAddress();
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    // porneste captura raw byte[] pe un virtual thread; folosim pcap4j strict pentru getnextrawpacket()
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

                while (running) {
                    byte[] raw = handle.getNextRawPacket();
                    if (raw == null) {
                        continue;
                    }
                    long num = packetCounter.incrementAndGet();
                    ParsedPacket parsed = parser.parsePacket(num, raw);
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