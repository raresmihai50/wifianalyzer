package ro.wifianalyzer.model;

public record EthernetHeader(
    String mode,
    String dstMac,
    String srcMac,
    String bssid,
    int etherType,
    int headerLength,
    int radiotapLength,
    boolean toDs,
    boolean fromDs
) {
    public EthernetHeader(String dstMac, String srcMac, int etherType) {
        this("Managed (Ethernet II)", dstMac, srcMac, null, etherType, 14, 0, false, false);
    }

    public boolean isMonitorMode() {
        return bssid != null;
    }

    public String etherTypeName() {
        return switch (etherType) {
            case 0x0800 -> "IPv4 (0x0800)";
            case 0x0806 -> "ARP (0x0806)";
            case 0x86DD -> "IPv6 (0x86DD)";
            case 0x0000 -> "802.11 Frame";
            default -> String.format("0x%04X", etherType);
        };
    }
}
