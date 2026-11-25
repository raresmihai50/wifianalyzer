package ro.wifianalyzer.model;

public record EthernetHeader(
    String dstMac,
    String srcMac,
    int etherType
) {
    public String etherTypeName() {
        return switch (etherType) {
            case 0x0800 -> "IPv4 (0x0800)";
            case 0x0806 -> "ARP (0x0806)";
            case 0x86DD -> "IPv6 (0x86DD)";
            default -> String.format("0x%04X", etherType);
        };
    }
}
