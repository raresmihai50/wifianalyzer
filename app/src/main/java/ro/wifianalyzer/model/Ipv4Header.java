package ro.wifianalyzer.model;

public record Ipv4Header(
    int version,
    int ihl,
    int tos,
    int totalLength,
    int identification,
    int flags,
    int fragmentOffset,
    int ttl,
    int protocol,
    int checksum,
    String srcIp,
    String dstIp
) {
    public int headerLengthBytes() {
        return ihl * 4;
    }

    public String protocolName() {
        return switch (protocol) {
            case 1 -> "ICMP";
            case 6 -> "TCP";
            case 17 -> "UDP";
            default -> "Proto(" + protocol + ")";
        };
    }
}