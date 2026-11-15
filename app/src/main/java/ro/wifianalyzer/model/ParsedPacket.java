package ro.wifianalyzer.model;

public record ParsedPacket(
    long number,
    String timestamp,
    int rawLength,
    byte[] rawData,
    EthernetHeader ethernet,
    Ipv4Header ipv4,
    TcpHeader tcp,
    String httpPayload
) {
}