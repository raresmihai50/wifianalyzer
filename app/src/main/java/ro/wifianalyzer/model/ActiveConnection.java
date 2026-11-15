package ro.wifianalyzer.model;

public record ActiveConnection(
    String protocol,
    String srcIp,
    int srcPort,
    String dstIp,
    int dstPort,
    String state,
    long pid,
    String processName,
    String portType,
    String reverseDns,
    String geoLocation,
    double bps
) {
    public String fourTuple() {
        return "[" + srcIp + ":" + srcPort + " - " + dstIp + ":" + dstPort + "]";
    }
}