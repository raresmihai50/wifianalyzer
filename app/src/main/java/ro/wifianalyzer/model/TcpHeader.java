package ro.wifianalyzer.model;

import java.util.ArrayList;
import java.util.List;

public record TcpHeader(
    int srcPort,
    int dstPort,
    long sequenceNumber,
    long ackNumber,
    int dataOffset,
    int reserved,
    int flags,
    int windowSize,
    int checksum,
    int urgentPointer
) {
    public int headerLengthBytes() {
        return dataOffset * 4;
    }

    public String flagsText() {
        List<String> active = new ArrayList<>();
        if ((flags & 0x20) != 0) active.add("URG");
        if ((flags & 0x10) != 0) active.add("ACK");
        if ((flags & 0x08) != 0) active.add("PSH");
        if ((flags & 0x04) != 0) active.add("RST");
        if ((flags & 0x02) != 0) active.add("SYN");
        if ((flags & 0x01) != 0) active.add("FIN");
        return active.isEmpty() ? "NONE" : String.join(",", active);
    }
}
