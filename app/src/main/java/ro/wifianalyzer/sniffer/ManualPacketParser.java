package ro.wifianalyzer.sniffer;

import ro.wifianalyzer.model.EthernetHeader;
import ro.wifianalyzer.model.Ipv4Header;
import ro.wifianalyzer.model.ParsedPacket;
import ro.wifianalyzer.model.TcpHeader;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

public class ManualPacketParser {

    public static final int ETHERNET_HEADER_LEN = 14;
    public static final int DLT_EN10MB = 1;
    public static final int DLT_IEEE802_11 = 105;
    public static final int DLT_IEEE802_11_RADIO = 127;

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    public EthernetHeader parseDataLink(byte[] raw, int dlt) {
        if (dlt == DLT_IEEE802_11_RADIO) {
            return parseMonitor80211(raw, true);
        } else if (dlt == DLT_IEEE802_11) {
            return parseMonitor80211(raw, false);
        }
        return parseEthernet(raw);
    }

    public EthernetHeader parseEthernet(byte[] raw) {
        if (raw == null || raw.length < ETHERNET_HEADER_LEN) {
            return null;
        }
        String dstMac = formatMac(raw, 0);
        String srcMac = formatMac(raw, 6);

        // combinam cei 2 octeti big-endian in uint16
        int etherType = ((raw[12] & 0xFF) << 8) | (raw[13] & 0xFF);
        return new EthernetHeader(dstMac, srcMac, etherType);
    }

    public EthernetHeader parseMonitor80211(byte[] raw, boolean hasRadiotap) {
        if (raw == null || raw.length < 24) {
            return null;
        }
        int radiotapLen = 0;
        if (hasRadiotap) {
            // octetii 2-3 din radiotap contin lungimea in format little-endian
            radiotapLen = (raw[2] & 0xFF) | ((raw[3] & 0xFF) << 8);
            if (radiotapLen < 8 || raw.length < radiotapLen + 24) {
                return null;
            }
        }

        int macOffset = radiotapLen;
        int fc0 = raw[macOffset] & 0xFF;
        int fc1 = raw[macOffset + 1] & 0xFF;

        int frameType = (fc0 >> 2) & 0x03;
        int subtype = (fc0 >> 4) & 0x0F;
        boolean toDs = (fc1 & 0x01) != 0;
        boolean fromDs = (fc1 & 0x02) != 0;

        String addr1 = formatMac(raw, macOffset + 4);
        String addr2 = formatMac(raw, macOffset + 10);
        String addr3 = formatMac(raw, macOffset + 16);

        String dstMac;
        String srcMac;
        String bssid;
        int macHdrLen = 24;

        // extragerea corecta a adreselor mac in functie de bitii tods si fromds
        if (!toDs && !fromDs) {
            dstMac = addr1;
            srcMac = addr2;
            bssid = addr3;
        } else if (!toDs && fromDs) {
            dstMac = addr1;
            bssid = addr2;
            srcMac = addr3;
        } else if (toDs && !fromDs) {
            bssid = addr1;
            srcMac = addr2;
            dstMac = addr3;
        } else {
            macHdrLen = 30;
            if (raw.length < macOffset + 30) {
                return null;
            }
            bssid = addr1;
            dstMac = addr3;
            srcMac = formatMac(raw, macOffset + 24);
        }

        // daca este cadru data (type == 2) cu qos (bitul 3 din subtype), adaugam 2 octeti qos control
        if (frameType == 2 && (subtype & 0x08) != 0) {
            macHdrLen += 2;
        }

        int etherType = 0;
        int totalL2Len = radiotapLen + macHdrLen;

        // cadrele 802.11 data contin un header llc/snap de 8 octeti (aa aa 03 00 00 00 + 2 octeti ethertype)
        if (frameType == 2 && raw.length >= totalL2Len + 8) {
            int dsap = raw[totalL2Len] & 0xFF;
            int ssap = raw[totalL2Len + 1] & 0xFF;
            if (dsap == 0xAA && ssap == 0xAA) {
                etherType = ((raw[totalL2Len + 6] & 0xFF) << 8) | (raw[totalL2Len + 7] & 0xFF);
                totalL2Len += 8;
            }
        }

        return new EthernetHeader(
                "Monitor (IEEE 802.11)",
                dstMac, srcMac, bssid,
                etherType, totalL2Len, radiotapLen, toDs, fromDs
        );
    }

    public Ipv4Header parseIpv4(byte[] raw, int offset) {
        if (raw == null || raw.length < offset + 20) {
            return null;
        }
        ByteBuffer buf = ByteBuffer.wrap(raw);

        int verIhl = buf.get(offset) & 0xFF;
        int version = (verIhl >> 4) & 0x0F;
        int ihl = verIhl & 0x0F;

        if (version != 4 || ihl < 5 || raw.length < offset + ihl * 4) {
            return null;
        }

        int tos = buf.get(offset + 1) & 0xFF;
        int totalLength = buf.getShort(offset + 2) & 0xFFFF;
        int identification = buf.getShort(offset + 4) & 0xFFFF;

        int flagsAndFrag = buf.getShort(offset + 6) & 0xFFFF;
        int flags = (flagsAndFrag >> 13) & 0x07;
        int fragmentOffset = flagsAndFrag & 0x1FFF;

        int ttl = buf.get(offset + 8) & 0xFF;
        int protocol = buf.get(offset + 9) & 0xFF;
        int checksum = buf.getShort(offset + 10) & 0xFFFF;

        String srcIp = formatIpv4(raw, offset + 12);
        String dstIp = formatIpv4(raw, offset + 16);

        return new Ipv4Header(
                version, ihl, tos, totalLength, identification,
                flags, fragmentOffset, ttl, protocol, checksum, srcIp, dstIp
        );
    }

    public TcpHeader parseTcp(byte[] raw, int offset) {
        if (raw == null || raw.length < offset + 20) {
            return null;
        }
        ByteBuffer buf = ByteBuffer.wrap(raw);

        int srcPort = buf.getShort(offset) & 0xFFFF;
        int dstPort = buf.getShort(offset + 2) & 0xFFFF;

        // mascam cu 0xffffffffl ca sa evitam numere negative pentru uint32
        long seqNum = buf.getInt(offset + 4) & 0xFFFFFFFFL;
        long ackNum = buf.getInt(offset + 8) & 0xFFFFFFFFL;

        int byte12 = buf.get(offset + 12) & 0xFF;
        int dataOffset = (byte12 >> 4) & 0x0F;
        int reserved = byte12 & 0x0F;

        if (dataOffset < 5 || raw.length < offset + dataOffset * 4) {
            return null;
        }

        int flags = buf.get(offset + 13) & 0xFF;
        int windowSize = buf.getShort(offset + 14) & 0xFFFF;
        int checksum = buf.getShort(offset + 16) & 0xFFFF;
        int urgentPointer = buf.getShort(offset + 18) & 0xFFFF;

        return new TcpHeader(
                srcPort, dstPort, seqNum, ackNum,
                dataOffset, reserved, flags, windowSize, checksum, urgentPointer
        );
    }

    public String extractHttpPayload(byte[] raw, int l3Offset, Ipv4Header ipv4, TcpHeader tcp, int tcpOffset) {
        if (ipv4 == null || tcp == null) {
            return null;
        }
        if (tcp.srcPort() != 80 && tcp.dstPort() != 80) {
            return null;
        }

        int payloadOffset = tcpOffset + tcp.headerLengthBytes();
        int ipPacketEnd = Math.min(raw.length, l3Offset + ipv4.totalLength());
        int payloadLen = ipPacketEnd - payloadOffset;

        if (payloadLen <= 0) {
            return null;
        }
        return new String(raw, payloadOffset, payloadLen, StandardCharsets.US_ASCII);
    }

    public ParsedPacket parsePacket(long number, byte[] raw) {
        return parsePacket(number, raw, DLT_EN10MB);
    }

    public ParsedPacket parsePacket(long number, byte[] raw, int dlt) {
        EthernetHeader eth = parseDataLink(raw, dlt);
        Ipv4Header ipv4 = null;
        TcpHeader tcp = null;
        String httpPayload = null;

        if (eth != null && eth.etherType() == 0x0800) {
            int l3Offset = eth.headerLength();
            ipv4 = parseIpv4(raw, l3Offset);
            if (ipv4 != null && ipv4.protocol() == 6) {
                int tcpOffset = l3Offset + ipv4.headerLengthBytes();
                tcp = parseTcp(raw, tcpOffset);
                httpPayload = extractHttpPayload(raw, l3Offset, ipv4, tcp, tcpOffset);
            }
        }

        return new ParsedPacket(
                number,
                LocalTime.now().format(TIME_FMT),
                raw.length,
                raw,
                eth,
                ipv4,
                tcp,
                httpPayload
        );
    }

    private String formatMac(byte[] raw, int offset) {
        return String.format("%02X:%02X:%02X:%02X:%02X:%02X",
                raw[offset] & 0xFF, raw[offset + 1] & 0xFF, raw[offset + 2] & 0xFF,
                raw[offset + 3] & 0xFF, raw[offset + 4] & 0xFF, raw[offset + 5] & 0xFF);
    }

    private String formatIpv4(byte[] raw, int offset) {
        return (raw[offset] & 0xFF) + "."
                + (raw[offset + 1] & 0xFF) + "."
                + (raw[offset + 2] & 0xFF) + "."
                + (raw[offset + 3] & 0xFF);
    }
}
