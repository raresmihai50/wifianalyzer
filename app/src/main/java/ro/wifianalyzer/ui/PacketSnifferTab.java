package ro.wifianalyzer.ui;

import javafx.application.Platform;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeView;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.util.StringConverter;
import org.pcap4j.core.PcapNetworkInterface;
import ro.wifianalyzer.model.EthernetHeader;
import ro.wifianalyzer.model.Ipv4Header;
import ro.wifianalyzer.model.ParsedPacket;
import ro.wifianalyzer.model.TcpHeader;
import ro.wifianalyzer.sniffer.PacketCaptureService;

import java.util.List;

public class PacketSnifferTab {

    private static final int MAX_PACKETS = 1000;

    private final PacketCaptureService captureService = new PacketCaptureService();
    private final ObservableList<ParsedPacket> packetsData = FXCollections.observableArrayList();

    private final ComboBox<PcapNetworkInterface> interfaceCombo = new ComboBox<>();
    private final TextField filterField = new TextField("ip");
    private final Button startBtn = new Button("Start");
    private final Button stopBtn = new Button("Stop");
    private final Label statusLabel = new Label("Oprit");

    private final TreeView<String> detailsTree = new TreeView<>();
    private final TextArea hexDumpArea = new TextArea();

    public Tab buildTab() {
        Tab tab = new Tab("2. Packet Sniffer");
        tab.setClosable(false);

        setupToolbarControls();

        HBox toolbar = new HBox(10,
                new Label("Interfață:"), interfaceCombo,
                new Label("Filtru BPF:"), filterField,
                startBtn, stopBtn, buildClearButton(), statusLabel);
        toolbar.setAlignment(Pos.CENTER_LEFT);
        toolbar.setPadding(new Insets(10, 14, 10, 14));

        TableView<ParsedPacket> table = createTable();
        table.getSelectionModel().selectedItemProperty().addListener((obs, oldVal, selected) -> {
            if (selected != null) {
                showPacketDetails(selected);
            }
        });

        hexDumpArea.setEditable(false);
        hexDumpArea.setStyle("-fx-font-family: 'Consolas', monospace; -fx-font-size: 12px;");

        SplitPane bottomInspector = new SplitPane(detailsTree, hexDumpArea);
        bottomInspector.setDividerPositions(0.5);

        SplitPane mainSplit = new SplitPane(table, bottomInspector);
        mainSplit.setOrientation(Orientation.VERTICAL);
        mainSplit.setDividerPositions(0.52);

        BorderPane root = new BorderPane();
        root.setTop(toolbar);
        root.setCenter(mainSplit);

        tab.setContent(root);
        return tab;
    }

    private void setupToolbarControls() {
        List<PcapNetworkInterface> devs = captureService.listInterfaces();
        interfaceCombo.getItems().setAll(devs);
        interfaceCombo.setPrefWidth(280);
        interfaceCombo.setConverter(new StringConverter<>() {
            @Override
            public String toString(PcapNetworkInterface nif) {
                return nif == null ? "" : (nif.getDescription() != null ? nif.getDescription() : nif.getName());
            }

            @Override
            public PcapNetworkInterface fromString(String s) {
                return null;
            }
        });

        PcapNetworkInterface defaultNif = captureService.findDefaultInterface(devs);
        if (defaultNif != null) {
            interfaceCombo.getSelectionModel().select(defaultNif);
        }

        filterField.setPrefWidth(130);
        filterField.setPromptText("ex: ip, tcp port 80");

        stopBtn.setDisable(true);
        startBtn.setOnAction(e -> startCapture());
        stopBtn.setOnAction(e -> stopCapture());
    }

    private Button buildClearButton() {
        Button clearBtn = new Button("Clear");
        clearBtn.setOnAction(e -> {
            packetsData.clear();
            detailsTree.setRoot(null);
            hexDumpArea.clear();
            statusLabel.setText("Curățat");
        });
        return clearBtn;
    }

    private TableView<ParsedPacket> createTable() {
        TableView<ParsedPacket> table = new TableView<>(packetsData);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        TableColumn<ParsedPacket, Long> numCol = new TableColumn<>("#");
        numCol.setMaxWidth(65);
        numCol.setCellValueFactory(c -> new ReadOnlyObjectWrapper<>(c.getValue().number()));

        TableColumn<ParsedPacket, String> timeCol = new TableColumn<>("Timp");
        timeCol.setMaxWidth(110);
        timeCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().timestamp()));

        TableColumn<ParsedPacket, String> srcCol = new TableColumn<>("Sursă");
        srcCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(resolveSrc(c.getValue())));

        TableColumn<ParsedPacket, String> dstCol = new TableColumn<>("Destinație");
        dstCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(resolveDst(c.getValue())));

        TableColumn<ParsedPacket, String> protoCol = new TableColumn<>("Protocol");
        protoCol.setMaxWidth(95);
        protoCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(resolveProtocol(c.getValue())));

        TableColumn<ParsedPacket, Integer> lenCol = new TableColumn<>("Lungime");
        lenCol.setMaxWidth(85);
        lenCol.setCellValueFactory(c -> new ReadOnlyObjectWrapper<>(c.getValue().rawLength()));

        TableColumn<ParsedPacket, String> infoCol = new TableColumn<>("Info");
        infoCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(resolveInfo(c.getValue())));

        table.getColumns().addAll(numCol, timeCol, srcCol, dstCol, protoCol, lenCol, infoCol);
        return table;
    }

    private void startCapture() {
        PcapNetworkInterface selected = interfaceCombo.getValue();
        if (selected == null) {
            statusLabel.setText("Selectează o interfață!");
            return;
        }
        startBtn.setDisable(true);
        stopBtn.setDisable(false);
        interfaceCombo.setDisable(true);
        statusLabel.setText("Captură activă...");

        captureService.startCapture(selected, filterField.getText(),
                pkt -> Platform.runLater(() -> {
                    if (packetsData.size() >= MAX_PACKETS) {
                        packetsData.remove(0);
                    }
                    packetsData.add(pkt);
                    statusLabel.setText("Pachete: " + pkt.number());
                }),
                err -> Platform.runLater(() -> {
                    statusLabel.setText("Eroare: " + err);
                    stopCapture();
                }));
    }

    private void stopCapture() {
        captureService.stopCapture();
        startBtn.setDisable(false);
        stopBtn.setDisable(true);
        interfaceCombo.setDisable(false);
        statusLabel.setText("Oprit (" + packetsData.size() + " pachete în tabel)");
    }

    private void showPacketDetails(ParsedPacket pkt) {
        TreeItem<String> root = new TreeItem<>(
                "Pachet #" + pkt.number() + " (" + pkt.rawLength() + " bytes, " + pkt.timestamp() + ")");
        root.setExpanded(true);

        if (pkt.ethernet() != null) {
            EthernetHeader eth = pkt.ethernet();
            TreeItem<String> l2 = new TreeItem<>("Data Link (L2 - " + eth.mode() + ") | " + eth.srcMac() + " -> " + eth.dstMac());
            l2.getChildren().addAll(
                    new TreeItem<>("Mod Captură: " + eth.mode() + " (" + eth.headerLength() + " B)"),
                    new TreeItem<>("MAC Destinație: " + eth.dstMac()),
                    new TreeItem<>("MAC Sursă: " + eth.srcMac()),
                    new TreeItem<>("EtherType: " + eth.etherTypeName()));
            if (eth.isMonitorMode()) {
                l2.getChildren().addAll(
                        new TreeItem<>("BSSID (802.11): " + eth.bssid()),
                        new TreeItem<>("Radiotap Header Length: " + eth.radiotapLength() + " B"),
                        new TreeItem<>("Flags 802.11: ToDS=" + eth.toDs() + ", FromDS=" + eth.fromDs()));
            }
            l2.setExpanded(true);
            root.getChildren().add(l2);
        }

        if (pkt.ipv4() != null) {
            Ipv4Header ip = pkt.ipv4();
            TreeItem<String> l3 = new TreeItem<>("IPv4 (L3) | " + ip.srcIp() + " -> " + ip.dstIp());
            l3.getChildren().addAll(
                    new TreeItem<>(
                            "Version: " + ip.version() + " | IHL: " + ip.ihl() + " (" + ip.headerLengthBytes() + " B)"),
                    new TreeItem<>("TOS: " + ip.tos() + " | Total Length: " + ip.totalLength()),
                    new TreeItem<>("ID: " + ip.identification() + " | Flags: " + ip.flags() + " | Frag Offset: "
                            + ip.fragmentOffset()),
                    new TreeItem<>(
                            "TTL: " + ip.ttl() + " | Protocol: " + ip.protocolName() + " (" + ip.protocol() + ")"),
                    new TreeItem<>("Checksum: 0x" + String.format("%04X", ip.checksum())),
                    new TreeItem<>("Source IP: " + ip.srcIp()),
                    new TreeItem<>("Destination IP: " + ip.dstIp()));
            l3.setExpanded(true);
            root.getChildren().add(l3);
        }

        if (pkt.tcp() != null) {
            TcpHeader tcp = pkt.tcp();
            TreeItem<String> l4 = new TreeItem<>(
                    "TCP (L4) | " + tcp.srcPort() + " -> " + tcp.dstPort() + " [" + tcp.flagsText() + "]");
            l4.getChildren().addAll(
                    new TreeItem<>("Source Port: " + tcp.srcPort()),
                    new TreeItem<>("Destination Port: " + tcp.dstPort()),
                    new TreeItem<>("Sequence Number: " + tcp.sequenceNumber()),
                    new TreeItem<>("Ack Number: " + tcp.ackNumber()),
                    new TreeItem<>("Data Offset: " + tcp.dataOffset() + " (" + tcp.headerLengthBytes() + " B) | Reserved: " + tcp.reserved()),
                    new TreeItem<>("Flags: " + tcp.flagsText() + " (0x" + String.format("%02X", tcp.flags()) + ")"),
                    new TreeItem<>("Window Size: " + tcp.windowSize()),
                    new TreeItem<>("Checksum: 0x" + String.format("%04X", tcp.checksum())),
                    new TreeItem<>("Urgent Pointer: " + tcp.urgentPointer()));
            l4.setExpanded(true);
            root.getChildren().add(l4);
        }

        if (pkt.httpPayload() != null) {
            TreeItem<String> http = new TreeItem<>("HTTP Payload (ASCII)");
            http.getChildren().add(new TreeItem<>(pkt.httpPayload()));
            http.setExpanded(true);
            root.getChildren().add(http);
        }

        detailsTree.setRoot(root);
        hexDumpArea.setText(formatHexAscii(pkt.rawData()));
    }

    private String formatHexAscii(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i += 16) {
            sb.append(String.format("%04X  ", i));
            StringBuilder ascii = new StringBuilder();
            for (int j = 0; j < 16; j++) {
                if (i + j < data.length) {
                    int b = data[i + j] & 0xFF;
                    sb.append(String.format("%02X ", b));
                    ascii.append(b >= 32 && b < 127 ? (char) b : '.');
                } else {
                    sb.append("   ");
                }
                if (j == 7)
                    sb.append(" ");
            }
            sb.append(" |").append(ascii).append("|\n");
        }
        return sb.toString();
    }

    private String resolveSrc(ParsedPacket pkt) {
        if (pkt.ipv4() != null)
            return pkt.ipv4().srcIp();
        return pkt.ethernet() != null ? pkt.ethernet().srcMac() : "-";
    }

    private String resolveDst(ParsedPacket pkt) {
        if (pkt.ipv4() != null)
            return pkt.ipv4().dstIp();
        return pkt.ethernet() != null ? pkt.ethernet().dstMac() : "-";
    }

    private String resolveProtocol(ParsedPacket pkt) {
        if (pkt.httpPayload() != null)
            return "HTTP";
        if (pkt.tcp() != null)
            return "TCP";
        if (pkt.ipv4() != null)
            return pkt.ipv4().protocolName();
        return pkt.ethernet() != null ? pkt.ethernet().etherTypeName() : "RAW";
    }

    private String resolveInfo(ParsedPacket pkt) {
        if (pkt.tcp() != null) {
            TcpHeader t = pkt.tcp();
            return t.srcPort() + " -> " + t.dstPort() + " [" + t.flagsText() + "] Seq=" + t.sequenceNumber();
        }
        return pkt.ipv4() != null ? "TTL=" + pkt.ipv4().ttl() : "";
    }

    public void shutdown() {
        captureService.stopCapture();
    }
}