package ro.wifianalyzer.ui;

import javafx.application.Platform;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.SortedList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.chart.AreaChart;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.util.StringConverter;
import ro.wifianalyzer.model.WifiNetwork;
import ro.wifianalyzer.wifi.WifiScannerService;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class WifiAnalyzerTab {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final String BAND_24 = "2.4 GHz (Canale 1 - 13)";
    private static final String BAND_5 = "5 GHz (Canale 36 - 165)";

    private final WifiScannerService scannerService = new WifiScannerService();
    private final ObservableList<WifiNetwork> networksData = FXCollections.observableArrayList();
    private final Label statusLabel = new Label("Scanare inițială...");
    private final Label bestChannelLabel = new Label("Recomandat: -");
    private final CheckBox autoRefreshCheck = new CheckBox("Auto-refresh (2s)");
    private final ComboBox<String> bandSelector = new ComboBox<>();

    private TableView<WifiNetwork> table;
    private NumberAxis xAxis;
    private AreaChart<Number, Number> channelChart;
    private ScheduledExecutorService scheduler;
    private List<WifiNetwork> lastScanned = Collections.emptyList();

    public Tab buildTab() {
        Tab tab = new Tab("1. WiFi Analyzer");
        tab.setClosable(false);

        Button scanButton = new Button("Scan Now");
        scanButton.setOnAction(e -> triggerScan());

        autoRefreshCheck.setSelected(true);
        bestChannelLabel.setStyle("-fx-text-fill: #38bdf8; -fx-font-weight: bold;");

        bandSelector.getItems().addAll(BAND_24, BAND_5);
        bandSelector.setValue(BAND_24);
        bandSelector.setOnAction(e -> updateChart(lastScanned));

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox toolbar = new HBox(12,
                scanButton, autoRefreshCheck,
                new Label("Grafic Bandă:"), bandSelector,
                statusLabel, spacer, bestChannelLabel);
        toolbar.setAlignment(Pos.CENTER_LEFT);
        toolbar.setPadding(new Insets(10, 14, 10, 14));

        table = createTable();
        channelChart = createChannelChart();

        SplitPane splitPane = new SplitPane(table, channelChart);
        splitPane.setOrientation(Orientation.VERTICAL);
        splitPane.setDividerPositions(0.45);

        BorderPane root = new BorderPane();
        root.setTop(toolbar);
        root.setCenter(splitPane);

        tab.setContent(root);
        startAutoRefresh();

        return tab;
    }

    private TableView<WifiNetwork> createTable() {
        SortedList<WifiNetwork> sortedData = new SortedList<>(networksData);
        TableView<WifiNetwork> tv = new TableView<>(sortedData);
        sortedData.comparatorProperty().bind(tv.comparatorProperty());
        tv.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        TableColumn<WifiNetwork, String> ssidCol = new TableColumn<>("SSID");
        ssidCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().ssid()));

        TableColumn<WifiNetwork, String> bssidCol = new TableColumn<>("BSSID (MAC)");
        bssidCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().bssid()));

        TableColumn<WifiNetwork, String> vendorCol = new TableColumn<>("Producător");
        vendorCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().vendor()));

        TableColumn<WifiNetwork, Integer> signalCol = new TableColumn<>("Semnal (dBm)");
        signalCol.setCellValueFactory(c -> new ReadOnlyObjectWrapper<>(c.getValue().signalDbm()));
        signalCol.setSortType(TableColumn.SortType.DESCENDING);
        signalCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(Integer dbm, boolean empty) {
                super.updateItem(dbm, empty);
                if (empty || dbm == null) {
                    setText(null);
                    setGraphic(null);
                    return;
                }
                Circle indicator = new Circle(6);
                if (dbm >= -60) {
                    indicator.setFill(Color.web("#22c55e"));
                } else if (dbm >= -75) {
                    indicator.setFill(Color.web("#eab308"));
                } else {
                    indicator.setFill(Color.web("#ef4444"));
                }
                int pct = getTableRow() != null && getTableRow().getItem() != null
                        ? getTableRow().getItem().signalPercent()
                        : Math.max(0, Math.min(100, (dbm + 100) * 2));
                setText(dbm + " dBm (" + pct + "%)");
                setGraphic(indicator);
            }
        });

        TableColumn<WifiNetwork, Integer> channelCol = new TableColumn<>("Canal");
        channelCol.setCellValueFactory(c -> new ReadOnlyObjectWrapper<>(c.getValue().channel()));

        TableColumn<WifiNetwork, Integer> freqCol = new TableColumn<>("Frecvență (MHz)");
        freqCol.setCellValueFactory(c -> new ReadOnlyObjectWrapper<>(c.getValue().frequencyMhz()));

        TableColumn<WifiNetwork, String> secCol = new TableColumn<>("Securitate");
        secCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().security()));

        tv.getColumns().addAll(ssidCol, bssidCol, vendorCol, signalCol, channelCol, freqCol, secCol);
        tv.getSortOrder().add(signalCol);
        return tv;
    }

    private AreaChart<Number, Number> createChannelChart() {
        xAxis = new NumberAxis(0, 14, 1);
        xAxis.setLabel("Canal Wi-Fi (2.4 GHz: 1 - 13)");
        xAxis.setMinorTickVisible(false);
        xAxis.setForceZeroInRange(false);

        // plotam 0..70 (corespunzator -100..-30 dbm) ca areachart sa umple in jos
        NumberAxis yAxis = new NumberAxis(0, 70, 10);
        yAxis.setLabel("Putere Semnal (dBm)");
        yAxis.setMinorTickVisible(false);
        yAxis.setTickLabelFormatter(new StringConverter<>() {
            @Override
            public String toString(Number value) {
                return (value.intValue() - 100) + " dBm";
            }

            @Override
            public Number fromString(String s) {
                return Integer.parseInt(s.replace(" dBm", "").trim()) + 100;
            }
        });

        AreaChart<Number, Number> chart = new AreaChart<>(xAxis, yAxis);
        chart.setTitle("Grad de aglomerare pe canalele 1 - 13 (2.4 GHz)");
        chart.setCreateSymbols(false);
        chart.setAnimated(false);
        return chart;
    }

    private void startAutoRefresh() {
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "wifi-scanner-thread");
            t.setDaemon(true);
            return t;
        });
        scheduler.scheduleAtFixedRate(() -> {
            if (autoRefreshCheck.isSelected()) {
                triggerScan();
            }
        }, 0, 2, TimeUnit.SECONDS);
    }

    private void triggerScan() {
        Thread.ofVirtual().start(() -> {
            try {
                List<WifiNetwork> scanned = scannerService.scanNetworks();
                String time = LocalTime.now().format(TIME_FMT);
                int best24 = computeBest24GhzChannel(scanned);
                int best5 = computeBest5GhzChannel(scanned);

                Platform.runLater(() -> {
                    lastScanned = scanned;
                    networksData.setAll(scanned);
                    table.sort();
                    updateChart(scanned);
                    statusLabel.setText("Rețele: " + scanned.size() + " | Actualizat: " + time);
                    bestChannelLabel.setText("Recomandat 2.4G: Ch " + best24 + " | 5G: Ch " + best5);
                });
            } catch (Exception ex) {
                Platform.runLater(() -> statusLabel.setText("Eroare scanare: " + ex.getMessage()));
            }
        });
    }

    private void updateChart(List<WifiNetwork> networks) {
        boolean is5Ghz = BAND_5.equals(bandSelector.getValue());

        if (is5Ghz) {
            xAxis.setLowerBound(32);
            xAxis.setUpperBound(168);
            xAxis.setTickUnit(4);
            xAxis.setLabel("Canal Wi-Fi (5 GHz: 36 - 165)");
            channelChart.setTitle("Grad de aglomerare pe banda 5 GHz (Canalele 36 - 165)");
        } else {
            xAxis.setLowerBound(0);
            xAxis.setUpperBound(14);
            xAxis.setTickUnit(1);
            xAxis.setLabel("Canal Wi-Fi (2.4 GHz: 1 - 13)");
            channelChart.setTitle("Grad de aglomerare pe canalele 1 - 13 (2.4 GHz)");
        }

        channelChart.getData().clear();
        double halfWidth = is5Ghz ? 4.0 : 2.0;

        for (WifiNetwork net : networks) {
            int ch = net.channel();
            boolean netIs5G = ch >= 32;
            String bandTag = netIs5G ? "5G" : "2.4G";

            XYChart.Series<Number, Number> series = new XYChart.Series<>();
            series.setName(net.ssid() + " [" + bandTag + " Ch " + ch + ", " + net.signalDbm() + " dBm]");

            // desenam curba doar daca reteaua apartine benzii selectate, dar o pastram in legenda de jos
            if ((is5Ghz && netIs5G) || (!is5Ghz && ch >= 1 && ch <= 13)) {
                double height = Math.max(2, Math.min(70, net.signalDbm() + 100));
                int steps = 16;

                for (int i = 0; i <= steps; i++) {
                    double offset = -halfWidth + (2.0 * halfWidth * i) / steps;
                    double y = height * Math.cos((offset / halfWidth) * (Math.PI / 2.0));
                    series.getData().add(new XYChart.Data<>(ch + offset, Math.max(0, y)));
                }
            }

            channelChart.getData().add(series);
        }
    }

    private int computeBest24GhzChannel(List<WifiNetwork> networks) {
        int[] candidates = {1, 6, 11};
        int bestChannel = 1;
        double lowestInterference = Double.MAX_VALUE;

        for (int candidate : candidates) {
            double interference = 0;
            for (WifiNetwork net : networks) {
                int ch = net.channel();
                if (ch >= 1 && ch <= 13) {
                    int dist = Math.abs(ch - candidate);
                    if (dist <= 2) {
                        double weight = (3 - dist) / 3.0;
                        interference += weight * (net.signalDbm() + 100);
                    }
                }
            }
            if (interference < lowestInterference) {
                lowestInterference = interference;
                bestChannel = candidate;
            }
        }
        return bestChannel;
    }

    private int computeBest5GhzChannel(List<WifiNetwork> networks) {
        int[] candidates = {36, 40, 44, 48, 52, 56, 60, 64, 100, 149};
        int bestChannel = 36;
        double lowestInterference = Double.MAX_VALUE;

        for (int candidate : candidates) {
            double interference = 0;
            for (WifiNetwork net : networks) {
                int ch = net.channel();
                if (ch >= 32 && Math.abs(ch - candidate) <= 4) {
                    interference += (net.signalDbm() + 100);
                }
            }
            if (interference < lowestInterference) {
                lowestInterference = interference;
                bestChannel = candidate;
            }
        }
        return bestChannel;
    }

    public void shutdown() {
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }
}
