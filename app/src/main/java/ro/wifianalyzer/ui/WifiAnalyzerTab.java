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
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class WifiAnalyzerTab {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    private final WifiScannerService scannerService = new WifiScannerService();
    private final ObservableList<WifiNetwork> networksData = FXCollections.observableArrayList();
    private final Label statusLabel = new Label("Scanare inițială...");
    private final Label bestChannelLabel = new Label("Canal recomandat 2.4 GHz: -");
    private final CheckBox autoRefreshCheck = new CheckBox("Auto-refresh (2s)");

    private TableView<WifiNetwork> table;
    private AreaChart<Number, Number> channelChart;
    private ScheduledExecutorService scheduler;

    public Tab buildTab() {
        Tab tab = new Tab("1. WiFi Analyzer");
        tab.setClosable(false);

        Button scanButton = new Button("Scan Now");
        scanButton.setOnAction(e -> triggerScan());

        autoRefreshCheck.setSelected(true);
        bestChannelLabel.setStyle("-fx-text-fill: #38bdf8; -fx-font-weight: bold;");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox toolbar = new HBox(14, scanButton, autoRefreshCheck, statusLabel, spacer, bestChannelLabel);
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
                setText(dbm + " dBm");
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
        NumberAxis xAxis = new NumberAxis(0, 14, 1);
        xAxis.setLabel("Canal Wi-Fi (2.4 GHz: 1 - 13)");
        xAxis.setMinorTickVisible(false);

        // Plotăm 0..70 (corespunzător -100..-30 dBm) ca AreaChart să umple în jos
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
                int bestCh = computeBest24GhzChannel(scanned);

                Platform.runLater(() -> {
                    networksData.setAll(scanned);
                    updateChart(scanned);
                    statusLabel.setText("Rețele: " + scanned.size() + "  |  Actualizat: " + time);
                    bestChannelLabel.setText("Canal recomandat 2.4 GHz: Ch " + bestCh);
                });
            } catch (Exception ex) {
                Platform.runLater(() -> statusLabel.setText("Eroare scanare: " + ex.getMessage()));
            }
        });
    }

    private void updateChart(List<WifiNetwork> networks) {
        channelChart.getData().clear();
        for (WifiNetwork net : networks) {
            int ch = net.channel();
            if (ch < 1 || ch > 13) {
                continue;
            }

            XYChart.Series<Number, Number> series = new XYChart.Series<>();
            series.setName(net.ssid() + " (Ch " + ch + ", " + net.signalDbm() + " dBm)");

            double height = Math.max(2, Math.min(70, net.signalDbm() + 100));
            int steps = 16;
            double halfWidth = 2.0;

            for (int i = 0; i <= steps; i++) {
                double offset = -halfWidth + (2.0 * halfWidth * i) / steps;
                double y = height * Math.cos((offset / halfWidth) * (Math.PI / 2.0));
                series.getData().add(new XYChart.Data<>(ch + offset, Math.max(0, y)));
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

    public void shutdown() {
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }
}