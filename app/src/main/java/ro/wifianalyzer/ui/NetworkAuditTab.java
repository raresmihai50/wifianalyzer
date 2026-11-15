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
import javafx.scene.chart.LineChart;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.XYChart;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import ro.wifianalyzer.audit.ConnectionMonitorService;
import ro.wifianalyzer.audit.TrafficMeterService;
import ro.wifianalyzer.audit.TrafficMeterService.FlowSnapshot;
import ro.wifianalyzer.model.ActiveConnection;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class NetworkAuditTab {

    private static final int MAX_CHART_POINTS = 30;

    private final ConnectionMonitorService connectionService = new ConnectionMonitorService();
    private final TrafficMeterService trafficMeter = new TrafficMeterService();
    private final ObservableList<ActiveConnection> connectionsData = FXCollections.observableArrayList();

    private final CheckBox hideLocalCheck = new CheckBox("Ascunde conexiuni locale (127.0.0.1)");
    private final CheckBox onlyActiveCheck = new CheckBox("Doar cu trafic (> 0 bps)");
    private final Label statusLabel = new Label("Inițializare...");
    private final Label totalRateLabel = new Label("Trafic total: 0 bps");

    private TableView<ActiveConnection> table;
    private final XYChart.Series<Number, Number> totalSeries = new XYChart.Series<>();
    private final XYChart.Series<Number, Number> selectedSeries = new XYChart.Series<>();
    private NumberAxis xAxis;
    private ScheduledExecutorService scheduler;
    private long tick = 0;
    private volatile String trackedFourTuple = null;

    public Tab buildTab() {
        Tab tab = new Tab("3. Network Audit");
        tab.setClosable(false);

        hideLocalCheck.setSelected(true);
        onlyActiveCheck.setSelected(false);
        totalRateLabel.setStyle("-fx-text-fill: #38bdf8; -fx-font-weight: bold;");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox toolbar = new HBox(14, hideLocalCheck, onlyActiveCheck, statusLabel, spacer, totalRateLabel);
        toolbar.setAlignment(Pos.CENTER_LEFT);
        toolbar.setPadding(new Insets(10, 14, 10, 14));

        table = createTable();
        table.getSelectionModel().selectedItemProperty().addListener((obs, oldVal, sel) -> {
            if (sel != null) {
                trackedFourTuple = sel.fourTuple();
                selectedSeries.setName("Conexiune: " + sel.processName() + " " + sel.fourTuple());
            }
        });

        LineChart<Number, Number> trafficChart = createTrafficChart();

        SplitPane splitPane = new SplitPane(table, trafficChart);
        splitPane.setOrientation(Orientation.VERTICAL);
        splitPane.setDividerPositions(0.55);

        BorderPane root = new BorderPane();
        root.setTop(toolbar);
        root.setCenter(splitPane);

        tab.setContent(root);
        startMonitoring();
        return tab;
    }

    private TableView<ActiveConnection> createTable() {
        SortedList<ActiveConnection> sorted = new SortedList<>(connectionsData);
        TableView<ActiveConnection> tv = new TableView<>(sorted);
        sorted.comparatorProperty().bind(tv.comparatorProperty());
        tv.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        TableColumn<ActiveConnection, String> protoCol = new TableColumn<>("Proto");
        protoCol.setMaxWidth(65);
        protoCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().protocol()));

        TableColumn<ActiveConnection, String> tupleCol = new TableColumn<>("4-Tuple [SrcIP:SrcPort - DstIP:DstPort]");
        tupleCol.setMinWidth(260);
        tupleCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().fourTuple()));

        TableColumn<ActiveConnection, String> procCol = new TableColumn<>("Aplicație");
        procCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(
                c.getValue().processName() + " (" + c.getValue().pid() + ")"));

        TableColumn<ActiveConnection, String> portCol = new TableColumn<>("Tip Port");
        portCol.setMaxWidth(105);
        portCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().portType()));

        TableColumn<ActiveConnection, String> rdnsCol = new TableColumn<>("Reverse DNS");
        rdnsCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().reverseDns()));

        TableColumn<ActiveConnection, String> geoCol = new TableColumn<>("Geolocație");
        geoCol.setCellValueFactory(c -> new ReadOnlyStringWrapper(c.getValue().geoLocation()));

        TableColumn<ActiveConnection, Double> bpsCol = new TableColumn<>("Rată Trafic (Grafic + bps)");
        bpsCol.setMinWidth(180);
        bpsCol.setSortType(TableColumn.SortType.DESCENDING);
        bpsCol.setCellValueFactory(c -> new ReadOnlyObjectWrapper<>(c.getValue().bps()));
        bpsCol.setCellFactory(col -> new TableCell<>() {
            private final ProgressBar bar = new ProgressBar(0);
            private final Label text = new Label();
            private final HBox box = new HBox(8, bar, text);

            {
                bar.setPrefWidth(75);
                bar.setPrefHeight(12);
                box.setAlignment(Pos.CENTER_LEFT);
            }

            @Override
            protected void updateItem(Double bps, boolean empty) {
                super.updateItem(bps, empty);
                if (empty || bps == null) {
                    setGraphic(null);
                    setText(null);
                    return;
                }
                // scalare logaritmica pe bara grafica (0 .. 100 mbps)
                double ratio = bps <= 0 ? 0.0 : Math.min(1.0, Math.log10(bps + 1) / 8.0);
                bar.setProgress(ratio);
                text.setText(formatBps(bps));
                if (bps > 0) {
                    text.setStyle("-fx-text-fill: #22c55e; -fx-font-weight: bold;");
                } else {
                    text.setStyle("-fx-text-fill: #94a3b8;");
                }
                setGraphic(box);
            }
        });

        tv.getColumns().addAll(protoCol, tupleCol, procCol, portCol, rdnsCol, geoCol, bpsCol);
        tv.getSortOrder().add(bpsCol);
        return tv;
    }

    private LineChart<Number, Number> createTrafficChart() {
        xAxis = new NumberAxis(0, MAX_CHART_POINTS, 5);
        xAxis.setLabel("Timp (secunde)");
        xAxis.setForceZeroInRange(false);
        xAxis.setMinorTickVisible(false);

        NumberAxis yAxis = new NumberAxis();
        yAxis.setLabel("Trafic (kbps)");
        yAxis.setAutoRanging(true);

        LineChart<Number, Number> chart = new LineChart<>(xAxis, yAxis);
        chart.setTitle("Rată de trafic în timp real (kbps)");
        chart.setCreateSymbols(false);
        chart.setAnimated(false);

        totalSeries.setName("Trafic Total Interfață (kbps)");
        selectedSeries.setName("Top / Conexiune Selectată (kbps)");
        chart.getData().addAll(totalSeries, selectedSeries);
        return chart;
    }

    private void startMonitoring() {
        trafficMeter.start();
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "network-audit-thread");
            t.setDaemon(true);
            return t;
        });
        scheduler.scheduleAtFixedRate(this::refreshOnce, 1, 1, TimeUnit.SECONDS);
    }

    private void refreshOnce() {
        try {
            double[] totalBpsHolder = new double[1];
            List<FlowSnapshot> liveFlows = trafficMeter.snapshotAndResetBps(totalBpsHolder);
            List<ActiveConnection> merged = connectionService.getActiveConnections(liveFlows);

            boolean hideLocal = hideLocalCheck.isSelected();
            boolean onlyActive = onlyActiveCheck.isSelected();

            List<ActiveConnection> filtered = new ArrayList<>();
            for (ActiveConnection c : merged) {
                if (hideLocal && (c.dstIp().equals("127.0.0.1") || c.dstIp().equals("::1"))) {
                    continue;
                }
                if (onlyActive && c.bps() <= 0.0) {
                    continue;
                }
                filtered.add(c);
            }

            // sortam descrescator dupa rata de trafic ca fluxurile active sa fie mereu primele
            filtered.sort(Comparator.comparingDouble(ActiveConnection::bps).reversed());

            double trackedBps = 0.0;
            String trackedLabel = null;
            if (trackedFourTuple != null) {
                for (ActiveConnection c : filtered) {
                    if (c.fourTuple().equals(trackedFourTuple)) {
                        trackedBps = c.bps();
                        trackedLabel = "Conexiune: " + c.processName() + " " + c.fourTuple();
                        break;
                    }
                }
            }
            if (trackedLabel == null && !filtered.isEmpty() && filtered.get(0).bps() > 0) {
                ActiveConnection top = filtered.get(0);
                trackedBps = top.bps();
                trackedLabel = "Top Conexiune: " + top.processName() + " (" + top.portType() + ")";
            }

            double totalBps = totalBpsHolder[0];
            double finalTrackedBps = trackedBps;
            String finalTrackedLabel = trackedLabel;

            Platform.runLater(() -> {
                connectionsData.setAll(filtered);
                table.sort();
                statusLabel.setText("Conexiuni afișate: " + filtered.size());
                totalRateLabel.setText("Trafic total: " + formatBps(totalBps));

                if (finalTrackedLabel != null) {
                    selectedSeries.setName(finalTrackedLabel);
                }

                tick++;
                totalSeries.getData().add(new XYChart.Data<>(tick, totalBps / 1000.0));
                selectedSeries.getData().add(new XYChart.Data<>(tick, finalTrackedBps / 1000.0));

                if (totalSeries.getData().size() > MAX_CHART_POINTS) {
                    totalSeries.getData().remove(0);
                }
                if (selectedSeries.getData().size() > MAX_CHART_POINTS) {
                    selectedSeries.getData().remove(0);
                }
                if (tick > MAX_CHART_POINTS) {
                    xAxis.setLowerBound(tick - MAX_CHART_POINTS);
                    xAxis.setUpperBound(tick);
                }
            });
        } catch (Exception ex) {
            Platform.runLater(() -> statusLabel.setText("Eroare audit: " + ex.getMessage()));
        }
    }

    private String formatBps(double bps) {
        if (bps >= 1_000_000) return String.format("%.2f Mbps", bps / 1_000_000.0);
        if (bps >= 1_000) return String.format("%.1f kbps", bps / 1_000.0);
        return String.format("%.0f bps", bps);
    }

    public void shutdown() {
        trafficMeter.stop();
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }
}
