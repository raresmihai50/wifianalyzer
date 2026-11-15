package ro.wifianalyzer;

import javafx.application.Application;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import ro.wifianalyzer.ui.NetworkAuditTab;
import ro.wifianalyzer.ui.PacketSnifferTab;
import ro.wifianalyzer.ui.WifiAnalyzerTab;

public class App extends Application {

    private WifiAnalyzerTab wifiAnalyzerTab;
    private PacketSnifferTab packetSnifferTab;
    private NetworkAuditTab networkAuditTab;

    @Override
    public void start(Stage primaryStage) {
        TabPane tabPane = new TabPane();

        // Tab wifiTab = createPlaceholderTab("1. WiFi Analyzer", "Modulul 1: Scanare
        // rețele Wi-Fi & Grafic 13 canale");
        wifiAnalyzerTab = new WifiAnalyzerTab();
        Tab wifiTab = wifiAnalyzerTab.buildTab();

        packetSnifferTab = new PacketSnifferTab();
        Tab snifferTab = packetSnifferTab.buildTab();

        networkAuditTab = new NetworkAuditTab();
        Tab auditTab = networkAuditTab.buildTab();
        tabPane.getTabs().addAll(wifiTab, snifferTab, auditTab);

        Scene scene = new Scene(tabPane, 1100, 700);
        scene.getStylesheets().add(getClass().getResource("/styles.css").toExternalForm());
        primaryStage.setTitle("WiFi Analyzer & Network Sniffer");
        primaryStage.setScene(scene);
        primaryStage.show();
    }

    private Tab createPlaceholderTab(String title, String description) {
        Tab tab = new Tab(title);
        tab.setClosable(false);

        VBox box = new VBox(10, new Label(description));
        box.setAlignment(Pos.CENTER);
        tab.setContent(box);

        return tab;
    }

    @Override
    public void stop() {
        wifiAnalyzerTab.shutdown();
        packetSnifferTab.shutdown();
        networkAuditTab.shutdown();
    }

    public static void main(String[] args) {
        launch(args);
    }
}