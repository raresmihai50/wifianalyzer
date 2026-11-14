package ro.wifianalyzer.model;

public record WifiNetwork(
    String ssid,
    String bssid,
    String vendor,
    int signalDbm,
    int signalPercent,
    int channel,
    int frequencyMhz,
    String security
) {
}