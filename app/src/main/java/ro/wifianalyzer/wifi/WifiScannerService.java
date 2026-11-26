package ro.wifianalyzer.wifi;

import ro.wifianalyzer.model.WifiNetwork;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public class WifiScannerService {

    private final OuiLookupService ouiLookupService = new OuiLookupService();

    // ruleaza comanda windows netsh pentru a interoga retelele wi-fi vizibile si bssid-urile lor
    public List<WifiNetwork> scanNetworks() throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder("netsh", "wlan", "show", "networks", "mode=bssid");
        pb.redirectErrorStream(true);
        Process process = pb.start();

        List<String> lines = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                lines.add(line);
            }
        }
        process.waitFor();

        return parseNetshOutput(lines);
    }

    // parseaza structura ierarhica din netsh: un ssid poate avea mai multe bssid-uri (2.4 ghz si 5 ghz)
    // accepta atat cheile in engleza cat si pe cele in romana in functie de limba windows-ului
    private List<WifiNetwork> parseNetshOutput(List<String> lines) {
        List<WifiNetwork> results = new ArrayList<>();

        String currentSsid = "";
        String currentAuth = "";
        String currentEncryption = "";

        String currentBssid = null;
        int currentSignalPercent = 0;
        int currentChannel = 0;

        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty()) {
                continue;
            }

            int colonIdx = line.indexOf(':');
            if (colonIdx == -1) {
                continue;
            }

            String key = line.substring(0, colonIdx).trim();
            String value = line.substring(colonIdx + 1).trim();

            if (key.startsWith("SSID ")) {
                // Daca aveam un BSSID anterior neinchis, il salvam
                if (currentBssid != null) {
                    results.add(buildNetwork(currentSsid, currentBssid, currentSignalPercent,
                            currentChannel, currentAuth, currentEncryption));
                    currentBssid = null;
                }
                currentSsid = value.isEmpty() ? "<Hidden>" : value;
                currentAuth = "";
                currentEncryption = "";
            } else if (key.equalsIgnoreCase("Authentication") || key.equalsIgnoreCase("Autentificare")) {
                currentAuth = value;
            } else if (key.equalsIgnoreCase("Encryption") || key.equalsIgnoreCase("Criptare")) {
                currentEncryption = value;
            } else if (key.startsWith("BSSID ")) {
                if (currentBssid != null) {
                    results.add(buildNetwork(currentSsid, currentBssid, currentSignalPercent,
                            currentChannel, currentAuth, currentEncryption));
                }
                currentBssid = value.toUpperCase();
                currentSignalPercent = 0;
                currentChannel = 0;
            } else if (key.equalsIgnoreCase("Signal") || key.equalsIgnoreCase("Semnal")) {
                currentSignalPercent = parseIntSafe(value.replace("%", "").trim());
            } else if (key.equalsIgnoreCase("Channel") || key.equalsIgnoreCase("Canal")) {
                currentChannel = parseIntSafe(value);
            }
        }

        if (currentBssid != null) {
            results.add(buildNetwork(currentSsid, currentBssid, currentSignalPercent,
                    currentChannel, currentAuth, currentEncryption));
        }

        return results;
    }

    // construieste un record wifinetwork cu conversiile % -> dbm, canal -> mhz si oui lookup
    private WifiNetwork buildNetwork(String ssid, String bssid, int signalPercent,
                                     int channel, String auth, String encryption) {
        int signalDbm = (signalPercent / 2) - 100;
        int frequencyMhz = channelToFrequencyMhz(channel);
        String security = encryption.isEmpty() ? auth : auth + " / " + encryption;

        return new WifiNetwork(
                ssid,
                bssid,
                ouiLookupService.lookup(bssid),
                signalDbm,
                signalPercent,
                channel,
                frequencyMhz,
                security
        );
    }

    private int channelToFrequencyMhz(int channel) {
        if (channel >= 1 && channel <= 13) {
            return 2412 + (channel - 1) * 5;
        } else if (channel == 14) {
            return 2484;
        } else if (channel >= 32) {
            return 5000 + channel * 5;
        }
        return 0;
    }

    private int parseIntSafe(String text) {
        try {
            return Integer.parseInt(text);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    // Main temporar pentru testare rapida in consola
    public static void main(String[] args) throws Exception {
        WifiScannerService scanner = new WifiScannerService();
        List<WifiNetwork> networks = scanner.scanNetworks();
        System.out.println("Retele gasite: " + networks.size());
        for (WifiNetwork net : networks) {
            System.out.println(net);
        }
    }
}