package ro.wifianalyzer.wifi;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class OuiLookupService {

    private final Map<String, String> ouiMap = new HashMap<>();

    public OuiLookupService() {
        loadOuiDatabase();
    }

    // incarca baza de date ieee oui.csv o singura data la pornire intr-un hashmap pentru cautare o(1)
    private void loadOuiDatabase() {
        try (InputStream is = getClass().getResourceAsStream("/oui.csv")) {
            if (is == null) {
                System.err.println("Atentie: /oui.csv nu a fost gasit in resources!");
                return;
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                String line = reader.readLine(); // sare peste header
                while ((line = reader.readLine()) != null) {
                    List<String> cols = parseCsvLine(line);
                    if (cols.size() >= 3) {
                        String assignment = cols.get(1).trim().toUpperCase();
                        String orgName = cols.get(2).trim();
                        if (assignment.length() == 6 && !orgName.isEmpty()) {
                            ouiMap.putIfAbsent(assignment, orgName);
                        }
                    }
                }
            }
        } catch (IOException e) {
            System.err.println("Eroare la citirea oui.csv: " + e.getMessage());
        }
    }

    // extrage primii 3 octeti (6 hex) din mac si returneaza producatorul sau virtual/local mac
    public String lookup(String macAddress) {
        if (macAddress == null || macAddress.isBlank()) {
            return "Unknown";
        }

        String normalized = macAddress.replace(":", "")
                .replace("-", "")
                .replace(".", "")
                .trim()
                .toUpperCase();

        if (normalized.length() < 6) {
            return "Unknown";
        }

        String oui = normalized.substring(0, 6);
        String vendor = ouiMap.get(oui);
        if (vendor != null) {
            return vendor;
        }

        // Verificam bitul 1 (0x02) din primul octet -> Locally Administered MAC
        try {
            int firstByte = Integer.parseInt(normalized.substring(0, 2), 16);
            if ((firstByte & 0x02) != 0) {
                return "Virtual / Local MAC";
            }
        } catch (NumberFormatException ignored) {
        }

        return "Unknown";
    }

    // parseaza manual o linie csv tinand cont de ghilimele ca sa nu taie la virgulele din numele firmelor
    private List<String> parseCsvLine(String line) {
        List<String> fields = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean inQuotes = false;

        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == ',' && !inQuotes) {
                fields.add(current.toString());
                current.setLength(0);
            } else {
                current.append(c);
            }
        }
        fields.add(current.toString());
        return fields;
    }
}