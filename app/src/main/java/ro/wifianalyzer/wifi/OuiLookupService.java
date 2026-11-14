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

    private void loadOuiDatabase() {
        try (InputStream is = getClass().getResourceAsStream("/oui.csv")) {
            if (is == null) {
                System.err.println("Atenție: /oui.csv nu a fost găsit în resources!");
                return;
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                String line = reader.readLine(); // sărim peste header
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

        // Verificăm bitul 1 (0x02) din primul octet -> Locally Administered MAC
        try {
            int firstByte = Integer.parseInt(normalized.substring(0, 2), 16);
            if ((firstByte & 0x02) != 0) {
                return "Virtual / Local MAC";
            }
        } catch (NumberFormatException ignored) {
        }

        return "Unknown";
    }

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