# WiFi Analyzer, Packet Sniffer & Network Audit Tool (Java 21 + JavaFX)

Aplicație desktop realizată în **Java 21** și **JavaFX** pentru analiza rețelelor Wi-Fi, captura și parsarea manuală la nivel de octet/bit a pachetelor de rețea și auditarea în timp real a conexiunilor active TCP/UDP.

---

## Funcționalități (Cele 3 Module)

### 1. Modulul 1 — WiFi Analyzer
* Scanează rețelele wireless disponibile și afișează pentru fiecare Access Point (BSSID):
  * **SSID** și **BSSID (MAC Address)**
  * **Producătorul hardware (OUI Lookup)** — determinat manual din primii 3 octeți ai adresei MAC folosind baza de date locală IEEE `oui.csv` încărcată în `HashMap<String, String>` (inclusiv detecția adreselor MAC administrate local/virtual prin bitul `0x02`)
  * **Puterea semnalului** în **dBm** și **procent (`%`)**, însoțită de indicatori grafici colorați (**Verde** `>= -60 dBm`, **Galben** `-75..-61 dBm`, **Roșu** `< -75 dBm`)
  * **Canalul** și **Frecvența (MHz)** (atât banda **2.4 GHz**, cât și **5 GHz**)
  * **Securitatea / Criptarea** (ex. `WPA2-Personal / CCMP`, `WPA3`)
* **Grafic de aglomerare (`AreaChart`):**
  * Curbe suprapuse pe canalele **1–13 (2.4 GHz)** și **36–165 (5 GHz)** cu comutator de bandă în timp real
  * Calcul automat al celui mai liber canal recomandat (`2.4 GHz` și `5 GHz`)

### 2. Modulul 2 — Network Packet Sniffer (Parsare 100% Manuală din `byte[]`)
* Folosește **Npcap** + **Pcap4J** strict pentru obținerea fluxului brut de octeți (`handle.getNextRawPacket()`), toată decodarea protocoalelor fiind implementată manual cu `ByteBuffer`, deplasări pe biți (`>>`, `<<`) și măști bitwise (`& 0xFF`, `& 0xFFFF`, `& 0xFFFFFFFFL`):
  * **Nivelul 2 (Data Link):**
    * **Managed Mode (`DLT_EN10MB`):** Destination MAC, Source MAC, EtherType (`0x0800` IPv4, `0x0806` ARP, `0x86DD` IPv6)
    * **Monitor Mode (`DLT_IEEE802_11_RADIO` / `DLT_IEEE802_11`):** citirea lungimii headerului **Radiotap** (octeții 2–3 Little-Endian), parsarea **IEEE 802.11 Header** (Frame Control, biții `ToDS` / `FromDS`, extragerea Source/Destination MAC și BSSID din `Address 1..4`, QoS offset) și decodarea **LLC/SNAP**
  * **Nivelul 3 (IPv4 Header):** Version, IHL, TOS, Total Length, Identification, Flags, Fragment Offset, TTL, Protocol, Header Checksum, Source IP, Destination IP
  * **Nivelul 4 (TCP Header):** Source Port, Destination Port, Sequence Number, Acknowledgment Number, Data Offset, Reserved, Flags (`URG`, `ACK`, `PSH`, `RST`, `SYN`, `FIN`), Window Size, Checksum, Urgent Pointer
  * **Nivelul 7 (HTTP Payload):** Extragerea și decodarea în text **ASCII** a payload-ului pentru pachetele HTTP (port `80`)
* **Interfață tip Wireshark:** Tabel live cu filtrare BPF (`ip`, `tcp port 80` etc.), inspector ierarhic (`TreeView`) și vizualizator **Hex + ASCII Dump**.

### 3. Modulul 3 — Real-Time Network Auditing & Analysis Tool
* Monitorizează în timp real conexiunile active **TCP** și **UDP** (inclusiv fluxurile **QUIC / HTTP3** pe portul `443` în IPv4 și IPv6):
  * **4-Tuple:** `[Source IP:Source Port - Destination IP:Destination Port]`
  * **Mapare Socket -> PID -> Aplicație:** Identifică procesul proprietar (ex. `brave.exe`, `chrome.exe`, `Spotify.exe`, `Code.exe`) folosind `ProcessHandle` API
  * **Detalii Destinație:** Tipul portului (`HTTP`, `HTTPS`, `QUIC/HTTPS`, `SSH`, `DNS`, `FTP` etc.), **Reverse DNS** asincron și **Geolocație (Țară, Oraș)** cu cache local (`ConcurrentHashMap`)
  * **Rată de trafic în timp real (`bps` / `kbps` / `Mbps`):** Calculată pe fiecare conexiune și afișată **grafic** atât prin bare de progres (`ProgressBar`) în tabel, cât și pe graficul live `LineChart` (trafic total + conexiunea selectată/top).

---

## Arhitectura Proiectului

```text
wifianalyzer/
├── start.bat                  # Script de pornire rapida (mvn javafx:run)
├── CONTEXT.md                 # Specificatia si etapele proiectului
└── app/
    ├── pom.xml                # Configuratia Maven (Java 21, JavaFX 21, Pcap4J, JNA)
    └── src/main/
        ├── java/ro/wifianalyzer/
        │   ├── App.java                       # Fereastra principala JavaFX cu cele 3 Tab-uri
        │   ├── model/                         # Structuri de date imutabile (Java 21 records)
        │   │   ├── WifiNetwork.java
        │   │   ├── EthernetHeader.java
        │   │   ├── Ipv4Header.java
        │   │   ├── TcpHeader.java
        │   │   ├── ParsedPacket.java
        │   │   └── ActiveConnection.java
        │   ├── wifi/                          # Modulul 1: Scanare Wi-Fi & OUI Lookup
        │   │   ├── WifiScannerService.java
        │   │   └── OuiLookupService.java
        │   ├── sniffer/                       # Modulul 2: Captura raw byte[] & Parsare manuala
        │   │   ├── ManualPacketParser.java
        │   │   └── PacketCaptureService.java
        │   ├── audit/                         # Modulul 3: Audit conexiuni, PID, GeoIP & Trafic bps
        │   │   ├── ConnectionMonitorService.java
        │   │   ├── TrafficMeterService.java
        │   │   └── NetworkEnrichmentService.java
        │   └── ui/                            # Interfata grafica JavaFX pentru cele 3 module
        │       ├── WifiAnalyzerTab.java
        │       ├── PacketSnifferTab.java
        │       └── NetworkAuditTab.java
        └── resources/
            ├── oui.csv                        # Baza de date IEEE OUI (40.500+ inregistrari)
            └── styles.css                     # Tema vizuala Dark
```

---

## Cerințe Preliminare (Windows)

1. **JDK 21** instalat și configurat în `PATH` / `JAVA_HOME`.
2. **Apache Maven** instalat și configurat în `PATH`.
3. **Driverul [Npcap](https://npcap.com/#download)** instalat (cu opțiunea *Install Npcap in WinPcap API-compatible Mode* bifată).
4. **Windows Location Services activat** (*Settings → Privacy & security → Location → Location services: On* și *Let desktop apps access your location: On*) — necesar pe Windows 11 pentru ca sistemul de operare să permită interogarea BSSID-urilor Wi-Fi.

---

## Cum se rulează

Din rădăcina proiectului, rulează scriptul:
```bat
.\start.bat
```
Sau direct cu Maven din directorul `app/`:
```powershell
cd app
mvn javafx:run
```
