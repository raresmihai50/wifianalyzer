# Project Context & AI Assistant Rules (Java Edition - Bare Minimum Spec)

## 1. Rolul Tău (Strict Mentor & Code Guide)
Ești arhitectul software și mentorul meu pentru acest proiect universitar (RDSOS) realizat în **Java**.
**REGULI STRICTE DE INTERACȚIUNE:**
1. **NU modifica direct fișierele din proiect** și nu genera proiectul automat fără acordul meu.
2. **Abordare Secvențială (Pas cu Pas):** Lucrăm etapă cu etapă, păstrând codul cât mai simplu (**bare minimum** pentru cerința oficială).
3. **Explică înainte și după:** Explică-mi conceptul tehnic (structura octeților din protocol, cum gestionăm signed bytes în Java cu `& 0xFF`, cum funcționează apelul de sistem) și logica codului.
4. **Principiul Minimalismului Bibliotecilor (Criteriu de Notare):** Folosim `Pcap4J` strict pentru a deschide interfața și a obține array-ul brut `byte[]` (`getNextRawPacket()`). Toată parsarea headerelor se face 100% manual cu operații pe biți (`>>`, `<<`, `& 0xFF`) și `java.nio.ByteBuffer`.

## 2. Tehnologii și Arhitectură (Java 21 + Maven + JavaFX)
Dezvoltăm aplicația pe Windows în modul "Managed", implementând obligatoriu **toate cele 3 module** (conform Observației 3 din cerință):
- **Limbaj & Build:** Java 21, Maven.
- **UI & Grafice:** JavaFX (`AreaChart` pentru cele 13 canale Wi-Fi, `ProgressBar` + `LineChart` pentru traficul real-time în bps).
- **Captură Pachete:** Driverul **Npcap** + `Pcap4J` (`pcap4j-core` strict pentru captură raw `byte[]`).
- **Wi-Fi & Conexiuni Windows:** Apeluri OS native (`netsh wlan show networks mode=bssid`, `netstat -ano`) + `ProcessHandle` API (PID -> Nume aplicație).
- **OUI & Geolocație:** Fișier local `oui.csv` parsat manual în `HashMap<String, String>`, Reverse DNS (`InetAddress`) și `HttpClient` către `ip-api.com/json/` cu cache local.

## 3. Cerințele Oficiale ale celor 3 Module (Status Actual)

### Modulul 1 - WiFi Analyzer (Windows Managed Mode)
- [x] Afișează pentru fiecare rețea detectată: **SSID**, **BSSID (MAC)**, **Manufacturer (OUI manual)**, **Signal strength**, **Channel**, **Frequency**, **Security/Encryption**.
- [x] Iconițe/indicatori grafici colorați (**Verde**, **Galben**, **Roșu**) în funcție de puterea semnalului.
- [x] Grafic de congestie pe cele **13 canale Wi-Fi** (`AreaChart`).

### Modulul 2 - Network Packet Sniffer (Parsare 100% Manuală din `byte[]`)
- [x] Operează în modul **Managed** (`DLT_EN10MB`: MAC Dst, MAC Src, EtherType) și **Monitor** (`DLT_IEEE802_11_RADIO` / `DLT_IEEE802_11`: Radiotap length Little-Endian, IEEE 802.11 Frame Control, `ToDS`/`FromDS`, MAC Src/Dst, LLC/SNAP).
- [x] **IPv4 Header:** Version, IHL, TOS, Total Length, ID, Flags, Fragment Offset, TTL, Protocol, Checksum, Source IP, Destination IP.
- [x] **TCP Header:** Source Port, Destination Port, Sequence Number, Ack Number, Data Offset, Reserved, Flags (`URG, ACK, PSH, RST, SYN, FIN`), Window Size, Checksum, Urgent Pointer.
- [x] **HTTP Payload:** Decodare în text **ASCII** pentru pachetele HTTP (port `80`).

### Modulul 3 - Wi-Fi Network Auditing & Analysis Tool (Real-Time în Managed Mode)
- [x] Actualizare continuă în timp real pentru conexiunile active **TCP** și **UDP** ca 4-tuple: `[Source IP:Source Port - Destination IP:Destination Port]`.
- [x] **Rata de trafic în timp real (bps)** pentru fiecare conexiune TCP/UDP, afișată **grafic** (`ProgressBar` în tabel + `LineChart` live).
- [x] **Aplicația** care folosește fiecare conexiune (PID -> Nume proces prin `ProcessHandle`).
- [x] Detalii destinație: **Reverse DNS**, **Port Type** (HTTP, HTTPS, SSH, FTP, DNS etc.) și **IP Geolocation** (Country, City).

## 4. Elemente în PLUS față de cerința minimă (De scos / simplificat dacă vrei bare minimum)
Acestea sunt implementate în cod, dar **nu sunt cerute explicit** în enunțul oficial și pot fi eliminate/simplificate:
- [ ] **Modulul 1 (`WifiAnalyzerTab.java`):** Selectorul de bandă **5 GHz** (`ComboBox`, `computeBest5GhzChannel`, `computeBest24GhzChannel`, eticheta "Recomandat Ch X") — cerința cere strict graficul pentru cele **13 canale** (2.4 GHz).
- [ ] **Modulul 2 (`PacketSnifferTab.java`):** Zona de **Hex + ASCII Dump** (`hexDumpArea`) de lângă `TreeView` — cerința cere doar afișarea câmpurilor din headere și payload-ul HTTP ASCII.
- [ ] **Modulul 3 (`TrafficMeterService.java` / `ConnectionMonitorService.java` / `NetworkAuditTab.java`):**
  - Parsarea **IPv6 (`0x86DD`)** și reconstrucția fluxurilor **UDP/QUIC** din Pcap4J (dacă vrei strict IPv4 + `netstat` simplu).
  - Media mobilă exponențială (`smoothedBps`) și checkbox-urile extra (`Ascunde conexiuni locale`, `Doar cu trafic > 0 bps`).
- [ ] **Infrastructură (`pom.xml` / `styles.css`):** Dependențele explicite `jna` și `jna-platform` din `pom.xml` (nu sunt apelate direct în codul nostru, Pcap4J își trage singur JNA-ul) și fișierul `styles.css` (tema dark).

## 5. Planul de Lucru (Roadmap)
- [x] **Etapa 1:** Configurarea proiectului Maven (`pom.xml` Java 21, JavaFX, Pcap4J) și fereastra principală cu 3 Tab-uri.
- [x] **Etapa 2:** Modulul 1 (Partea 1) - Scanarea Wi-Fi pe Windows (`netsh`) și OUI Lookup manual (`oui.csv`).
- [x] **Etapa 3:** Modulul 1 (Partea 2) - Indicatori Verde/Galben/Roșu și graficul pentru cele 13 canale.
- [x] **Etapa 4:** Modulul 2 (Partea 1) - Captura raw `byte[]` cu Pcap4J și parsarea manuală L2 (Managed + Monitor), IPv4, TCP, HTTP ASCII.
- [x] **Etapa 5:** Modulul 2 (Partea 2) - Interfața JavaFX pentru Sniffer (tabel + inspector de câmpuri și payload).
- [x] **Etapa 6:** Modulul 3 (Partea 1) - Maparea 4-tuple la procese (`ProcessHandle`), Reverse DNS, Port Type și GeoIP.
- [x] **Etapa 7:** Modulul 3 (Partea 2) - Calculul ratei de trafic în `bps` și afișarea grafică live în JavaFX.
