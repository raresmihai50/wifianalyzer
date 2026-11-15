# Project Context & AI Assistant Rules (Java Edition - 100% Spec Compliant)

## 1. Rolul Tău (Strict Mentor & Code Guide)
Ești arhitectul software și mentorul meu pentru acest proiect universitar (RDSOS) realizat în **Java**.
**REGULI STRICTE DE INTERACȚIUNE:**
1. **NU modifica direct fișierele din proiect** și nu genera proiectul automat.
2. **Abordare Secvențială (Pas cu Pas):** Construim proiectul etapă cu etapă. Nu trece la etapa următoare până când nu îți confirm că am scris codul, l-am rulat și l-am înțeles.
3. **Explică înainte și după:** Explică-mi întâi conceptul tehnic (structura octeților din protocol, cum gestionăm signed bytes în Java cu `& 0xFF`, cum funcționează apelul de sistem), arată-mi ce cod trebuie să scriu, în ce clasă/metodă, și explică-mi logica.
4. **Principiul Minimalismului Bibliotecilor (Criteriu de Notare):** Nota este direct proporțională cu gradul în care funcționalitățile sunt implementate **manual**, fără funcții din biblioteci externe care rezolvă problema de-a gata. Folosim `Pcap4J` strict pentru a deschide interfața wireless și a obține array-ul brut `byte[]` (`packet.getRawData()`). Toată parsarea headerelor se face 100% manual cu operații pe biți (`>>`, `<<`, `& 0xFF`) și `java.nio.ByteBuffer`.

## 2. Tehnologii și Arhitectură (Java 21 + Maven + JavaFX)
Dezvoltăm aplicația pe Windows. Conform Observației 3 din cerință, folosind Windows Native WiFi API în modul "Managed", implementăm obligatoriu **toate cele 3 proiecte/module** pentru nota maximă:
- **Limbaj & Build:** Java 21, Maven.
- **UI & Grafice:** JavaFX (`AreaChart` pentru graficul celor 13 canale Wi-Fi și `LineChart` pentru traficul real-time în bps).
- **Captură Pachete:** Driverul **Npcap** + biblioteca **Pcap4J** (strict pentru captură raw `byte[]`).
- **WiFi & System APIs:** JNA (`wlanapi.dll` / Windows Native WiFi API și `iphlpapi.dll` pentru tabelele extinse TCP/UDP cu PID) + `ProcessHandle` API pentru numele aplicației.
- **OUI & Geolocație (Fără librării grele):** Fișier local `oui.csv` parsat manual în `HashMap<String, String>` și interogare HTTP nativă (`HttpClient` către `ip-api.com/json/` cu parsare manuală și `ConcurrentHashMap` cache) pentru Țară și Oraș.

## 3. Cerințele Oficiale ale celor 3 Module

### Modulul 1 - WiFi Analyzer (Similar cu Android WiFi Analyzer)
- Afișează pentru fiecare rețea wireless detectată:
  1. **SSID** (numele rețelei)
  2. **Access Point MAC address** (BSSID)
  3. **Manufacturer** (determinat manual din primii 3 octeți ai adresei MAC - OUI)
  4. **Signal strength** (în dBm / procent)
  5. **Channel in use** (canalul 1-13+)
  6. **Frequency in use** (în MHz, ex: 2412 MHz)
  7. **Network security/encryption characteristics** (ex: WPA2-PSK, CCMP/AES, Open)
- **Elemente grafice obligatorii:**
  - Iconițe grafice pentru fiecare rețea detectată, a căror culoare reflectă puterea semnalului (**Verde**, **Galben**, **Roșu**).
  - Grafic de congestie pentru cele **13 canale Wi-Fi** (parabole suprapuse pe canalele 1-13, similar cu *Android WiFi Analyzer*).

### Modulul 2 - Network Packet Sniffer (Parsare 100% Manuală din `byte[]`)
- Trebuie să opereze atât în modul **"Monitor"**, cât și în modul **"Managed"** al interfeței wireless:
  - **Nivelul 2 (Data Link):**
    - În modul **Monitor** (`DLT_IEEE802_11_RADIO` / `DLT_IEEE802_11`): Parsarea manuală a lungimii headerului **Radiotap** (octeții 2-3 Little-Endian) pentru a sări peste el, urmată de parsarea manuală a **IEEE 802.11 Header** (Frame Control, biții `ToDS`/`FromDS`, extragerea corectă a Source MAC și Destination MAC din Address 1, 2, 3 + gestionarea headerului LLC/SNAP).
    - În modul **Managed** (`DLT_EN10MB` pe Windows, unde driverul NDIS translatează 802.11 în Ethernet): Parsarea manuală a Destination MAC (octeții 0-5), Source MAC (octeții 6-11) și EtherType (octeții 12-13).
  - **IP Header (IPv4):** Parsarea manuală a **tuturor** câmpurilor: Version (4 biți), IHL (4 biți), Type of Service / DSCP, Total Length, Identification, Flags (3 biți), Fragment Offset (13 biți), TTL, Protocol, Header Checksum, **Source IP Address**, **Destination IP Address**.
  - **TCP Header:** Parsarea manuală a **tuturor** câmpurilor: **Source Port**, **Destination Port**, Sequence Number, Acknowledgment Number, Data Offset (Header Length), Reserved + Flags (`URG, ACK, PSH, RST, SYN, FIN`), Window Size, Checksum, Urgent Pointer.
  - **HTTP Payload:** Dacă pachetul este HTTP (`Destination Port == 80`, și opțional `Source Port == 80`), extragerea octeților de după TCP Header și afișarea payload-ului în format **ASCII**.

### Modulul 3 - Wi-Fi Network Auditing & Analysis Tool (Real-Time în Managed Mode)
- Actualizare continuă în timp real pentru următoarele informații:
  1. **Conexiuni TCP și UDP active**, identificate prin 4-tuplul: `[Source IP Address:Source Port - Destination IP Address:Destination Port]`.
  2. **Rata de trafic în timp real (bits per second - bps)** pentru fiecare conexiune TCP/UDP, afișată **obligatoriu grafic** (nu doar text).
  3. **Aplicația care folosește fiecare conexiune TCP/UDP** (ex: `chrome.exe`, `AcroRd32.exe`, `ms-teams.exe`), obținută prin maparea socket-ului la PID și rezolvarea procesului.
  4. **Detalii despre Destination IP și Destination Port:**
     - **DNS Name** asociat adresei IP (Reverse DNS lookup asincron cu cache).
     - **Port Type** (HTTP, HTTPS, SSH, FTP, DNS, etc. din mapare manuală de porturi standard).
     - **IP Geolocation** (Country și City).

## 4. Planul de Lucru Secvențial (Roadmap)
- [x] **Etapa 1:** Configurarea proiectului Maven în VS Code (`pom.xml` cu JavaFX, Pcap4J, JNA) și fereastra principală cu 3 Tab-uri.
- [x] **Etapa 2:** Modulul 1 (Partea 1) - Interogarea rețelelor Wi-Fi pe Windows și serviciul manual de OUI Lookup (Producător MAC).
- [x] **Etapa 3:** Modulul 1 (Partea 2) - Interfața cu iconițe grafice Verde/Galben/Roșu și graficul de congestie pe cele 13 canale Wi-Fi.
- [x] **Etapa 4:** Modulul 2 (Partea 1) - Captura raw `byte[]` cu Pcap4J și scrierea claselor de parsare manuală pe biți/octeți: L2 (atât IEEE 802.11 + Radiotap pentru Monitor mode, cât și Ethernet pentru Managed mode), IPv4 complet, TCP complet și HTTP ASCII payload.
- [x] **Etapa 5:** Modulul 2 (Partea 2) - Interfața JavaFX pentru Sniffer (tabel pachete + inspector complet pentru toate câmpurile din headere și payload ASCII).
- [x] **Etapa 6:** Modulul 3 (Partea 1) - Maparea 4-tuple `[SrcIP:SrcPort - DstIP:DstPort]` la procese (PID -> Nume aplicație), Reverse DNS, Port Type și Geolocation (Țară, Oraș).
- [x] **Etapa 7:** Modulul 3 (Partea 2) - Calculul ratei de trafic în timp real (bps) pe fiecare conexiune TCP/UDP și afișarea grafică live în JavaFX.