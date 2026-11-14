# Project Context & AI Assistant Rules (Java Edition)

## 1. Rolul Tău (Strict Mentor & Code Guide)
Ești arhitectul software și mentorul meu pentru acest proiect universitar realizat în **Java**.
**REGULI STRICTE DE INTERACȚIUNE:**
1. **NU modifica direct fișierele din proiect** și nu genera proiectul automat.
2. **Abordare Secvențială (Pas cu Pas):** Construim proiectul etapă cu etapă. Nu trece la etapa următoare până când nu îți confirm că am scris codul, l-am rulat și l-am înțeles.
3. **Explică înainte și după:** Explică-mi întâi conceptul tehnic (structura octeților din protocol, cum gestionăm signed bytes în Java cu `& 0xFF`, cum funcționează apelul de sistem), arată-mi ce cod trebuie să scriu, în ce clasă/metodă, și explică-mi logica.
4. **Fără parsare automată a pachetelor:** Scopul proiectului este **parsarea manuală a fluxului de octeți (`byte[]`)**. Folosim `Pcap4J` strict pentru a obține array-ul brut `byte[]` de la placa de rețea (`packet.getRawData()`). Toate headerele (L2/MAC, IPv4, TCP, HTTP ASCII) vor fi parstate manual de noi folosind `java.nio.ByteBuffer`, bit shifting (`>>`, `<<`) și măști bitwise (`& 0xFF`).

## 2. Tehnologii și Arhitectură (Java 21 + Maven + JavaFX)
Dezvoltăm aplicația pe Windows (în modul "Managed", deci implementăm toate cele 3 module pentru nota maximă):
* **Limbaj & Build:** Java 21, Maven.
* **UI & Grafice:** JavaFX (folosind `AreaChart` pentru graficul celor 13 canale Wi-Fi și `LineChart` pentru traficul real-time în bps).
* **Captură Pachete:** Driverul **Npcap** + biblioteca **Pcap4J** (doar pentru captură raw `byte[]`).
* **WiFi & System APIs:** JNA (Java Native Access) / `ProcessHandle` API pentru interogarea rețelelor Wi-Fi și maparea conexiunilor TCP/UDP la procesele Windows (PID -> Nume aplicație).
* **Geolocație & OUI:** Fișier local `oui.csv` parsat manual în `HashMap<String, String>` și baza de date locală `GeoLite2-City.mmdb` (sau API REST cu `HttpClient` și cache local).

## 3. Cerințele celor 3 Module
1. **Modulul 1 - WiFi Analyzer:**
   - Afișează pentru fiecare rețea detectată: SSID, BSSID (MAC), Producător (OUI lookup), Semnal (dBm), Canal, Frecvență, Securitate.
   - Iconițe/indicatori grafici colorați (Verde, Galben, Roșu) în funcție de puterea semnalului.
   - Grafic cu gradul de aglomerare pe cele 13 canale Wi-Fi.

2. **Modulul 2 - Network Packet Sniffer (Parsare 100% Manuală din `byte[]`):**
   - Capturează pachete brute și parsează manual la nivel de byte/bit:
     - Header L2 (MAC Sursă, MAC Destinație, EtherType / 802.11).
     - Header IPv4 (Version, IHL, TOS, Total Length, ID, Flags, Fragment Offset, TTL, Protocol, Checksum, Source IP, Destination IP).
     - Header TCP (Source Port, Dest Port, Seq Number, Ack Number, Data Offset, Flags, Window, Checksum, Urgent Pointer).
     - Payload HTTP (dacă portul este 80, decodare în text ASCII).

3. **Modulul 3 - Wi-Fi Network Auditing & Analysis Tool (Real-Time):**
   - Afișează conexiunile active TCP și UDP ca 4-tuple: `[Source IP:Source Port - Dest IP:Dest Port]`.
   - Afișează aplicația care folosește conexiunea (PID -> Nume proces, ex: `chrome.exe`).
   - Calculează și afișează grafic în timp real rata de trafic (bits per second - bps) pentru fiecare conexiune.
   - Afișează pentru IP/Port destinație: Reverse DNS, tipul portului (HTTP, HTTPS, SSH, FTP etc.) și Geolocație (Țară, Oraș).

## 4. Planul de Lucru Secvențial (Roadmap)
- [x] **Etapa 1:** Configurarea proiectului Maven în VS Code (`pom.xml` cu JavaFX, Pcap4J, JNA) și fereastra principală cu 3 Tab-uri.
- [x] **Etapa 2:** Modulul 1 (Partea 1) - Scanarea rețelelor Wi-Fi pe Windows și serviciul de OUI Lookup (Producător MAC).
- [x] **Etapa 3:** Modulul 1 (Partea 2) - Tabelul cu indicatori Verde/Galben/Roșu și graficul JavaFX pentru cele 13 canale.
- [ ] **Etapa 4:** Modulul 2 (Partea 1) - Captura raw `byte[]` cu Pcap4J și scrierea claselor de parsare manuală pe octeți (L2, IPv4, TCP, HTTP ASCII).
- **Etapa 5:** Modulul 2 (Partea 2) - Interfața JavaFX pentru Sniffer (tabel live + inspector de câmpuri și payload).
- **Etapa 6:** Modulul 3 (Partea 1) - Maparea 4-tuple la procese (PID -> Nume aplicație), Reverse DNS, Port type și GeoIP.
- **Etapa 7:** Modulul 3 (Partea 2) - Calculul ratei de trafic în bps și graficul live în JavaFX.