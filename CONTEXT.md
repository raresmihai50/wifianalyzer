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
- [x] Operează în modul **Managed** (`DLT_EN10MB`: MAC Dst, MAC Src, EtherType) pe Windows (înlocuind Monitor mode prin implementarea Modulului 3, conform Observației 3).
- [x] **IPv4 Header:** Version, IHL, TOS, Total Length, ID, Flags, Fragment Offset, TTL, Protocol, Checksum, Source IP, Destination IP.
- [x] **TCP Header:** Source Port, Destination Port, Sequence Number, Ack Number, Data Offset, Reserved, Flags (`URG, ACK, PSH, RST, SYN, FIN`), Window Size, Checksum, Urgent Pointer.
- [x] **HTTP Payload:** Decodare în text **ASCII** pentru pachetele HTTP (port `80`).

### Modulul 3 - Wi-Fi Network Auditing & Analysis Tool (Real-Time în Managed Mode)
- [x] Actualizare continuă în timp real pentru conexiunile active **TCP** și **UDP** ca 4-tuple: `[Source IP:Source Port - Destination IP:Destination Port]`.
- [x] **Rata de trafic în timp real (bps)** pentru fiecare conexiune TCP/UDP, afișată **grafic** (`ProgressBar` în tabel + `LineChart` live).
- [x] **Aplicația** care folosește fiecare conexiune (PID -> Nume proces prin `ProcessHandle`).
- [x] Detalii destinație: **Reverse DNS**, **Port Type** (HTTP, HTTPS, SSH, FTP, DNS etc.) și **IP Geolocation** (Country, City).


## 4. Planul de Lucru (Roadmap)
- [x] **Etapa 1:** Configurarea proiectului Maven (`pom.xml` Java 21, JavaFX, Pcap4J) și fereastra principală cu 3 Tab-uri.
- [x] **Etapa 2:** Modulul 1 (Partea 1) - Scanarea Wi-Fi pe Windows (`netsh`) și OUI Lookup manual (`oui.csv`).
- [x] **Etapa 3:** Modulul 1 (Partea 2) - Indicatori Verde/Galben/Roșu și graficul pentru cele 13 canale.
- [x] **Etapa 4:** Modulul 2 (Partea 1) - Captura raw `byte[]` cu Pcap4J și parsarea manuală L2 (Managed + Monitor), IPv4, TCP, HTTP ASCII.
- [x] **Etapa 5:** Modulul 2 (Partea 2) - Interfața JavaFX pentru Sniffer (tabel + inspector de câmpuri și payload).
- [x] **Etapa 6:** Modulul 3 (Partea 1) - Maparea 4-tuple la procese (`ProcessHandle`), Reverse DNS, Port Type și GeoIP.
- [x] **Etapa 7:** Modulul 3 (Partea 2) - Calculul ratei de trafic în `bps` și afișarea grafică live în JavaFX.




Cerinta aplicatie:
The project topic is: development of a WiFi Analyzer and a network packet sniffer for a wireless network interface (for either a desktop or mobile system). The following project functionalities must be implemented:
1. The WiFi Analyzer must provide a graphical interface similar to that of Android WiFi Analyzer. This means that: graphical icons must be displayed for each detected network, with their colors reflecting the signal strength (green, yellow, red); a graph must show how congested the 13 WiFi channels are, similar to the channel graph displayed in Android WiFi Analyzer. The following data must be displayed for each detected wireless network: SSID (network name), Access Point MAC address, manufacturer, signal strength, channel in use, frequency in use, network security/encryption characteristics. To capture all this data, the wireless network interface must first be switched to "Monitor" mode, rather than "Managed" mode, and must not be connected to a wireless network.
2. Network Packet Sniffer providing functionality similar to TCPdump or WireShark, but with a limited set of features. It must capture packets from the wireless network interface and display the following information: IEEE 802.11 header (source and destination MAC addresses), IP header (source and destination IP addresses and the remaining header fields), TCP header (source and destination ports and the remaining header fields). If the packet is an HTTP packet (i.e., the destination port is 80), its ASCII payload must also be displayed. The packet sniffer must operate in both "Monitor" mode and "Managed" mode of the wireless network interface.
Naturally, implementing this project requires calling various operating system functions or using software library wrappers around these functions. However, the purpose of the project is to ensure that the functions being called perform only minimal operations. For example, packet capture can be implemented using the libpcap library, but you must manually parse the packet headers. This means manually parsing the byte stream containing the raw packet and splitting it into headers and the individual fields within each header. The project grade will be proportional to the number of features implemented from the list above and to the extent to which you implement functionality manually, without relying on external library functions.
3. Observation: For the WiFi Analyzer application, it is important to switch the wireless network interface to "Monitor" mode in order to capture management packets containing a Radiotap header. This is relatively easy to do on Linux, but not as straightforward on Windows or macOS (as far as I know). Of course, you may also implement the application on Android, similarly to Android WiFi Analyzer, if you wish (obviously, without copying its code). If you do not have Linux, do not want to install Linux in a dual-boot configuration or in a virtual machine, and cannot switch your Wi-Fi adapter to "Monitor" mode, you may implement the WiFi Analyzer (Project 1) using a library/API (e.g., the Microsoft Windows Native WiFi API ), without manually parsing the management packets. However, in this case (i.e., if you do not manually parse the management packets and do not switch the interface to "Monitor" mode), you must implement a third project to obtain the maximum grade: a Wi-Fi network auditing and analysis tool. Even when the Wi-Fi interface is operating in "Managed" mode, this tool must display the following information:
- TCP and UDP connections, identified by the 4-tuple [Source IP Address:Source Port - Destination IP Address:Destination Port]
- real-time traffic rate in bits per second for each TCP/UDP connection; this information must be displayed graphically, not just as text
- the application using each TCP/UDP connection (e.g., Google Chrome, Acrobat Reader, Microsoft Teams, etc.)
- details about the destination IP address and destination port, including: the DNS name associated with the IP address, the port type (HTTP, SSH, FTP, etc.), IP geolocation information (country and city)
This tool must display the requested information in real time and update it continuously in real time.
Implementing Project 3 above does not mean that Project 1 (WiFi Analyzer) no longer needs to be implemented.