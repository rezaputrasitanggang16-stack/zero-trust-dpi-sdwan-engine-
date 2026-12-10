# 🛡️ Zero-Trust Deep Packet Inspection (DPI) & SD-WAN SLA Engine

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-War--Room_UI-000000?style=for-the-badge&logo=flask&logoColor=white)
![DPI](https://img.shields.io/badge/L3--L7_DPI-Binary_Header_&_Entropy-E11D48?style=for-the-badge)
![SD-WAN](https://img.shields.io/badge/SD--WAN-Dijkstra_SLA_Routing-06B6D4?style=for-the-badge)
![ZeroTrust](https://img.shields.io/badge/Zero--Trust-FortiGate_%7C_MikroTik_%7C_Meraki-10B981?style=for-the-badge)

> **Enterprise Network Security & Traffic Engineering Lab** — Sistem inspeksi paket biner (*Layer 3–Layer 7*), deteksi eksfiltrasi data tersembunyi berbasis **Shannon Entropy**, rekayasa *traffic steering* **SD-WAN Dual-ISP (Indosat & Remala)** menggunakan **algoritma Dijkstra**, serta kompilator kebijakan **Zero-Trust Micro-Segmentation** multi-vendor.

---

## 🏗️ Arsitektur Sistem & Alur Pemrosesan Paket

```text
+-----------------------------------------------------------------------------------+
|                        RAW IPv4 / TCP BINARY PACKET STREAM                        |
|             (20-Byte IPv4 Header + 20-Byte TCP Header + L7 Payload)               |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|               1. DEEP PACKET INSPECTION & ENTROPY ENGINE (dpi_engine.py)          |
|  • struct.unpack() Binary Header Dissector (TTL, TCP Flags: SYN/FIN/PSH/URG/RST)  |
|  • Shannon Entropy Calculator H(X) = -Σ p(x) log2 p(x)  [Threshold > 4.60 bits]   |
|  • L7 Signature & VLAN Violation Guard (DNS Tunneling, XMAS Scan, SQLi, RTSP)     |
+-----------------------------------------+-----------------------------------------+
                                          |
                    +---------------------+---------------------+
                    |                                           |
                    v                                           v
+---------------------------------------+   +---------------------------------------+
| 2. DIJKSTRA SD-WAN ROUTER             |   | 3. ZERO-TRUST POLICY COMPILER         |
|    (sdwan_router.py)                  |   |    (zerotrust_compiler.py)            |
|  • Composite SLA Cost Function        |   |  • FortiGate 120G (FortiOS CLI)       |
|  • ISP1 Indosat vs ISP2 Remala        |   |  • MikroTik RouterOS Filter Rules     |
|  • Dynamic Failover (Poly / IdeaHub)  |   |  • Cisco Meraki L3 Firewall JSON      |
+-------------------+-------------------+   +-------------------+-------------------+
                    |                                           |
                    +---------------------+---------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                 4. INTERACTIVE SOC & SD-WAN WAR-ROOM (Port 5002)                  |
|      Live Hex Dump Inspector • Attack Injection • SLA Degradation Simulator       |
+-----------------------------------------------------------------------------------+
```

---

## 🔬 Mesin Inti & Matriks Deteksi

### 1. Deep Packet Inspection & Shannon Entropy (`dpi_engine.py`)
Tidak sekadar membaca log teks, modul ini merakit dan membedah *raw binary packet* menggunakan `struct.unpack` untuk mendeteksi anomali tersembunyi:

| Jenis Ancaman / Anomali | Mekanisme Deteksi Teknis | Keputusan SOAR |
| :--- | :--- | :--- |
| **DNS Covert Data Exfiltration** | Menghitung **Shannon Entropy** pada payload port `53`/`853`. Payload acak terenkripsi/Base64 dengan nilai $H(X) > 4.60$ langsung ditandai sebagai eksfiltrasi data. | `DROP & QUARANTINE` |
| **Stealth TCP Reconnaissance** | Memeriksa kombinasi bit *TCP Flags* ilegal seperti **XMAS Scan** (`FIN\|PSH\|URG`), **NULL Scan** (`NONE`), dan `SYN\|FIN`. | `DROP & BLACKLIST` |
| **L7 Payload Injection** | Inspeksi *byte-stream* aplikasi terhadap pola eksploitasi (`UNION SELECT`, `DROP TABLE`, `/BIN/SH`, `../..`). | `WAF BLOCK` |
| **Unauthorized CCTV RTSP Stream** | Memvalidasi akses protokol kamera (`TCP/554`) agar hanya berasal dari segmen resmi **VLAN 30 (Hikvision NVR & AccessDoor)**. | `ISOLATE VLAN` |

### 2. Dijkstra Composite SLA SD-WAN Router (`sdwan_router.py`)
Menghitung biaya jalur (*Composite Link Cost*) secara dinamis antara **MikroTik ISP1 Indosat** dan **MikroTik ISP2 Remala** berdasarkan sensitivitas masing-masing profil trafik:

$$\text{SLA Cost} = (w_1 \times \text{Latency}) + (w_2 \times \text{Jitter}) + (w_3 \times \text{PacketLoss}^2)$$

* **`REALTIME_VOICE_VIDEO` (HP Poly & Huawei IdeaHub S2):** Memberikan bobot penalti tertinggi pada *Jitter* ($w_2 = 4.5$) dan *Packet Loss* ($w_3 = 50.0$). Saat *jitter* Indosat melonjak, algoritma **Dijkstra** seketika memindahkan jalur ke **ISP2 Remala**.
* **`CRITICAL_SECURITY_VPN` (FortiGate IPsec & Meraki Cloud):** Memprioritaskan kestabilan latensi dan integritas sesi terowongan VPN.
* **`BULK_BACKUP_TRAFFIC`:** Mengoptimalkan kapasitas jalur cadangan tanpa mengganggu trafik *real-time*.

### 3. Multi-Vendor Zero-Trust Policy Compiler (`zerotrust_compiler.py`)
Mengonversi kebijakan segmentasi mikro antar-VLAN menjadi konfigurasi siap-terap pada tiga platform jaringan sekaligus:
* **FortiGate 120G (`FortiOS`):** Isolasi total `VLAN40_GUEST` dari seluruh segmen internal serta pembatasan ketat trafik `RTSP`, `HIK_SDK_8000`, dan `ZK_ACCESS_4370` menuju server NVR.
* **MikroTik (`RouterOS`):** Pemblokiran *lateral movement*, *XMAS port scan*, dan karantina otomatis IP sumber *DNS tunneling* ke dalam `address-list` selama 24 jam.
* **Cisco Meraki (`L3 Firewall API`):** Ekspor aturan JSON terstruktur untuk manajemen firewall berbasis cloud.

---

## 📂 Struktur Repositori

```text
zero-trust-dpi-sdwan-engine/
├── .github/
│   └── workflows/
│       └── dpi-sdwan-ci.yml      # GitHub Actions CI: uji otomatis DPI Entropy & Dijkstra Failover
├── templates/
│   └── warroom.html              # Antarmuka Web War-Room (Tailwind CSS + Live Hex Inspector)
├── app.py                        # Backend Flask REST API & Multi-Vendor Policy Exporter
├── dpi_engine.py                 # Binary IPv4/TCP Packet Dissector & Shannon Entropy Engine
├── sdwan_router.py               # Algoritma Dijkstra & Composite SLA Traffic Steering
├── zerotrust_compiler.py         # Kompilator Kebijakan Zero-Trust (FortiOS, RouterOS, Meraki)
├── requirements.txt              # Dependensi Python
└── README.md                     # Dokumentasi arsitektur & panduan teknis
```

---

## ⚙️ Cara Menjalankan di Lokal

1. **Install dependensi Python:**
   ```bash
   py -m pip install -r requirements.txt
   ```
2. **Jalankan server War-Room (Port `5002`):**
   ```bash
   py app.py
   ```
3. **Eksplorasi Fitur di Browser (`http://127.0.0.1:5002`):**
   * Pantau *live stream* **Raw IPv4/TCP Hex Header** dan nilai entropi setiap paket secara *real-time*.
   * Klik **`Inject L7 & DNS Tunnel Attack`** untuk menguji deteksi eksfiltrasi DNS dan *XMAS Scan*.
   * Klik **`Degrade ISP1 Indosat SLA`** untuk menyaksikan perpindahan rute otomatis algoritma Dijkstra menuju **ISP2 Remala**.
   * Klik **`Export Multi-Vendor Zero-Trust ACL`** untuk mengunduh bundel konfigurasi FortiGate, MikroTik, dan Cisco Meraki.
