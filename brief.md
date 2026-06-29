# Arsitektur dan Rencana Eksekusi AI Agent untuk PQC Assessment & Scanning Tool

## 1. Tujuan dan Ruang Lingkup

Dokumen ini mendefinisikan arsitektur solusi, modul, dan rencana eksekusi yang dapat dijalankan oleh AI agent untuk membangun sebuah tool komprehensif untuk asesmen Post‑Quantum Cryptography (PQC). Tool ini mencakup discovery dan analisis kriptografi di kode, dependency, konfigurasi jaringan, sertifikat, serta integrasi asesmen organisasi, dan ekspor Cryptographic BOM (CBOM). Fokus pendekatan adalah memanfaatkan dan mengorkestrasi proyek‑proyek open source yang sudah ada, sehingga agent dapat melakukan fork, reuse, atau integrasi langsung.

## 2. Gambaran Umum Ekosistem Tool Open Source PQC

Beberapa proyek open source yang relevan untuk quantum readiness dan PQC:

- **QRAMM toolkit**: menyediakan CryptoScan, TLS Analyzer, CryptoDeps, dan PQC‑Bench untuk penilaian quantum‑risk di kode, TLS, dan dependency, plus assessment toolkit untuk maturity organisasi.[1][2]
- **PQCAnalyzer**: CLI untuk asesmen kesiapan migrasi PQC yang men‑scan TLS, SSH, VPN, source code, dan konfigurasi server, kemudian memberi rekomendasi migration roadmap, risk scoring, dan compliance mapping.[3][4]
- **pqcscan**: scanner open source untuk mengecek dukungan algoritma PQC pada server TLS/SSH.[5]
- **Mini PQC Scanner**: CLI ringan untuk tes cepat TLS/SSH/OpenSSL/VPN terkait PQC readiness.[6]
- **PQSee**: platform open source untuk PQC risk assessment, CBOM management, dan tracking adopsi PQC dalam organisasi.[7]
- **PQCWorld pqaudit**: scanner open source untuk mendeteksi algoritma crypto yang rentan terhadap serangan kuantum di source code dan dependency, dengan rekomendasi algoritma NIST PQC dan output CBOM/SBOM‑like.[8]
- **PQC‑LEO**: framework benchmarking dan evaluasi PQC untuk mengukur performa dan karakteristik algoritma PQC.[9]
- **liboqs (Open Quantum Safe)**: library open source untuk prototyping dan integrasi algoritma PQC pada stack kriptografi yang ada (OpenSSL, dll.).[10]

AI agent akan mengorkestrasi tool‑tool ini sebagai modul, sehingga tidak perlu membangun semua fungsi dari nol.

## 3. Arsitektur Sistem Tingkat Tinggi

### 3.1 Komponen Utama

Arsitektur diusulkan sebagai berikut:

- **Core Scanning Orchestrator**: service utama (CLI + API) yang menerima target (host, repo, filesystem path, dokumentasi) dan mengorkestrasi eksekusi modul‑modul scanning.
- **Modul Analisis Spesifik**: sekumpulan modul yang masing‑masing fokus pada domain (source code, TLS/SSH, dependency, binary, dokumen, filesystem/certificate).
- **Assessment & Scoring Engine**: modul yang menggabungkan hasil teknis ke dalam skor quantum readiness dan compliance mapping, misalnya mengadaptasi QRAMM Assessment Toolkit.[1]
- **CBOM Generator & Exporter**: modul yang mengkonsolidasi hasil scanning ke CycloneDX CBOM, mengacu pada implementasi CryptoScan/TLS Analyzer/CryptoDeps.[2]
- **Report Generator**: modul untuk menyusun HTML/Markdown/JSON report, mengadaptasi gaya report dari TLS Analyzer, PQCAnalyzer, dan toolkit QRAMM.[5][3][1]
- **Web/Desktop UI**: antarmuka untuk visualisasi hasil scan, CBOM, dan skor asesmen.

### 3.2 Alur Kerja Tingkat Tinggi

1. User atau sistem CI/CD memanggil **Core Scanning Orchestrator** dengan konfigurasi target.
2. Orchestrator memanggil modul relevan (TLS Analyzer, CryptoScan, CryptoDeps, pqcscan, pqaudit, dll.) sesuai jenis target.
3. Hasil dari modul di‑normalisasi ke model data internal: `Finding`, `Asset`, `QuantumRisk`, `Recommendation`, `Evidence`.
4. Assessment Engine mengubah temuan menjadi skor maturity dan compliance (mis. QRAMM).[1]
5. CBOM Generator mengekspor CBOM (CycloneDX) yang memuat aset kriptografi dan risk classification.[2]
6. Report Generator membuat laporan teknis dan manajerial; Web/Desktop UI menampilkan dashboard dan detail.

## 4. Daftar Modul dan Tugas AI Agent

Bagian ini menurunkan setiap modul yang diminta menjadi tugas eksekusi konkrit AI agent, beserta referensi repo open source.

### 4.1 Core Scanning Engine

**Tujuan**: Membuat orchestrator yang menjalankan serangkaian pemeriksaan PQC terhadap berbagai target (host, repo, config).

**Tugas AI agent:**

1. Fork dan analisis desain dari proyek berikut sebagai referensi orchestrator:
   - PQCAnalyzer (CLI orchestrator untuk TLS/SSH/VPN/source). Repo referensi: `https://github.com/qramm/pqc-analyzer` (URL indikatif; agent harus mencari repo aktual berdasarkan referensi QRAMM).[4][3]
   - Mini PQC Scanner: `https://github.com/oferzinger/mini-pqc-scanner`.[6]
2. Desain ulang orchestrator dengan:
   - Registry modul: setiap modul terdaftar dengan metadata (jenis target, dependency eksternal, kategori risk).
   - Konfigurasi YAML/JSON untuk mendefinisikan target dan policy (mis. threshold risk, scope scanning).
3. Implementasi dalam bahasa yang disepakati (mis. Go atau Python) dengan:
   - Interface CLI: `pqcscan --target host --modules tls,ssh`
   - Interface REST/gRPC untuk integrasi UI dan pipeline.

### 4.2 File System & Certificate Analysis Module

**Tujuan**: Men‑scan filesystem untuk menemukan file konfigurasi, sertifikat, dan key material, lalu menganalisis quantum‑risk konfigurasi TLS.

**Repo dan referensi:**

- TLS Analyzer (bagian dari QRAMM toolkit; repo indikatif: `https://github.com/qramm/tls-analyzer` atau `github.com/csnp/qramm-tls-analyzer`).[11][2]

**Tugas AI agent:**

1. Fork TLS Analyzer dan identifikasi:
   - Cara menganalisis cipher suites, protocol version, dan certificate chain terhadap CNSA 2.0 dan NIST guidance.[2]
   - Format output (HTML, JSON, CBOM).
2. Implement modul yang:
   - Melakukan traversal filesystem (config web server, reverse proxy, load balancer).
   - Mengumpulkan konfigurasi TLS dan sertifikat untuk kemudian dipass ke TLS Analyzer sebagai input.
3. Normalisasi hasil TLS Analyzer ke model internal `CertificateFinding` dan `TLSConfigFinding`.

### 4.3 Source Code Analysis Module

**Tujuan**: Menemukan penggunaan algoritma kriptografi yang rentan quantum (RSA, ECDSA, ECC legacy, dsb.) pada source code dan config.

**Repo dan referensi:**

- CryptoScan (QRAMM): scanner untuk source code, config, dan dependency yang menghasilkan quantum‑risk classification dan CBOM/SARIF.[2]
- pqaudit (PQCWorld): scanner untuk algoritma quantum‑vulnerable dengan rekomendasi pengganti (ML‑KEM, ML‑DSA, SLH‑DSA).[8]

**Tugas AI agent:**

1. Fork CryptoScan: `https://github.com/qramm/cryptoscan` (indikatif; gunakan link dari QRAMM open source tools).[2]
2. Fork pqaudit: `https://github.com/pqcworld/pqaudit` (indikatif; gunakan deskripsi PQCWorld scanner).[8]
3. Implement modul yang:
   - Meng‑invoke CryptoScan dan pqaudit terhadap repo source (Go, Java, Python, JS, C/C++).
   - Menggabungkan hasil kedua tool menjadi satu daftar `CryptoUsage` dengan tag `classical`, `hybrid`, `pqc`, dan rekomendasi algoritma pengganti.
4. Tambahkan ruleset khusus bila diperlukan (mis. policy internal organisasi).

### 4.4 SSH Analysis Module

**Tujuan**: Menilai konfigurasi SSH server dan client terhadap quantum‑risk, termasuk host key, key‑exchange (KEX), dan dukungan PQC.

**Repo dan referensi:**

- PQCAnalyzer (komponen SSH check).[3]
- Mini PQC Scanner (SSH module).[6]
- pqcscan (SSH/TLS server PQC capability scanner): `https://github.com/pqcscan/pqcscan` (indikatif).[5]

**Tugas AI agent:**

1. Fork Mini PQC Scanner dan pqcscan.
2. Ekstrak dan dokumentasikan:
   - Cara mereka mengambil informasi SSH (banner, host key, algoritma KEX).
   - Cara mereka mendeteksi dukungan algoritma PQC (mis. hybrid KEX).
3. Implement modul SSH yang:
   - Men‑scan host dengan koneksi SSH dan mengumpulkan konfigurasi.
   - Menghasilkan `SSHFinding` dengan informasi algoritma, risk level, dan rekomendasi.

### 4.5 Network & TLS Analysis Module

**Tujuan**: Audit konfigurasi TLS/SSL pada layanan jaringan (HTTPS, mail, VPN, dsb.) dan asesmen quantum‑risk.

**Repo dan referensi:**

- TLS Analyzer (seperti di 4.2).[2]
- PQC‑LEO untuk benchmarking performa PQC TLS handshake.[9]

**Tugas AI agent:**

1. Fork TLS Analyzer repo dan integrasikan sebagai modul.
2. Desain modul `NetworkTLSModule` yang:
   - Men‑scan endpoint TLS (host:port) dan mengumpulkan cipher suites/protocol.
   - Memanggil TLS Analyzer untuk penilaian security dan quantum readiness.
3. Integrasikan PQC‑LEO sebagai opsi benchmarking:
   - Menjalankan test handshake hybrid/pure PQC (mis. ML‑KEM) dan mengukur latency/performance.[9]

### 4.6 Binary Analysis Module

**Tujuan**: Analisis dependency dan library crypto pada level binary/dependency tree.

**Repo dan referensi:**

- CryptoDeps (QRAMM): scanner dependency untuk Go, npm, Python, Maven, dsb., dengan output CBOM/SARIF.[2]

**Tugas AI agent:**

1. Fork CryptoDeps: `https://github.com/qramm/cryptodeps` (indikatif).[2]
2. Implement modul yang:
   - Menjalankan CryptoDeps terhadap project dan binary yang diketahui dependency‑nya.
   - Membaca hasil CBOM/SARIF dan meng‑map ke `DependencyFinding` di model internal.
3. Tambahkan heuristik untuk binary native (C/C++): mengekstrak symbol atau linked library dan memetakan ke library crypto (OpenSSL, wolfSSL, dsb.), lalu menilai support PQC berdasarkan survei library.[12]

### 4.7 Document Analysis Module

**Tujuan**: Menganalisis dokumen (policy, architecture docs, konfigurasi tekstual) untuk menemukan referensi teknologi/algoritma kriptografi dan menilai quantum‑risk.

**Repo dan referensi:**

- pqaudit dan CryptoScan menunjukkan pola rule‑based scanning terhadap text source dan config.[8][2]
- Paper "Quantum‑Safe Code Auditing: LLM‑Assisted Static Analysis and Quantum‑Aware Risk Scoring" memberi pendekatan LLM‑assisted untuk membaca code dan konfigurasi dengan perspektif quantum‑risk.[13]

**Tugas AI agent:**

1. Desain modul LLM‑assisted yang:
   - Mengambil dokumen (PDF, Markdown, text) dan mengekstrak text.
   - Mengaplikasikan rule‑based pattern (regex/AST) seperti CryptoScan/pqaudit.
   - Menggunakan LLM untuk konteks yang kompleks (mis. arsitektur) dan mengkonversinya menjadi `DocumentFinding`.
2. Sinkronkan label risk dan rekomendasi dengan model yang dipakai modul lain.

### 4.8 Web/Desktop User Interface Development

**Tujuan**: Menyediakan antarmuka untuk:

- Menjalankan scan.
- Melihat hasil per modul.
- Melihat CBOM dan skor asesmen.

**Repo dan referensi:**

- TLS Analyzer menghasilkan HTML report yang bisa dijadikan referensi layout.[2]
- QRAMM mempunyai toolkit Excel/HTML untuk scoring dan compliance.[1]
- PQSee menyediakan web UI untuk melihat CBOM dan status adopsi PQC.[7]

**Tugas AI agent:**

1. Analisis UI PQSee: `https://pqsee.com` dan dokumentasi UI quantum readiness.[7]
2. Desain web UI (mis. React/Vue + Go/Python backend) dengan fitur:
   - Dashboard ringkasan risk dan skor.
   - View detail per modul dan per asset (TLS, SSH, code, dependency).
   - Viewer CBOM (CycloneDX) dalam bentuk tabel dan graf.
3. Jika diperlukan, buat client desktop menggunakan Electron atau Qt yang memanfaatkan API yang sama.

### 4.9 Module Validation

**Tujuan**: Memastikan modul bekerja konsisten dan aman seiring update algoritma PQC dan library.

**Repo dan referensi:**

- PQC‑LEO sebagai framework benchmarking dan evaluasi PQC.[9]
- liboqs sebagai sumber implementasi referensi untuk algoritma PQC.[10]

**Tugas AI agent:**

1. Integrasikan test harness PQC‑LEO untuk modul TLS/crypto, sehingga setiap perubahan dapat diukur performa dan correct‑ness nya.[9]
2. Gunakan liboqs sebagai baseline implementasi PQC jika diperlukan untuk testing handshake atau crypto operations di modul tertentu.[10]

### 4.10 Assessment Integration

**Tujuan**: Menghubungkan hasil modul teknis ke asesmen organisasi dan maturity quantum readiness.

**Repo dan referensi:**

- QRAMM sebagai Quantum Readiness Assurance Maturity Model, dengan assessment toolkit (120 pertanyaan dan compliance mapping).[1]

**Tugas AI agent:**

1. Implement modul `AssessmentEngine` yang:
   - Membaca skor teknis (jumlah aset quantum‑vulnerable, coverage PQC, status migrasi).
   - Menghubungkan ke model QRAMM (dimensi governance, tooling, people, roadmap).[1]
2. Integrasikan dengan UI untuk menampilkan skor per dimensi dan rekomendasi prioritas migrasi.

### 4.11 Assessment Instrument Integration

**Tujuan**: Mengintegrasikan atau meniru instrument asesmen dari tool eksternal.

**Repo dan referensi:**

- PQSee: menyediakan mekanisme untuk tracking adopsi PQC dan pengelolaan CBOM sebagai instrument.[7]
- QRAMM: assessment toolkit.[1]

**Tugas AI agent:**

1. Menyediakan API untuk mengekspor hasil teknis dalam format yang dapat dikonsumsi PQSee dan QRAMM.
2. Jika integrasi langsung tidak memungkinkan, menyalin struktur pertanyaan dan scoring mereka ke modul internal.

### 4.12 CBOM Export Module

**Tujuan**: Mengkonsolidasikan hasil scanning menjadi Cryptographic BOM (CBOM) CycloneDX.

**Repo dan referensi:**

- CryptoScan, TLS Analyzer, dan CryptoDeps sudah mendukung output CBOM CycloneDX.[2]
- PQSee menempatkan CBOM sebagai artefak utama untuk inventori kriptografi.[7]

**Tugas AI agent:**

1. Analisis implementasi CBOM di CryptoScan/TLS Analyzer/CryptoDeps.
2. Desain model internal `CBOMItem` yang meliputi:
   - Aset (key/cert/library/endpoint).
   - Algoritma dan parameter.
   - Risk classification dan status migrasi.
3. Implement modul ekspor CBOM CycloneDX yang:
   - Menggabungkan data dari seluruh modul.
   - Menghasilkan file JSON/XML yang kompatibel dengan tooling CycloneDX dan PQC ekosistem.[2]

### 4.13 Report Generator

**Tujuan**: Menghasilkan laporan teknis dan manajerial dari hasil scanning dan asesmen.

**Repo dan referensi:**

- TLS Analyzer: HTML report dengan detail konfigurasi dan rekomendasi.[2]
- PQCAnalyzer: menghasilkan migration roadmap dan ringkasan risk.[3]
- QRAMM: menghasilkan skor maturity dan mapping compliance dalam format yang dapat direport.[1]
- pqcscan: HTML report untuk TLS/SSH PQC capability.[5]

**Tugas AI agent:**

1. Implement modul `ReportGenerator` yang:
   - Menyusun laporan teknis (per endpoint/module) dan eksekutif (ringkasan risk, skor maturity, rekomendasi prioritas).
   - Mendukung format HTML/Markdown/PDF.
2. Mengadaptasi struktur dan layout dari TLS Analyzer dan QRAMM untuk menyajikan kombinasi hasil modul dalam satu report.

## 5. Referensi GitHub dan URL Open Source

Berikut daftar URL yang harus dicari/dikonfirmasi ulang oleh AI agent (karena beberapa referensi berasal dari dokumentasi/portal, bukan langsung dari satu halaman GitHub), lalu difork atau digunakan sebagai dependency:

| Proyek | Fungsi utama | URL referensi awal |
| --- | --- | --- |
| QRAMM CryptoScan | Source/config crypto scanner dengan quantum‑risk classification dan CBOM/SARIF | `https://qramm.org/open-source-tools.html` (link ke repo GitHub CryptoScan).[2] |
| QRAMM TLS Analyzer | TLS/SSL configuration & certificate analyzer dengan quantum‑risk dan CBOM | `https://qramm.org/open-source-tools.html` (link ke repo GitHub TLS Analyzer).[2][11] |
| QRAMM CryptoDeps | Dependency crypto scanner dengan CBOM | `https://qramm.org/open-source-tools.html` (link ke repo GitHub CryptoDeps).[2] |
| QRAMM PQC‑Bench | Benchmark PQC algorithms & configurations | `https://qramm.org/open-source-tools.html`.[2] |
| PQCAnalyzer | PQC readiness CLI untuk TLS/SSH/VPN/source | Referensi dari posting dan QRAMM; AI agent perlu mencari `pqc-analyzer` di GitHub.[3][4] |
| Mini PQC Scanner | Lightweight CLI untuk PQC scan | `https://github.com/oferzinger/mini-pqc-scanner`.[6] |
| pqcscan | Scanner PQC untuk TLS/SSH server | `https://www.linuxtoday.com/blog/pqcscan-open-source-post-quantum-cryptography-scanner/` mengarah ke repo GitHub.[5] |
| PQSee | PQC risk assessment platform & CBOM management | `https://pqsee.com/about-pqsee/` lalu ke repo/client open source jika tersedia.[7] |
| PQCWorld pqaudit | Quantum‑vulnerable crypto scanner + PQC recommendation + CBOM | `https://pqcworld.com` (PQCWorld portal) dan referensi `pqaudit` tool.[8] |
| PQC‑LEO | PQC benchmarking & evaluation framework | `https://github.com/crt26/PQC-LEO`.[9] |
| liboqs | Open Quantum Safe library untuk PQC | `https://openquantumsafe.org/liboqs/` dan GitHub OpenQuantumSafe/liboqs.[10] |

AI agent harus:

1. Mengunjungi URL referensi.
2. Menemukan repo GitHub yang sesuai.
3. Melakukan fork atau menambahkan sebagai dependency (via Go module/pip/npm/maven) dalam proyek utama.

## 6. Pola Integrasi dan Eksekusi oleh AI Agent

### 6.1 Langkah Eksekusi Bertahap

AI agent diharapkan mengeksekusi langkah berikut secara bertahap:

1. **Discovery repositori**: menggunakan URL dalam tabel untuk menemukan dan mengkloning repo GitHub terkait.
2. **Analisis kode dan desain**: membaca struktur proyek (CLI, modul, format output) dan menuliskan ringkasan internal untuk keperluan integrasi.
3. **Desain orchestrator**: membuat repository baru untuk core scanning engine dan mendefinisikan interface modul.
4. **Implementasi modul**: membungkus tiap tool (CryptoScan, TLS Analyzer, CryptoDeps, pqcscan, pqaudit, PQCAnalyzer, Mini PQC Scanner) sebagai modul dengan adapter kode.
5. **Desain model data internal**: mendefinisikan struktur `Finding`, `Asset`, `QuantumRisk`, `Recommendation`, `CBOMItem`, dsb.
6. **Integrasi Assessment Engine**: mengimplementasikan QRAMM model untuk scoring dan mapping maturity dari hasil modul.[1]
7. **Pengembangan UI**: membangun web/desktop UI yang mengonsumsi API orchestrator dan menampilkan hasil.
8. **Pengujian & validasi**: menggunakan PQC‑LEO dan liboqs untuk validasi implementasi PQC dan performa modul.[10][9]

### 6.2 Pertimbangan Lisensi dan Compliance

AI agent harus memeriksa lisensi tiap proyek (MIT, Apache 2.0, GPL, dsb.) dan menyesuaikan cara integrasi (fork, submodule, library) agar kompatibel dengan kebijakan produk.

Selain itu, model asesmen harus mengikuti standar yang relevan (NIST SP 800‑208, FIPS 203/204/205, CNSA 2.0), sebagaimana digunakan oleh QRAMM dan TLS Analyzer.[12][1][2]

## 7. Penutup

Dokumen ini menyediakan blueprint komprehensif untuk AI agent dalam membangun tool PQC assessment berbasis open source. Dengan memanfaatkan ekosistem QRAMM, PQCAnalyzer, pqcscan, pqaudit, PQC‑LEO, liboqs, dan PQSee, AI agent dapat fokus pada orkestrasi, normalisasi data, asesmen organisasi, dan UX, bukan implementasi kriptografi dari nol. Setiap modul di atas memiliki tugas dan referensi repo yang jelas, yang dapat digunakan langsung sebagai basis implementasi.