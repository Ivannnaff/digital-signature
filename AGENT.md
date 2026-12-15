# AGENTS.md — PORTAL VERIFIKASI DOKUMEN & SERTIFIKAT DIGITAL (MINI-CA)
**Jira Project Key:** `DS` | **Stack:** Python 3.12+, `uv`, FastAPI, `cryptography`, `pytest`

## 1. Aturan Lingkungan & Eksekusi (`uv` Strict Policy)
- **DILARANG** menggunakan `pip install`, `python`, atau `pytest` secara global.
- Seluruh manajemen paket dan eksekusi WAJIB melalui `uv`:
  - Inisialisasi: `uv init`
  - Tambah paket: `uv add cryptography fastapi uvicorn python-multipart jinja2`
  - Tambah dev dependency: `uv add --dev pytest httpx`
  - Sinkronisasi tim: `uv sync`
  - Jalankan server: `uv run uvicorn src.api.main:app --reload`
  - Jalankan pengujian: `uv run pytest`
- **Keamanan Repositori:** Pastikan `.gitignore` selalu memblokir `.venv/`, `keys/`, `certs/`, `*.pem`, `*.key`, dan `*.sig`.

## 2. Batasan Ruang Lingkup (Anti-Scope Creep)
- Aplikasi ini adalah **Web Portal Verifikasi Dokumen & Mini-CA** (Opsi 1).
- **DILARANG** menambahkan fitur di luar spesifikasi di bawah ini (tidak perlu database SQL/ORM, sistem login/OAuth user, atau layanan email). Semua artefak kriptografi disimpan berbasis file standar `.pem` dan `.sig`.

## 3. Spesifikasi Use Case Wajib (UC-01 s.d. UC-06)

### UC-01: Inisialisasi Root CA & Penerbitan Sertifikat Signer (`DS-3`, `DS-4`, `DS-5`)
- Sistem membuat **Root CA** lokal (`ca_key.pem` & sertifikat *self-signed* X.509 `ca_cert.pem`) menggunakan algoritma **Ed25519** (atau **RSA-2048**).
- Signer mendaftarkan identitas (`Common Name`, `Organization`) + `Passphrase` untuk menghasilkan pasangan kunci Signer (`signer_key.pem` terenkripsi PKCS#8 `BestAvailableEncryption`) dan sertifikat X.509 (`signer_cert.pem`) yang ditandatangani oleh Root CA.

### UC-02: Penandatanganan Dokumen Digital (`DS-7`, `DS-11`)
- Signer mengunggah dokumen (PDF/TXT/gambar/biner apa pun), file `signer_key.pem`, dan memasukkan `Passphrase`.
- Sistem mendekripsi *Private Key* di memori, menghitung hash **SHA-256** dari byte mentah dokumen, lalu menghasilkan *detached signature* terpisah (`.sig` berformat JSON yang memuat `signature_base64`, `sha256_hash`, `algorithm`, dan `timestamp`). File asli tidak dimodifikasi.

### UC-03: Verifikasi Keaslian Dokumen Normal (`DS-8`, `DS-12`)
- Verifier mengunggah 3 item ke Web Portal: **Dokumen Asli**, **File `.sig`**, dan **Sertifikat `signer_cert.pem`**.
- Sistem memvalidasi rantai sertifikat (`signer_cert.pem` sah diterbitkan oleh `ca_cert.pem` dan belum kedaluwarsa), menghitung ulang SHA-256 file, lalu memverifikasi signature dengan *Public Key* dari sertifikat tersebut.
- Portal menampilkan status **VALID** (indikator hijau), nilai hash SHA-256, dan detail identitas pemilik sertifikat.

### UC-04: Deteksi Manipulasi Dokumen / Tampering (`DS-9`, `DS-14`)
- Jika isi dokumen diubah minimal 1 byte/karakter setelah ditandatangani, verifikasi harus gagal dan menampilkan status **INVALID / TAMPERED** (indikator merah).

### UC-05: Deteksi Sertifikat / Kunci Palsu (`DS-5`, `DS-9`, `DS-14`)
- Jika dokumen ditandatangani menggunakan sertifikat *self-signed* liar yang tidak ditandatangani oleh Root CA resmi sistem, verifikasi harus ditolak dengan status **UNTRUSTED SIGNER**.

### UC-06: Penanganan Input Cacat & Auth Failure (`DS-4`, `DS-9`, `DS-14`)
- Passphrase salah saat signing atau file `.sig` yang rusak/terpotong saat verifikasi harus ditangani dengan exception handler yang rapi (HTTP 400/422) tanpa *unhandled server crash*.

## 4. Struktur Direktori Target
```text
digital-signature/
├── AGENTS.md
├── pyproject.toml
├── uv.lock
├── .gitignore
├── keys/                # Lokal (git-ignored): ca_key.pem, signer_key.pem
├── certs/               # Lokal (git-ignored): ca_cert.pem, signer_cert.pem
├── src/
│   ├── crypto_core/     # Keygen, PKCS#8 encryption, Mini-CA X.509
│   ├── engine/          # SHA-256 hashing, detached signer, verifier & chain check
│   └── api/             # FastAPI routes + HTML Web Portal sederhana (Sign & Verify UI)
└── tests/               # Pytest untuk UC-01 sampai UC-06
