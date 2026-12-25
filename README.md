# Speedcash QRIS Payment Gateway API

## Persiapan

```bash
BASE_URL="https://NAMA-APP.vercel.app"   # lokal: http://localhost:3000
API_KEY="API_SECRET_KEY_ANDA"
```

Semua request wajib memakai header `X-API-Key`. Simpan API key di server Anda, jangan di browser atau aplikasi pelanggan.

| Method | Endpoint | Fungsi |
|---|---|---|
| POST | `/api/otp/request` | Meminta kode OTP |
| POST | `/api/otp/verify` | Verifikasi OTP dan login |
| POST | `/api/payment/create` | Membuat pembayaran QRIS |
| GET | `/api/payment/mutation` | Cek mutasi dan status |

Format respons:

```json
{ "success": true, "message": "...", "data": {} }
```
```json
{ "success": false, "message": "Operation failed", "error": { "code": "ERROR_CODE", "details": "..." } }
```

---

## 1. Request OTP

`POST /api/otp/request`

| Parameter | Tipe | Keterangan |
|---|---|---|
| `phone` | string | Nomor akun Speedcash (`08…`, `628…`, atau `+628…`) |

```bash
curl -X POST "$BASE_URL/api/otp/request" \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"phone":"08xxxxxxxxxx"}'
```

```json
{ "success": true, "message": "OTP sent",
  "data": { "phone": "628xxxxxxxxxx", "expires_at": "2026-12-25T02:05:00.000Z" } }
```

Batas: 1 kali per menit dan 5 kali per jam untuk tiap nomor. OTP berlaku 5 menit.

## 2. Verifikasi OTP

`POST /api/otp/verify`

| Parameter | Tipe | Keterangan |
|---|---|---|
| `phone` | string | Nomor yang sama dengan request OTP |
| `otp` | string | 4 digit dari WhatsApp |

```bash
curl -X POST "$BASE_URL/api/otp/verify" \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"phone":"08xxxxxxxxxx","otp":"1234"}'
```

```json
{ "success": true, "message": "Login successful",
  "data": { "phone": "628xxxxxxxxxx", "id_outlet": "123456789" } }
```

Maksimal 5 percobaan per OTP. Sesi disimpan terenkripsi di database.

## 3. Buat pembayaran

`POST /api/payment/create`

Header tambahan: `Idempotency-Key` (wajib, maksimal 100 karakter). Gunakan satu kunci untuk satu pesanan.

| Parameter | Tipe | Keterangan |
|---|---|---|
| `amount` | integer | Antara `MIN_AMOUNT` dan `MAX_AMOUNT` (default 1.000 – 10.000.000) |
| `description` | string | Maksimal 200 karakter |
| `webhook_url` | string | URL HTTP/HTTPS publik |

```bash
curl -X POST "$BASE_URL/api/payment/create" \
  -H "X-API-Key: $API_KEY" \
  -H "Idempotency-Key: ORDER-001" \
  -H "Content-Type: application/json" \
  -d '{"amount":10000,"description":"Pembayaran Produk","webhook_url":"https://toko-anda.com/webhook"}'
```

Respons `201`:

```json
{
  "success": true,
  "message": "Payment created successfully",
  "data": {
    "transaction_id": "TRX-XXXXXXXXXXXXXXXX",
    "bill_number": "1234567",
    "amount": 10000,
    "status": "PENDING",
    "qr_image_url": "https://domain-r2-anda/qris/TRX-XXXXXXXXXXXXXXXX.png",
    "created_at": "2026-12-25T02:00:00.000Z",
    "expired_at": "2026-12-25T02:10:00.000Z",
    "paid_at": null,
    "webhook_status": null,
    "qr_image_data": "data:image/png;base64,..."
  }
}
```

Penting:
- **Tampilkan `data.amount` kepada pelanggan.** Jika nominal yang sama sedang dipakai, server menambahkan kode unik 1–999.
- Tanpa R2, `qr_image_url` memerlukan token Speedcash. Gunakan `qr_image_data`.
- Mengulang request dengan kunci dan isi yang sama mengembalikan transaksi lama (`200`, `Existing payment`). Isi berbeda ditolak dengan `IDEMPOTENCY_CONFLICT`.

## 4. Cek status

`GET /api/payment/mutation` dengan `transaction_id` atau `bill_number`.

```bash
curl "$BASE_URL/api/payment/mutation?transaction_id=TRX-XXXXXXXXXXXXXXXX" \
  -H "X-API-Key: $API_KEY"

curl "$BASE_URL/api/payment/mutation?bill_number=1234567" \
  -H "X-API-Key: $API_KEY"
```

```json
{ "success": true, "message": "Payment status",
  "data": { "transaction_id": "TRX-XXXXXXXXXXXXXXXX", "bill_number": "1234567",
    "amount": 10000, "status": "SUCCESS", "paid_at": "2026-12-25T02:03:10.000Z",
    "webhook_status": "DELIVERED" } }
```

(Contoh dipersingkat.)

### Status transaksi

| Status | Arti |
|---|---|
| `PENDING` | Menunggu pembayaran |
| `SUCCESS` | Mutasi masuk yang cocok ditemukan |
| `FAILED` | QRIS gagal dibuat |
| `EXPIRED` | Masa berlaku habis tanpa pembayaran |

Pembayaran dicocokkan berdasarkan **nominal, waktu, produk QRIS, dan arah uang masuk**, karena mutasi Speedcash tidak memuat bill number. Pembayaran lain ke outlet yang sama dengan nominal dan waktu yang cocok dapat ikut terbaca. Pembayaran setelah `expired_at` tidak diproses dan harus dicek manual.

---

## Webhook

Dikirim saat transaksi menjadi `SUCCESS`:

```json
{ "event": "payment.success", "transaction_id": "TRX-XXXXXXXXXXXXXXXX",
  "bill_number": "1234567", "amount": 10000, "status": "SUCCESS",
  "paid_at": "2026-12-25T02:03:10.000Z" }
```

Header: `X-Webhook-Timestamp`, `X-Webhook-Signature`, `X-Idempotency-Key`.

Balas dengan status `2xx` dalam 10 detik. Jika gagal, dicoba sampai 8 kali dengan jeda berlipat dua mulai 30 detik (waktu sebenarnya mengikuti jadwal worker). `webhook_status`: `PENDING`, `DELIVERED`, atau `FAILED`.

Verifikasi tanda tangan (Express):

```js
import crypto from 'node:crypto';
import express from 'express';
const app = express();

app.post('/webhook', express.raw({ type: 'application/json' }), (req, res) => {
  const ts = req.get('x-webhook-timestamp') ?? '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.WEBHOOK_SECRET)
    .update(`${ts}.${req.body}`).digest('hex');
  const got = Buffer.from(req.get('x-webhook-signature') ?? '');
  const valid = got.length === expected.length && crypto.timingSafeEqual(got, Buffer.from(expected));
  if (!valid || Math.abs(Date.now() / 1000 - Number(ts)) > 300) return res.sendStatus(401);

  const event = JSON.parse(req.body);
  // Lewati jika event.transaction_id sudah pernah diproses
  console.log(event.transaction_id, event.amount);
  res.sendStatus(200);
});

app.listen(4000);
```

## Proxy (opsional)

Tambahkan header `X-Proxy-Key` agar request ke Speedcash lewat proxy. Tanpa header, koneksi langsung. Kunci yang salah ditolak (`403`).

```bash
  -H "X-Proxy-Key: PROXY_KEY_ANDA"
```

## Kode error umum

| HTTP | Kode | Arti |
|---|---|---|
| 400 | `INVALID_PHONE`, `INVALID_AMOUNT`, `INVALID_WEBHOOK` | Input tidak valid |
| 400 | `OTP_EXPIRED`, `OTP_INVALID` | OTP kedaluwarsa atau salah |
| 400 | `IDEMPOTENCY_KEY_REQUIRED` | Header belum dikirim |
| 401 | `UNAUTHORIZED` | API key salah |
| 403 | `INVALID_PROXY_KEY` | Proxy key salah |
| 404 | `NOT_FOUND` | Transaksi atau endpoint tidak ada |
| 409 | `IDEMPOTENCY_CONFLICT`, `REQUEST_IN_PROGRESS` | Konflik request |
| 429 | `RATE_LIMITED`, `OTP_RATE_LIMITED` | Terlalu banyak request |
| 502 | `PROVIDER_ERROR`, `QRIS_FAILED` | Speedcash bermasalah |
| 503 | `SESSION_REQUIRED` | Perlu login OTP |
