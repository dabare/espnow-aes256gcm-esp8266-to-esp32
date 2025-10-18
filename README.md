# ESP‑NOW AES‑256‑GCM Demo (ESP8266 ➜ ESP32)

**Payload‑encrypted ESP‑NOW control demo**: an ESP8266 **sender** encrypts a 1‑byte command with **AES‑256‑GCM** (using BearSSL) and sends it over **ESP‑NOW** to an ESP32 **receiver** that authenticates & decrypts it (using mbedTLS). The ESP‑NOW radio link itself is unencrypted; only the **payload** is encrypted and authenticated.

> This repo matches the two sketches you shared: an ESP8266 sender (`esp_now_tra_enc_esp8266.ino`) and an ESP32 receiver (`esp_now_rec_enc.ino`). The **packet layout, key, and AAD** are aligned across both sides.

Demo Video: https://youtu.be/1qiYA3LmMP4
---

## ✨ Features

- **ESP‑NOW** one‑way unicast from ESP8266 ➜ ESP32
- **AES‑256‑GCM** authenticated encryption
- **AAD bound to sender MAC** (prevents spoofing across devices)
- **96‑bit random nonce** (`os_random()`), **32‑bit `seq`** (monotonic)
- Minimal 1‑byte command (0,1,2,3,...) — *in your current sender code it’s set to `2` as a placeholder; change as needed.*
- Clean separation: radio link stays plaintext; payload is confidential & tamper‑evident

---

## 📦 Packet Format

Shared between both sketches:

```c
#define PACKED __attribute__((packed))
struct PACKED EncPacket {
  uint32_t seq;        // little-endian monotonic counter
  uint8_t  nonce[12];  // 96-bit GCM IV
  uint8_t  ct;         // ciphertext of 1-byte command
  uint8_t  tag[16];    // 128-bit GCM auth tag
};
```

- **AAD (Associated Data):** the *sender’s STA MAC address* (6 bytes). If the receiver sees a different source MAC than what the sender used as AAD, **auth fails** even if key/nonce are correct.

---

## 🔒 Security Design Notes

- **Cipher:** AES‑256 in **GCM** (AEAD). Integrity & authenticity via 128‑bit tag.
- **Nonce uniqueness:** 96‑bit random per message (`os_random()`). *Do not reuse a `(key, nonce)` pair.* Consider a deterministic nonce scheme in production (e.g., 6B sender MAC + 4B seq + 2B random).
- **Replay protection:** GCM **does not** stop replays. Use `seq` (monotonic) on the receiver to **drop duplicates/old** frames.
- **Key management:** `APP_KEY[32]` must match on both sides. Don’t commit production keys to git; provision securely.

---

## 🗂️ Repo Layout

```
/ (root)
├─ esp_now_tra_enc_esp8266.ino        # Your ESP8266 sender (BearSSL / br_gcm_*)
└─ esp_now_rec_enc.ino      # Your ESP32 receiver (mbedTLS / gcm)
```

> You can keep the exact filenames above in your repo; the sketches compile as-is when placed in their own Arduino sketch folders with the same names.

---

## ✅ Requirements

### Toolchains / Cores
- **ESP8266 Arduino Core:** 3.x (BearSSL included). Known good: 3.1.x
- **ESP32 Arduino Core:** 3.x (IDF 5.x; mbedTLS GCM available)

### Libraries
- **ESP8266:** (built-in) `<ESP8266WiFi.h>`, `<espnow.h>`, **BearSSL** headers:
  - `#include <bearssl/bearssl_aead.h>`
  - `#include <bearssl/bearssl_block.h>`
- **ESP32:** (built-in) `<WiFi.h>`, `<esp_now.h>`, **mbedTLS**:
  - `#include <mbedtls/gcm.h>`
  - `#include <mbedtls/md.h>`

No external library installs are required beyond the official cores.

---

## 🛠️ Build & Flash

### 1) Configure constants

- In **both** sketches, ensure the **same `APP_KEY[32]`**.
- In **ESP8266 sender**, set the receiver’s MAC:

```c
uint8_t receiverMac[6] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE }; // <- change to your ESP32 STA MAC
```

Find the ESP32 MAC in the receiver’s serial log or via `WiFi.macAddress()`.

- Commands: by convention `0`, `1`... In the provided sender sketch the example uses:
```c
const uint8_t plain = (uint8_t)2; // change to 0 or 1 to match your logic
```

### 2) Flash the **ESP32 receiver**
1. Select **Board:** ESP32 variant you use (e.g., “ESP32 Dev Module”).
2. Flash `esp_now_rec_enc.ino`.
3. Open Serial Monitor @ **115200**. You should see:
   ```
   Starting
   Receiver ready. My MAC: AA:BB:CC:DD:EE:FF
   Listening for encrypted commands (payload-only).
   ```

### 3) Flash the **ESP8266 sender**
1. Select **Board:** your ESP8266 (e.g., “NodeMCU 1.0 (ESP‑12E Module)”).  
2. Update `receiverMac` to the ESP32 MAC you saw earlier.  
3. Flash `esp_now_tra_enc_esp8266.ino`.  
4. Open Serial Monitor @ **115200**; sample output:
   ```
   Sender ready. My MAC: 24:6F:28:12:34:56
   Dest MAC: AA:BB:CC:DD:EE:FF
   Sent seq=1 cmd=OPEN -> queued
   Send status to AA:BB:CC:DD:EE:FF -> OK
   ```

### 4) Receiver output when OK
```
RX OK from 24:6F:28:12:34:56 | seq=1 | cmd=1
```

---

## 🔧 Troubleshooting

**“Drop: GCM auth fail from …”** on the receiver usually means one of:
- **Key mismatch** (`APP_KEY[32]` differs).
- **AAD mismatch:** Sender uses its **MAC as AAD**. If the packet is forwarded/relayed (or the sender MAC changes), the receiver’s `info->src_addr` won’t match — **auth fails by design**.
- **Bad length/struct mismatch:** Receiver expects `sizeof(EncPacket)`. Keep `packed` layout identical.
- **Corrupted packet** (radio noise / peer not added correctly).
- **Nonce reuse:** Extremely unlikely with `os_random()` but catastrophic if it happens. Avoid ever reusing a `(key, nonce)` pair.
- **Wrong peer MAC in sender:** Use the ESP32 **STA MAC**.  
- **Channels:** Using `esp_now_add_peer(..., channel=0)` lets ESP‑NOW pick current channel. If you join an AP, ensure both devices are on the **same channel** or set a fixed one explicitly.

**Sender shows “ESP‑NOW init failed”**
- Ensure **WIFI_STA** mode and disconnected from AP initially:
  ```c
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  ```

**No prints / gibberish**
- Serial monitor baud must be **115200**.

---

## 🧩 Extending the Demo

- **Replay protection:** Track the largest `seq` per sender; drop frames with `seq <= last_seen`.
- **Multi‑byte commands:** Replace `ct` with an array and encrypt arbitrary payloads.
- **Actuation:** Map `cmd` to `pulseRelay()`/GPIO control with safety interlocks & timeout.
- **Provisioning:** Move `APP_KEY` out of source; e.g., derive at install‑time or store in NVS, or OTA provision via a secure channel.

---

## ⚠️ Security Notes (Production)

- Use **unique keys per device** or per fleet.
- Consider a **deterministic nonce scheme** (MAC || seq || random) and **persist `seq`** across reboots to avoid reuse.
- Never log secrets; never commit secrets to source control.
- Add **rate‑limit**, **tamper detection**, and **audit logs** if controlling real hardware.

---

## 📜 License

MIT — do what you want, but no warranty. See `LICENSE` if you add one.

---

## 🙌 Credits

- **ESP8266 BearSSL** (`br_aes_ct_ctr_*`, `br_gcm_*`)
- **ESP32 mbedTLS** (`mbedtls_gcm_*`)
- @dabare, for the original sketches and packet design. :)

