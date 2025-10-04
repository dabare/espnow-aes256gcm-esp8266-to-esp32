// receiver_payload_aesgcm.ino
// Arduino-ESP32 core 3.x (IDF 5.x)

#include <esp_now.h>
#include <WiFi.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>

static const uint8_t APP_KEY[32] = {
  0x5D,0x2A,0x9B,0x71,0x41,0xC8,0x0E,0x54,0xA9,0xF2,0x60,0x1C,0xBE,0x88,0x42,0x13,
  0x90,0x7F,0xCD,0x50,0x21,0xDA,0xFF,0x40,0xB1,0x4A,0x88,0x58,0xFF,0x66,0x2E,0xDD
};

#define PACKED __attribute__((packed))
struct PACKED EncPacket {
  uint32_t seq;        // little-endian
  uint8_t  nonce[12];  // GCM nonce (96-bit)
  uint8_t  ct;         // ciphertext of single command byte
  uint8_t  tag[16];    // GCM tag
};

static void macToStr(const uint8_t mac[6], char out[18]) {
  snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static bool aes256gcm_decrypt(
  const uint8_t key[32],
  const uint8_t iv[12], size_t iv_len,
  const uint8_t *aad, size_t aad_len,
  const uint8_t *ct, size_t ct_len,
  const uint8_t tag[16],
  uint8_t *out_plain) 
{
  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);
  int ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
  if (ret != 0) { mbedtls_gcm_free(&gcm); return false; }

  // mbedtls_gcm_auth_decrypt returns 0 on success
  ret = mbedtls_gcm_auth_decrypt(&gcm,
                                ct_len,
                                iv, iv_len,
                                aad, aad_len,
                                tag, 16,
                                ct, out_plain);
  mbedtls_gcm_free(&gcm);
  return ret == 0;
}


void OnDataRecv(const esp_now_recv_info_t* info, const uint8_t* incomingData, int len) {
  // Expect EncPacket size
  if (len != (int)sizeof(EncPacket)) {
    Serial.printf("Drop: unexpected len=%d\n", len);
    return;
  }
  EncPacket pkt;
  memcpy(&pkt, incomingData, sizeof(pkt));

  // Convert MAC to string key
  char macStr[18];
  macToStr(info->src_addr, macStr);

  // AAD = sender MAC (6 bytes)
  const uint8_t* aad = info->src_addr;
  const size_t aad_len = 6;

  // Decrypt: ciphertext is single byte (pkt.ct)
  uint8_t plain[1];
  bool ok = aes256gcm_decrypt(APP_KEY, pkt.nonce, sizeof(pkt.nonce),
                              aad, aad_len,
                              &pkt.ct, 1,
                              pkt.tag, plain);
  if (!ok) {
    Serial.printf("Drop: GCM auth fail from %s\n", macStr);
    return;
  }

  // Extract seq (already in pkt.seq). Ensure endianness: assume sender packs little-endian
  uint32_t seq = pkt.seq;

  uint8_t cmd = plain[0]; // 1=open, 0=close
  Serial.printf("RX OK from %s | seq=%lu | cmd=%lu\n", macStr, (unsigned long)seq, cmd);
}

void setup() {
  Serial.begin(115200);
  Serial.println("Starting");
  WiFi.mode(WIFI_STA);

  if (esp_now_init() != ESP_OK) {
    Serial.println("ESP-NOW init failed");
    return;
  }

  // Register receive cb (IDF5 signature)
  esp_now_register_recv_cb(OnDataRecv);

  Serial.print("Receiver ready. My MAC: "); Serial.println(WiFi.macAddress());
  Serial.println("Listening for encrypted commands (payload-only).");
}

void loop() {
  // all work in callback
  delay(1000);
}
