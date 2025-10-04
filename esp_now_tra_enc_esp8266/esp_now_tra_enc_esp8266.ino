// ─────────────────────────────────────────────────────────────────────────────
// ESP8266 sender with AES-256-GCM payload encryption over ESP-NOW
//  • Uses BearSSL (built into ESP8266 core) for AES-GCM
//  • Packet layout is identical to your ESP32 version
//  • Unencrypted ESP-NOW link; only payload is encrypted
// ─────────────────────────────────────────────────────────────────────────────

#include <Arduino.h>
#include <ESP8266WiFi.h>
#include <espnow.h>   

extern "C" {
  #include <bearssl/bearssl_aead.h>
  #include <bearssl/bearssl_block.h>
}

extern "C" {
  #include <user_interface.h>
}

// ── Shared 32-byte app key (same as receiver) ────────────────────────────────
static const uint8_t APP_KEY[32] = {
  0x5D,0x2A,0x9B,0x71,0x41,0xC8,0x0E,0x54,0xA9,0xF2,0x60,0x1C,0xBE,0x88,0x42,0x13,
  0x90,0x7F,0xCD,0x50,0x21,0xDA,0xFF,0x40,0xB1,0x4A,0x88,0x58,0xFF,0x66,0x2E,0xDD
};

// ── Receiver MAC (unicast) ───────────────────────────────────────────────────
// Set this to your receiver's STA MAC
uint8_t receiverMac[6] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE };

// ── Packet layout (same as receiver expects) ─────────────────────────────────
#define PACKED __attribute__((packed))
struct PACKED EncPacket {
  uint32_t seq;       // little-endian
  uint8_t  nonce[12]; // 96-bit IV for GCM
  uint8_t  ct;        // ciphertext (1 byte plaintext)
  uint8_t  tag[16];   // 128-bit auth tag
};

// ── Utilities ────────────────────────────────────────────────────────────────
static void printMac(const uint8_t mac[6]) {
  char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);
  Serial.println(buf);
}

static bool aes256gcm_encrypt(
  const uint8_t key[32],
  const uint8_t iv[12], size_t iv_len,
  const uint8_t *aad, size_t aad_len,
  const uint8_t *in, size_t in_len,
  uint8_t *out_ct,
  uint8_t out_tag[16])
{
  // 1) Build AES-CTR keyschedule (choose one backend that links for you)
  br_aes_ct_ctr_keys ks;                               // or br_aes_small_ctr_keys
  br_aes_ct_ctr_init(&ks, key, 32);                    // 32 = bytes (AES-256)

  // 2) Init GCM with pointer-to-pointer to the CTR vtable + GHASH impl
  br_gcm_context gc;
  br_gcm_init(&gc, (const br_block_ctr_class **)&ks, &br_ghash_ctmul32);

  // 3) Nonce / AAD / encrypt / tag (standard GCM flow)
  br_gcm_reset(&gc, iv, iv_len);
  if (aad && aad_len) br_gcm_aad_inject(&gc, aad, aad_len);
  br_gcm_flip(&gc);

  uint8_t tmp[32];
  if (in_len > sizeof(tmp)) return false;
  memcpy(tmp, in, in_len);

  br_gcm_run(&gc, 1 /*encrypt*/, tmp, in_len);
  br_gcm_get_tag(&gc, out_tag);

  memcpy(out_ct, tmp, in_len);
  return true;
}


volatile uint32_t g_seq = 0;

// ESP-NOW send callback
void onDataSent(uint8_t *mac, uint8_t status) {
  Serial.print("Send status to ");
  printMac(mac);
  Serial.print(" -> ");
  Serial.println(status == 0 ? "OK" : "FAIL");
}

void setup() {
  Serial.begin(115200);
  delay(200);

  // Station mode is required for ESP-NOW on ESP8266
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();  // ensure no AP connection interferes

  // Init ESP-NOW
  if (esp_now_init() != 0) {
    Serial.println("ESP-NOW init failed");
    return;
  }
  esp_now_set_self_role(ESP_NOW_ROLE_CONTROLLER);
  esp_now_register_send_cb(onDataSent);

  // Add peer (unencrypted ESP-NOW link; we're encrypting payload only)
  if (esp_now_add_peer(receiverMac, ESP_NOW_ROLE_SLAVE, 0 /*channel 0:any*/, NULL, 0) != 0) {
    Serial.println("Failed to add peer (check MAC and that peer is in STA mode)");
  }

  uint8_t myMac[6];
  wifi_get_macaddr(STATION_IF, myMac);
  Serial.print("Sender ready. My MAC: "); printMac(myMac);
  Serial.print("Dest MAC: "); printMac(receiverMac);
}

void loop() {
  EncPacket pkt;
  pkt.seq = ++g_seq; // monotonic counter (little-endian as written)

  // 96-bit random nonce. os_random() returns 32-bit HW RNG.
  // GCM requires NONCE UNIQUENESS per (key). Do NOT reuse.
  for (int i = 0; i < 12; i += 4) {
    uint32_t r = os_random();
    memcpy(&pkt.nonce[i], &r, 4);
  }

  // Single-byte plaintext command (1=open, 0=close)
  const uint8_t plain = (uint8_t)2;

  // AAD = sender MAC (binds ciphertext to source address)
  uint8_t selfMac[6];
  wifi_get_macaddr(STATION_IF, selfMac);

  // Encrypt
  if (!aes256gcm_encrypt(APP_KEY,
                         pkt.nonce, sizeof(pkt.nonce),
                         selfMac, sizeof(selfMac),
                         &plain, 1,
                         &pkt.ct, pkt.tag)) {
    Serial.println("GCM encrypt failed");
    delay(1000);
    return;
  }

  // Send packet over ESP-NOW
  uint8_t result = esp_now_send(receiverMac, (uint8_t*)&pkt, sizeof(pkt));
  Serial.printf("Sent seq=%lu cmd=%s -> %s\n",
                (unsigned long)pkt.seq, plain ? "OPEN" : "CLOSE",
                result == 0 ? "queued" : "error");

  delay(5000);
}
