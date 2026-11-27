/*
 * Intelligent Industrial IoT Threat Detection & Condition Monitoring Platform
 * ESP32 Edge Telemetry, Local IP Web Dashboard & Alarm Firmware (4-Component Edition)
 *
 * Connected Hardware:
 *   1. ESP32-WROOM-32 (DevKit V1)
 *   2. Digital Flame Sensor Module (DO)     -> GPIO 27 (Active LOW when flame detected)
 *   3. SW-420 Vibration Sensor Module (DO)  -> GPIO 25 (Digital Interrupt)
 *   4. ACS712 Hall-Effect Current Sensor    -> GPIO 34 (ADC1_CH6, Wi-Fi safe input)
 *   5. Active Buzzer Module                 -> GPIO 26 (Digital Alarm Output)
 *
 * Features:
 *   - Built-in ESP32 Local IP Web Server at http://<ESP32_IP>/ (works standalone!)
 *   - Direct Wi-Fi HTTPS POST telemetry to Render Backend (/api/telemetry)
 *   - Optional MQTT Publish/Subscribe (set ENABLE_MQTT to true if using a broker)
 *
 * Required Arduino Libraries:
 *   - ArduinoJson (Benoit Blanchon)
 *   - (Optional) PubSubClient (only if ENABLE_MQTT is set to true)
 */

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <WebServer.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>

// Set to true ONLY if you are also running an MQTT Broker (e.g., Mosquitto)
#define ENABLE_MQTT false
#if ENABLE_MQTT
  #include <PubSubClient.h>
#endif

// ======================== PIN DEFINITIONS ========================
#define PIN_FLAME_DO          27   // Digital Flame Sensor DO pin
#define PIN_VIBRATION_SW420   25   // SW-420 Vibration Sensor DO pin (Interrupt)
#define PIN_CURRENT_ACS712    34   // ACS712 OUT pin (ADC1_CH6 - works alongside Wi-Fi)
#define PIN_BUZZER            26   // Active Buzzer S / + pin

// Most LM393 digital flame modules pull DO LOW when flame is detected.
// Set to false if your module outputs HIGH when flame is detected.
#define FLAME_ACTIVE_LOW      true

// Set to true for standard active-HIGH buzzer, false for low-level trigger modules
#define BUZZER_ACTIVE_HIGH    true

// ==================== WI-FI & BACKEND CONFIG ====================
// NOTE: ESP32 only supports 2.4 GHz Wi-Fi. Ensure your phone hotspot is set to 2.4 GHz.
const char* WIFI_SSID     = "Nothing Phone (3a)_2505";
const char* WIFI_PASSWORD = "praveen DSP";

// Render Cloud Backend URL (HTTPS)
const char* TELEMETRY_URL = "https://motor-z7gy.onrender.com/api/telemetry";
const char* NODE_ID       = "NODE_ESP32_01";

#if ENABLE_MQTT
const char* MQTT_BROKER     = "10.140.96.52";
const int   MQTT_PORT       = 1883;
const char* MQTT_CLIENT_ID  = "ESP32_Sensor_Node_01";
const char* TOPIC_TELEMETRY = "factory/iiot/node_01/telemetry";
const char* TOPIC_CONTROL   = "factory/iiot/node_01/control";
#endif

// ==================== SENSOR CALIBRATION ====================
// ACS712 sensitivity:
//   ACS712-05B (5A)  = 0.185 V/A
//   ACS712-20A (20A) = 0.100 V/A
//   ACS712-30A (30A) = 0.066 V/A
const float ACS712_SENSITIVITY     = 0.185;
// Voltage divider factor if stepping 5V ACS712 output down to 3.3V:
//   Direct 3.3V / no divider = 1.0
//   10k + 20k divider (2/3)  = 1.5
//   10k + 10k divider (1/2)  = 2.0
const float CURRENT_DIVIDER_SCALE  = 1.5;
const float ADC_REF_VOLTAGE        = 3.3;
const int   ADC_RESOLUTION         = 4095;
float acsZeroVoltage               = 1.65; // Auto-calibrated at startup

// ==================== ALARM THRESHOLDS ====================
int   vibWarnThreshold     = 15;    // SW-420 pulses/sec
int   vibCritThreshold     = 40;    // SW-420 pulses/sec
float currentWarnThreshold = 2.5;   // Amps
float currentCritThreshold = 3.5;   // Amps

// ======================= OBJECT INSTANCES =======================
WebServer localWebServer(80);
WiFiClient espClient;
#if ENABLE_MQTT
PubSubClient mqttClient(espClient);
#endif

// ==================== RUNTIME STATE ====================
volatile unsigned long vibPulseCounter  = 0;
volatile unsigned long lastVibIsrMicros = 0;

bool  latestFlameDetected = false;
bool  latestVibDetected   = false;
unsigned long latestVibPulses = 0;
float latestCurrentAmps   = 0.0;

bool buzzerMuted       = false;
bool buzzerManualForce = false;
bool buzzerTestActive  = false;
unsigned long buzzerTestUntilMs = 0;
bool buzzerOutputState = false;
String alarmReason     = "Standby";

unsigned long lastTelemetryMs  = 0;
unsigned long lastWiFiRetryMs  = 0;
unsigned long lastBuzzerTickMs = 0;
bool beepPhase                 = false;
unsigned long packetSequence   = 0;

const unsigned long TELEMETRY_INTERVAL_MS  = 1000;
const unsigned long WIFI_RETRY_INTERVAL_MS = 10000;

// ==================== EMBEDDED LOCAL IP WEB PAGE ====================
const char LOCAL_HTML_PAGE[] PROGMEM = R"rawliteral(
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ESP32 Local Flame, Vibration &amp; Current Monitor</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
  body { background: #060b16; color: #e2e8f0; padding: 18px; max-width: 920px; margin: 0 auto; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; padding-bottom: 14px; border-bottom: 1px solid #1e293b; margin-bottom: 18px; }
  h1 { font-size: 1.2rem; color: #fff; }
  .sub { font-size: 0.78rem; color: #94a3b8; margin-top: 2px; }
  .pill { padding: 5px 11px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; background: #0f172a; border: 1px solid #334155; color: #38bdf8; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .card { background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 14px; }
  .label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; }
  .val { font-size: 1.7rem; font-weight: 800; margin: 8px 0 4px; font-family: ui-monospace, monospace; }
  .status { font-size: 0.78rem; font-weight: 600; }
  .ok { color: #34d399; } .warn { color: #fbbf24; } .crit { color: #f87171; }
  .panel { background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 16px; margin-bottom: 16px; }
  .panel h2 { font-size: 0.9rem; text-transform: uppercase; letter-spacing: 0.04em; color: #cbd5e1; margin-bottom: 12px; }
  .btns { display: flex; flex-wrap: wrap; gap: 10px; }
  button { border: 1px solid #334155; background: #1e293b; color: #f8fafc; padding: 9px 14px; border-radius: 8px; font-size: 0.82rem; font-weight: 600; cursor: pointer; }
  button:hover { background: #334155; }
  .btn-test { background: #0284c7; border-color: #0ea5e9; }
  .btn-on { background: #dc2626; border-color: #ef4444; }
  .btn-mute { background: #d97706; border-color: #f59e0b; }
  .btn-reset { background: #059669; border-color: #10b981; }
  .meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; font-size: 0.8rem; color: #94a3b8; }
  .meta b { color: #e2e8f0; font-family: ui-monospace, monospace; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>ESP32 Local IP Sensor &amp; Alarm Monitor</h1>
      <div class="sub">Direct Hardware Web Page (Flame + SW-420 Vibration + ACS712 Current + Active Buzzer)</div>
    </div>
    <div class="pill" id="live-pill">Connecting...</div>
  </header>

  <div class="grid">
    <div class="card">
      <div class="label">Flame Sensor (DO · GPIO 27)</div>
      <div class="val ok" id="f-val">CLEAR</div>
      <div class="status ok" id="f-state">No Flame Detected</div>
    </div>
    <div class="card">
      <div class="label">Vibration (SW-420 · GPIO 25)</div>
      <div class="val" id="v-val">0 pps</div>
      <div class="status ok" id="v-state">IDLE</div>
    </div>
    <div class="card">
      <div class="label">Current (ACS712 · GPIO 34)</div>
      <div class="val" id="c-val">0.00 A</div>
      <div class="status ok" id="c-state">Normal</div>
    </div>
    <div class="card">
      <div class="label">Active Buzzer (GPIO 26)</div>
      <div class="val ok" id="b-val">STANDBY</div>
      <div class="status ok" id="b-reason">Standby</div>
    </div>
  </div>

  <div class="panel">
    <h2>Buzzer &amp; Alarm Controls</h2>
    <div class="btns">
      <button class="btn-test" onclick="sendCmd('BUZZER_TEST')">Test Buzzer (1.5s)</button>
      <button class="btn-on" onclick="sendCmd('BUZZER_ON')">Force Alarm ON</button>
      <button class="btn-mute" onclick="sendCmd('BUZZER_MUTE')">Mute Buzzer</button>
      <button class="btn-reset" onclick="sendCmd('RESET_ALARM')">Unmute / Reset</button>
    </div>
  </div>

  <div class="panel">
    <h2>ESP32 Node &amp; Wi-Fi Details</h2>
    <div class="meta">
      <div>Node ID: <b id="m-node">--</b></div>
      <div>Local IP: <b id="m-ip">--</b></div>
      <div>Wi-Fi RSSI: <b id="m-rssi">-- dBm</b></div>
      <div>Uptime: <b id="m-up">0s</b></div>
      <div>Packets: <b id="m-seq">0</b></div>
    </div>
  </div>

<script>
async function refreshStatus() {
  try {
    const res = await fetch('/api/status');
    const d = await res.json();
    document.getElementById('live-pill').textContent = 'ESP32 Live (1Hz)';

    const fv = document.getElementById('f-val');
    const fs = document.getElementById('f-state');
    if (d.flameDetected) {
      fv.textContent = 'FIRE!';
      fv.className = 'val crit';
      fs.textContent = 'FLAME DETECTED!';
      fs.className = 'status crit';
    } else {
      fv.textContent = 'CLEAR';
      fv.className = 'val ok';
      fs.textContent = 'No Flame Detected';
      fs.className = 'status ok';
    }

    document.getElementById('v-val').textContent = d.vibrationPulses + ' pps';
    const vs = document.getElementById('v-state');
    vs.textContent = d.vibrationPulses >= 40 ? 'CRITICAL SHOCK' : (d.vibrationDetected ? 'VIBRATING' : 'IDLE');
    vs.className = 'status ' + (d.vibrationPulses >= 40 ? 'crit' : (d.vibrationDetected ? 'warn' : 'ok'));

    document.getElementById('c-val').textContent = Number(d.current).toFixed(2) + ' A';
    const cs = document.getElementById('c-state');
    cs.textContent = d.current >= 3.5 ? 'OVERCURRENT!' : (d.current >= 2.5 ? 'Elevated' : 'Normal');
    cs.className = 'status ' + (d.current >= 3.5 ? 'crit' : (d.current >= 2.5 ? 'warn' : 'ok'));

    const bv = document.getElementById('b-val');
    bv.textContent = d.buzzerMuted ? 'MUTED' : (d.buzzerActive ? 'SOUNDING' : 'STANDBY');
    bv.className = 'val ' + (d.buzzerActive ? 'crit' : (d.buzzerMuted ? 'warn' : 'ok'));
    document.getElementById('b-reason').textContent = d.alarmReason || 'Standby';

    document.getElementById('m-node').textContent = d.node_id;
    document.getElementById('m-ip').textContent = d.ip;
    document.getElementById('m-rssi').textContent = d.rssi + ' dBm';
    document.getElementById('m-up').textContent = d.uptimeSec + 's';
    document.getElementById('m-seq').textContent = d.seq;
  } catch (e) {
    document.getElementById('live-pill').textContent = 'Reconnecting...';
  }
}

async function sendCmd(cmd) {
  await fetch('/api/cmd?c=' + encodeURIComponent(cmd), { method: 'POST' });
  refreshStatus();
}

setInterval(refreshStatus, 1000);
refreshStatus();
</script>
</body>
</html>
)rawliteral";

// ==================== VIBRATION ISR ====================
void IRAM_ATTR onVibrationPulse() {
  unsigned long nowMicros = micros();
  // 2ms debounce filter to reject electrical spikes
  if (nowMicros - lastVibIsrMicros >= 2000) {
    vibPulseCounter++;
    lastVibIsrMicros = nowMicros;
  }
}

// ==================== BUZZER CONTROL ====================
void writeBuzzerPin(bool on) {
  buzzerOutputState = on;
  if (BUZZER_ACTIVE_HIGH) {
    digitalWrite(PIN_BUZZER, on ? HIGH : LOW);
  } else {
    digitalWrite(PIN_BUZZER, on ? LOW : HIGH);
  }
}

void updateBuzzerPattern(bool criticalAlarm, bool warningAlarm) {
  unsigned long now = millis();

  if (buzzerTestActive) {
    if (now < buzzerTestUntilMs) {
      writeBuzzerPin(true);
      alarmReason = "Manual Buzzer Test";
      return;
    } else {
      buzzerTestActive = false;
    }
  }

  if (buzzerMuted) {
    writeBuzzerPin(false);
    return;
  }

  if (buzzerManualForce) {
    writeBuzzerPin(true);
    alarmReason = "Manual Operator Override";
    return;
  }

  if (criticalAlarm) {
    // Fast urgent pulse (200ms ON / 200ms OFF)
    if (now - lastBuzzerTickMs >= 200) {
      lastBuzzerTickMs = now;
      beepPhase = !beepPhase;
      writeBuzzerPin(beepPhase);
    }
  } else if (warningAlarm) {
    // Slow warning pulse (250ms ON / 1250ms OFF)
    unsigned long interval = beepPhase ? 250 : 1250;
    if (now - lastBuzzerTickMs >= interval) {
      lastBuzzerTickMs = now;
      beepPhase = !beepPhase;
      writeBuzzerPin(beepPhase);
    }
  } else {
    beepPhase = false;
    writeBuzzerPin(false);
    alarmReason = "Standby";
  }
}

void applyCommand(const char* cmd) {
  if (!cmd || strlen(cmd) == 0) return;

  if (strcmp(cmd, "BUZZER_MUTE") == 0) {
    buzzerMuted = true;
    buzzerManualForce = false;
    buzzerTestActive = false;
    writeBuzzerPin(false);
    Serial.println("[CMD] Buzzer MUTED");
  } else if (strcmp(cmd, "BUZZER_UNMUTE") == 0) {
    buzzerMuted = false;
    Serial.println("[CMD] Buzzer UNMUTED");
  } else if (strcmp(cmd, "BUZZER_ON") == 0) {
    buzzerMuted = false;
    buzzerManualForce = true;
    writeBuzzerPin(true);
    Serial.println("[CMD] Buzzer FORCED ON");
  } else if (strcmp(cmd, "BUZZER_OFF") == 0) {
    buzzerManualForce = false;
    buzzerTestActive = false;
    writeBuzzerPin(false);
    Serial.println("[CMD] Buzzer FORCED OFF");
  } else if (strcmp(cmd, "BUZZER_TEST") == 0) {
    buzzerMuted = false;
    buzzerTestActive = true;
    buzzerTestUntilMs = millis() + 1500;
    writeBuzzerPin(true);
    Serial.println("[CMD] Buzzer TEST (1.5s)");
  } else if (strcmp(cmd, "RESET_ALARM") == 0) {
    buzzerMuted = false;
    buzzerManualForce = false;
    buzzerTestActive = false;
    writeBuzzerPin(false);
    alarmReason = "Standby";
    Serial.println("[CMD] Alarm state RESET");
  }
}

// ==================== SENSOR READERS ====================
bool readFlameDetected() {
  int raw = digitalRead(PIN_FLAME_DO);
  return FLAME_ACTIVE_LOW ? (raw == LOW) : (raw == HIGH);
}

void calibrateCurrentZero() {
  Serial.print("[CAL] Calibrating ACS712 zero-current baseline...");
  long sum = 0;
  const int samples = 200;
  for (int i = 0; i < samples; i++) {
    sum += analogRead(PIN_CURRENT_ACS712);
    delay(2);
  }
  float avgRaw = sum / (float)samples;
  acsZeroVoltage = (avgRaw / (float)ADC_RESOLUTION) * ADC_REF_VOLTAGE;
  Serial.printf(" Done (zero V = %.3f V)\n", acsZeroVoltage);
}

float readCurrentAmps() {
  const int samples = 100;
  double sqSum = 0.0;
  double dcSum = 0.0;

  for (int i = 0; i < samples; i++) {
    int raw = analogRead(PIN_CURRENT_ACS712);
    float pinV = (raw / (float)ADC_RESOLUTION) * ADC_REF_VOLTAGE;
    float deltaV = (pinV - acsZeroVoltage) * CURRENT_DIVIDER_SCALE;
    dcSum += deltaV;
    sqSum += (double)(deltaV * deltaV);
    delayMicroseconds(200);
  }

  float rmsVoltage = sqrt(sqSum / samples);
  float meanVoltage = fabs(dcSum / samples);
  float effectiveV = max(rmsVoltage, meanVoltage);
  float amps = effectiveV / ACS712_SENSITIVITY;

  if (amps < 0.05) {
    amps = 0.0;
  }
  return amps;
}

String buildTelemetryJson() {
  StaticJsonDocument<512> doc;
  doc["node_id"]           = NODE_ID;
  doc["seq"]               = packetSequence;
  doc["uptimeSec"]         = millis() / 1000;
  doc["flameDetected"]     = latestFlameDetected;
  doc["vibrationDetected"] = latestVibDetected;
  doc["vibrationPulses"]   = latestVibPulses;
  doc["current"]           = round(latestCurrentAmps * 100.0) / 100.0;
  doc["buzzerActive"]      = buzzerOutputState;
  doc["buzzerMuted"]       = buzzerMuted;
  doc["alarmReason"]       = alarmReason;
  doc["rssi"]              = (WiFi.status() == WL_CONNECTED) ? WiFi.RSSI() : -99;
  doc["ip"]                = (WiFi.status() == WL_CONNECTED) ? WiFi.localIP().toString() : "0.0.0.0";

  String out;
  serializeJson(doc, out);
  return out;
}

// ==================== LOCAL IP WEB SERVER ROUTES ====================
void setupLocalWebServer() {
  localWebServer.on("/", HTTP_GET, []() {
    localWebServer.send_P(200, "text/html", LOCAL_HTML_PAGE);
  });

  localWebServer.on("/api/status", HTTP_GET, []() {
    localWebServer.sendHeader("Access-Control-Allow-Origin", "*");
    localWebServer.send(200, "application/json", buildTelemetryJson());
  });

  localWebServer.on("/api/cmd", HTTP_POST, []() {
    String cmd = localWebServer.hasArg("c") ? localWebServer.arg("c") : "";
    applyCommand(cmd.c_str());
    localWebServer.sendHeader("Access-Control-Allow-Origin", "*");
    localWebServer.send(200, "application/json", "{\"status\":\"ok\"}");
  });

  localWebServer.begin();
  Serial.print("[WEB] Local ESP32 Web Page active at: http://");
  Serial.print(WiFi.localIP());
  Serial.println("/");
}

// ==================== WI-FI & TRANSPORT ====================
void connectWifi() {
  if (WiFi.status() == WL_CONNECTED) return;
  Serial.printf("[WIFI] Connecting to SSID: \"%s\" ...\n", WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 24) {
    delay(500);
    Serial.print(".");
    attempts++;
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("[WIFI] Connected! ESP32 Local IP: ");
    Serial.println(WiFi.localIP());
    Serial.printf("[WIFI] RSSI: %d dBm\n", WiFi.RSSI());
    setupLocalWebServer();
  } else {
    Serial.println("[WIFI] Connection failed. Check 2.4GHz hotspot & password. Retrying later.");
  }
}

#if ENABLE_MQTT
void onMqttMessage(char* topic, byte* payload, unsigned int length) {
  StaticJsonDocument<384> doc;
  if (deserializeJson(doc, payload, length)) return;
  applyCommand(doc["command"] | "");
}

void connectMqtt() {
  if (mqttClient.connected()) return;
  if (mqttClient.connect(MQTT_CLIENT_ID)) {
    Serial.println("[MQTT] Connected to broker!");
    mqttClient.subscribe(TOPIC_CONTROL);
  }
}
#endif

void postTelemetryHttp(const String& jsonPayload) {
  if (WiFi.status() != WL_CONNECTED) return;

  WiFiClientSecure secureClient;
  secureClient.setInsecure();

  HTTPClient http;
  http.begin(secureClient, TELEMETRY_URL);
  http.setTimeout(5000);
  http.addHeader("Content-Type", "application/json");

  int httpCode = http.POST(jsonPayload);
  if (httpCode > 0) {
    if (httpCode == HTTP_CODE_OK) {
      String response = http.getString();
      StaticJsonDocument<512> respDoc;
      if (!deserializeJson(respDoc, response)) {
        const char* pendingCmd = respDoc["pending_command"] | "";
        applyCommand(pendingCmd);

        if (respDoc.containsKey("thresholds")) {
          JsonObject th = respDoc["thresholds"];
          vibWarnThreshold     = th["vibWarn"]     | vibWarnThreshold;
          vibCritThreshold     = th["vibCrit"]     | vibCritThreshold;
          currentWarnThreshold = th["currentWarn"] | currentWarnThreshold;
          currentCritThreshold = th["currentCrit"] | currentCritThreshold;
        }
      }
    } else {
      Serial.printf("[HTTP] Backend returned status %d\n", httpCode);
    }
  } else {
    Serial.printf("[HTTP] POST failed (%s). Local ESP32 web page still active at http://%s/\n",
                  http.errorToString(httpCode).c_str(), WiFi.localIP().toString().c_str());
  }
  http.end();
}

// ==================== SETUP ====================
void setup() {
  Serial.begin(115200);
  delay(800);
  Serial.println("\n=== Intelligent IIoT 4-Component Sensor & Alarm Node ===");

  pinMode(PIN_FLAME_DO, INPUT_PULLUP);
  pinMode(PIN_VIBRATION_SW420, INPUT);
  pinMode(PIN_CURRENT_ACS712, INPUT);
  pinMode(PIN_BUZZER, OUTPUT);
  writeBuzzerPin(false);

  // Brief startup beep (150ms) to verify buzzer wiring
  writeBuzzerPin(true);
  delay(150);
  writeBuzzerPin(false);

  // Attach SW-420 vibration pulse interrupt
  attachInterrupt(digitalPinToInterrupt(PIN_VIBRATION_SW420), onVibrationPulse, RISING);

  // Calibrate ACS712 zero-current ADC baseline
  calibrateCurrentZero();

  // Connect to Wi-Fi and start Local IP Web Server
  connectWifi();

#if ENABLE_MQTT
  mqttClient.setServer(MQTT_BROKER, MQTT_PORT);
  mqttClient.setCallback(onMqttMessage);
#endif

  Serial.println("=== Setup Complete: Streaming Telemetry ===");
}

// ==================== MAIN LOOP ====================
void loop() {
  unsigned long now = millis();

  // Maintain Wi-Fi connection without blocking sensor alarms
  if (WiFi.status() != WL_CONNECTED) {
    if (now - lastWiFiRetryMs >= WIFI_RETRY_INTERVAL_MS) {
      lastWiFiRetryMs = now;
      connectWifi();
    }
  } else {
    // Serve Local IP Web Page requests
    localWebServer.handleClient();
  }

#if ENABLE_MQTT
  if (WiFi.status() == WL_CONNECTED) {
    if (!mqttClient.connected()) connectMqtt();
    mqttClient.loop();
  }
#endif

  // Read & publish at 1 Hz
  static bool lastCritical = false;
  static bool lastWarning  = false;

  if (now - lastTelemetryMs >= TELEMETRY_INTERVAL_MS) {
    lastTelemetryMs = now;
    packetSequence++;

    // 1. Read Digital Flame Sensor (DO)
    latestFlameDetected = readFlameDetected();

    // 2. Read SW-420 vibration pulses over the last 1s window
    noInterrupts();
    unsigned long pulses = vibPulseCounter;
    vibPulseCounter = 0;
    interrupts();
    latestVibPulses   = pulses;
    latestVibDetected = (digitalRead(PIN_VIBRATION_SW420) == HIGH) || (pulses > 0);

    // 3. Read ACS712 current sensor
    latestCurrentAmps = readCurrentAmps();

    // 4. Evaluate local safety thresholds for buzzer alarm
    lastCritical = false;
    lastWarning  = false;

    if (latestFlameDetected) {
      lastCritical = true;
      alarmReason = "CRITICAL: Flame Detected!";
    } else if ((int)latestVibPulses >= vibCritThreshold) {
      lastCritical = true;
      alarmReason = "Critical Vibration Shock";
    } else if (latestCurrentAmps >= currentCritThreshold) {
      lastCritical = true;
      alarmReason = "Critical Overcurrent Surge";
    } else if ((int)latestVibPulses >= vibWarnThreshold) {
      lastWarning = true;
      alarmReason = "Vibration Warning";
    } else if (latestCurrentAmps >= currentWarnThreshold) {
      lastWarning = true;
      alarmReason = "Elevated Current Load";
    }

    String payload = buildTelemetryJson();
    postTelemetryHttp(payload);

#if ENABLE_MQTT
    if (mqttClient.connected()) {
      mqttClient.publish(TOPIC_TELEMETRY, payload.c_str());
    }
#endif

    Serial.printf("[#%lu] Flame: %s | Vib: %lu pps (%s) | Current: %.2fA | Buzzer: %s (%s) | Web: http://%s/\n",
                  packetSequence,
                  latestFlameDetected ? "FIRE!" : "CLEAR",
                  latestVibPulses,
                  latestVibDetected ? "TRIG" : "IDLE",
                  latestCurrentAmps,
                  buzzerOutputState ? "ON" : (buzzerMuted ? "MUTED" : "OFF"),
                  alarmReason.c_str(),
                  WiFi.localIP().toString().c_str());
  }

  // Non-blocking buzzer pattern update
  updateBuzzerPattern(lastCritical, lastWarning);
}
