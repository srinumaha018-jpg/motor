# Intelligent Industrial IoT Threat Detection & 4-Sensor Alarm Platform

[![Architecture](https://img.shields.io/badge/Architecture-Industry%204.0-blue.svg)](#)
[![Hardware ESP32](https://img.shields.io/badge/Hardware-ESP32%20WROOM--32-red.svg)](#)
[![Cyber Defense](https://img.shields.io/badge/Cyber%20Dataset-Edge--IIoTset-purple.svg)](#)
[![Status](https://img.shields.io/badge/Deployment-Ready-brightgreen.svg)](#)

A cyber-physical Industrial Internet of Things (IIoT) platform combining **4-channel ESP32 sensor & buzzer monitoring** (Vibration, Heat, Current, Active Buzzer) with **Edge-IIoTset Cyber Threat Detection** and a **dual web interface**:
1. **Built-in ESP32 Local IP Web Page** (`http://<ESP32_IP>/`) — works directly on your Wi-Fi hotspot without any PC server.
2. **Unified SCADA Web Dashboard & Python FastAPI Backend** (`http://10.140.96.52:8080/`) — live charts, fault risk matrix, RUL estimation, and cyber attack classification.

---

## 🏗️ Architecture Overview

```
+-------------------------------------------------------------------------------------+
|                                ESP32 EDGE SENSOR NODE                               |
|                                                                                     |
|   Sensors:                                        Local Actuation & Web:            |
|   - SW-420 Digital Vibration Sensor (GPIO 27)     - Active Buzzer Alarm (GPIO 26)   |
|   - DS18B20 Heat / Temp Probe (GPIO 4)            - Local IP Web Server (Port 80)   |
|   - ACS712 Hall-Effect Current Sensor (GPIO 34)                                     |
+------------------------------------------+------------------------------------------+
                                           |
                           Wi-Fi 2.4 GHz (HTTP POST / Optional MQTT)
                                           |
+------------------------------------------v------------------------------------------+
|                             PYTHON FASTAPI ML BACKEND                               |
|                                                                                     |
|   [MODULE 1: CYBER THREAT DETECTOR]             [MODULE 2: 4-SENSOR HEALTH ENGINE]  |
|   - Edge-IIoTset Multi-Class Classifier          - Composite Health Score (0-100%)  |
|   - DDoS, MITM, SQLi, Port Scan Detection        - Two-Way Buzzer & Threshold Sync  |
+------------------------------------------+------------------------------------------+
                                           |
                                  WebSocket / REST API (Port 8080)
                                           |
+------------------------------------------v------------------------------------------+
|                       UNIFIED SCADA CYBER-PHYSICAL FRONTEND                         |
|  - Real-time 4-Sensor KPI Cards (Vibration, Heat, Current, Active Buzzer)           |
|  - Live Telemetry Stream & SW-420 Vibration Impulse Rate Chart                      |
|  - Remote Buzzer Control (Test Beep, Force ON, Mute/Silence, Reset, Thresholds)     |
|  - Interactive Scenario Injection Bar & Direct Link to ESP32 Local IP Page          |
+-------------------------------------------------------------------------------------+
```

---

## 🧰 1. Hardware Components & ESP32 Pinout

| Component | Module | Role | ESP32 Pin |
|---|---|---|---|
| **MCU** | ESP32-WROOM-32 (DevKit V1) | Edge acquisition, local web server (`:80`), HTTP/MQTT telemetry | — |
| **Vibration Sensor** | SW-420 Digital Module | Detects mechanical vibration & shock pulses (`pulses/sec`) | `DO -> GPIO 27` (Interrupt) |
| **Heat Sensor** | DS18B20 Probe | Monitors surface/enclosure temperature (`°C`) | `DQ -> GPIO 4` (+ 4.7kΩ pull-up to `3V3`) |
| **Current Sensor** | ACS712 (5A/20A/30A) | Hall-effect load current sensing (`Amps`) | `OUT -> GPIO 34` (ADC1_CH6) |
| **Alarm Output** | Active Buzzer Module | Audible warning & critical alarm patterns + remote mute/test | `S / + -> GPIO 26` |

> Full wiring diagram and component notes: [`iot-hardware/circuit_diagram.md`](iot-hardware/circuit_diagram.md) and [`iot-hardware/components_guide.md`](iot-hardware/components_guide.md).

---

## 🚀 2. Quickstart Guide

### Option A: ESP32 Local IP Web Page (Standalone)
1. Open [`iot-hardware/esp32_firmware/esp32_firmware.ino`](iot-hardware/esp32_firmware/esp32_firmware.ino) in Arduino IDE.
2. Install libraries via Library Manager:
   - `OneWire`
   - `DallasTemperature`
   - `ArduinoJson`
3. Verify Wi-Fi credentials in the firmware (currently set to SSID `Nothing Phone (3a)_2505`, Password `praveen DSP` — ensure the phone hotspot uses **2.4 GHz**).
4. Upload to **ESP32 Dev Module** and open Serial Monitor at `115200` baud.
5. Note the printed `ESP32 Local IP` (e.g., `http://10.140.96.xxx/`) and open it in any browser on the same Wi-Fi network.

### Option B: Full Python Backend + Unified SCADA Web Dashboard
```bash
cd backend
pip install -r requirements.txt
python server.py
```
Then open `http://localhost:8080` (or `http://10.140.96.52:8080` from another device on the same Wi-Fi).
- The dashboard automatically connects over WebSocket (`ws://<host>:8080/ws`).
- When the ESP32 posts to `http://10.140.96.52:8080/api/telemetry`, the dashboard switches seamlessly to live ESP32 hardware readings and enables the **"Open ESP32 Local Page ↗"** link.
- You can also open [`frontend/index.html`](frontend/index.html) directly in a browser to use the **Interactive Scenario Simulator** without running Python.
