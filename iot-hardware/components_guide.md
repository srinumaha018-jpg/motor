# Industrial IoT Hardware Architecture & Components Guide (4-Component Edition)

This guide covers the 4 active hardware peripherals connected to the **ESP32-WROOM-32** node:
1. **SW-420 Vibration Sensor**
2. **DS18B20 Heat / Temperature Sensor**
3. **ACS712 Hall-Effect Current Sensor**
4. **Active Buzzer Alarm Module**

---

## 1. Bill of Materials (BOM)

| Component | Model / Part No. | Key Specs | Role | ESP32 Pin |
|---|---|---|---|---|
| **MCU** | ESP32-WROOM-32 DevKit V1 | Dual-core 240 MHz, 2.4 GHz Wi-Fi, 12-bit ADC | Samples sensors, hosts Local IP Web Page (`:80`), streams JSON to backend | — |
| **Vibration Sensor** | SW-420 Normally Closed Module | LM393 comparator, adjustable threshold pot, 3.3V–5V | Counts vibration shock impulses/sec via hardware interrupt | `GPIO 27` |
| **Heat Sensor** | DS18B20 Probe / TO-92 | -55°C to +125°C, ±0.5°C accuracy, 1-Wire | Monitors surface/enclosure heat and triggers overheat alarms | `GPIO 4` |
| **Current Sensor** | ACS712-05B (±5A) | 185 mV/A sensitivity (also supports 20A / 30A variants) | Auto-zeroed RMS/DC load current sensing for overload detection | `GPIO 34` |
| **Buzzer** | Active Piezo Buzzer (3.3V–5V) | Built-in oscillator (sounds on DC level) | Produces warning/critical alarm patterns; controllable from both web UIs | `GPIO 26` |
| **Resistors** | 1× `4.7kΩ`, 1× `10kΩ`, 1× `20kΩ` | 1/4W | `4.7kΩ` 1-Wire pull-up for DS18B20; `10kΩ/20kΩ` ADC safety divider for ACS712 | — |

---

## 2. Calibration & Tuning Notes

1. **SW-420 Potentiometer**: Turn the onboard blue trimpot clockwise/counter-clockwise until the green status LED stays OFF when stationary and blinks only when tapped or vibrated.
2. **ACS712 Zero-Current Calibration**: Keep the monitored load OFF during the first 1 second after powering on the ESP32. The firmware automatically averages 200 samples (`calibrateCurrentZero()`) to lock the exact zero-amp baseline.
3. **Active Buzzer Polarity**: Standard active buzzers turn ON when `GPIO 26` is `HIGH` (`BUZZER_ACTIVE_HIGH true`). Some 3-pin PNP buzzer boards turn ON when `LOW` — if your buzzer stays ON constantly when idle, set `#define BUZZER_ACTIVE_HIGH false`.
4. **2.4 GHz Wi-Fi Requirement**: The ESP32-WROOM-32 only supports 2.4 GHz Wi-Fi. When using a mobile hotspot (`Nothing Phone (3a)_2505`), enable **2.4 GHz AP Band** (or "Extend compatibility") in Hotspot settings.
