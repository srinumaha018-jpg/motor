# Circuit Wiring Diagram & Pinout Schematic (4-Component Edition)

```
                      +---------------------------------------+
                      |         ESP32 DevKit V1 (3.3V)        |
                      |                                       |
                      |  3V3  ----+-------------+             |
                      |  5V (VIN)-|-------------|------+      |
                      |  GND  ----+-------------+------+--+   |
                      |                                   |   |
                      |  GPIO 27 (INT)  <--- SW-420 DO    |   |
                      |  GPIO 4  (1Wire)<--- DS18B20 DQ   |   |
                      |  GPIO 34 (ADC1) <--- ACS712 OUT   |   |
                      |  GPIO 26 (OUT)  ---> Active Buzzer|   |
                      +-------------------+-------------------+
                                          |
                          [ Wi-Fi 2.4 GHz: "Nothing Phone (3a)_2505" ]
                                          |
                 +------------------------+------------------------+
                 |                                                 |
                 v                                                 v
   +---------------------------+                     +---------------------------+
   | ESP32 Local IP Web Server |                     | Python FastAPI Backend    |
   | http://<ESP32_IP>/        |                     | http://10.140.96.52:8080  |
   | (Standalone Browser UI)   |                     | (SCADA Dashboard + ML)    |
   +---------------------------+                     +---------------------------+
```

## Detailed Pin-to-Pin Connection Table

| Component | Module Pin | Connect To (ESP32 / Rail) | Notes |
|---|---|---|---|
| **SW-420 Vibration Sensor** | `VCC` | `3V3` | Works cleanly on 3.3V logic |
| | `GND` | `GND` | Common ground |
| | `DO` | `GPIO 27` | Digital interrupt (`RISING` edge); tune sensitivity via onboard blue potentiometer |
| **DS18B20 Heat Sensor** | `VDD` (Red) | `3V3` | 3.3V power |
| | `GND` (Black) | `GND` | Common ground |
| | `DQ` (Yellow) | `GPIO 4` | **Required:** Place a `4.7kΩ` pull-up resistor between `DQ` and `3V3` |
| **ACS712 Current Sensor** | `VCC` | `5V` (`VIN`) | ACS712 requires 5V supply for accurate Hall-effect sensing |
| | `GND` | `GND` | Common ground |
| | `OUT` | `GPIO 34` (via divider) | **Important:** At 5V, ACS712 outputs up to ~4.5V (2.5V at 0A). Use a `10kΩ + 20kΩ` voltage divider (or `10kΩ + 10kΩ`) so `GPIO 34` never exceeds `3.3V` |
| | `IP+ / IP-` | Load Wire (in series) | Connect in series with the positive line of the DC/AC load being monitored |
| **Active Buzzer** | `+` / `VCC` | `GPIO 26` (or `3V3` if 3-pin) | For 2-pin buzzer: `+` to `GPIO 26`, `-` to `GND`. For 3-pin module: `VCC` to `3V3`, `GND` to `GND`, `I/O (S)` to `GPIO 26` |
| | `-` / `GND` | `GND` | Set `BUZZER_ACTIVE_HIGH` in firmware (`true` for HIGH trigger, `false` for LOW trigger modules) |

## ACS712 Voltage Divider Wiring (Protects ESP32 ADC Pin)

```
ACS712 OUT ----[ 10kΩ ]----+-----> ESP32 GPIO 34 (Safe <= 3.3V)
                           |
                       [ 20kΩ ]
                           |
                          GND
```
*(In `esp32_firmware.ino`, `CURRENT_DIVIDER_SCALE` is set to `1.5` to match this `10kΩ / 20kΩ` divider. If using two equal `10kΩ` resistors, change `CURRENT_DIVIDER_SCALE` to `2.0`.)*
