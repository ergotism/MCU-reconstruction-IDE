// Generic AVR HardwareSerial startup regression. The sequence intentionally
// uses .data pointers to flash-initialized strings and several Print overloads.
// It has no motion library, String heap allocation, or convey15-specific parser.
static const char *bannerName = "UART_BANNER";
static const char *bannerVersion = "1.0";

void setup() {
  Serial.begin(115200);
  Serial.print("FW ");
  Serial.print(bannerName);
  Serial.print(" v");
  Serial.print(bannerVersion);
  Serial.println(")");
}

void loop() {
  while (Serial.available()) {
    int value = Serial.read();
    if (value >= 0) Serial.write((uint8_t)value);
  }
}
