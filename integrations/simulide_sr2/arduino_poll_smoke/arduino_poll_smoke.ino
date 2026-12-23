// Arduino HardwareSerial RX ring regression without String or heap allocation.
// Distinguishes Serial.available()/read() from dynamic string handling.
void setup() {
  Serial.begin(115200);
  Serial.println("READY");
}

void loop() {
  while (Serial.available()) {
    int value = Serial.read();
    if (value >= 0) Serial.write((uint8_t)value);
  }
}
