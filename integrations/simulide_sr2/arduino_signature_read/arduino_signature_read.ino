// Single-operation link control: Arduino core plus HardwareSerial RX only.
// This is compiled for ELF/Flash attribution, not assumed active in another HEX.
volatile int lastByte;
void setup() { Serial.begin(115200); }
void loop() {
  if (Serial.available()) lastByte = Serial.read();
}
