// Independent test-only line parser and output contract, not convey15 firmware.
// Unlike uart_gpio_smoke.c, this exercises Arduino HardwareSerial, String,
// reserve/append/trim/clear and a multi-character command before a GPIO write.
String line;
const uint8_t outputPin = 38; // Selected fixture wiring, never an IR generator rule.

void setup() {
  pinMode(outputPin, OUTPUT);
  digitalWrite(outputPin, LOW);
  Serial.begin(115200);
  line.reserve(180);
  Serial.println("READY");
}

void loop() {
  while (Serial.available()) {
    char ch = (char)Serial.read();
    if (ch == '\r') continue;
    if (ch == '\n') {
      line.trim();
      if (line == "G26 S0 P0") {
        digitalWrite(outputPin, HIGH);
        Serial.println("G26: axis 0 driver=OFF");
      } else if (line == "G26 S1 P0") {
        digitalWrite(outputPin, LOW);
        Serial.println("G26: axis 0 driver=ON");
      }
      line = "";
    } else if (line.length() < 180) {
      line += ch;
    }
  }
}
