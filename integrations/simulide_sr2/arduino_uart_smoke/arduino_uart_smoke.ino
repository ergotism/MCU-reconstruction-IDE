// Arduino AVR UART/heap regression fixture. Not convey15 firmware.
// Uses HardwareSerial interrupts and String::reserve/append, not bare UDR0.
String line;

void setup() {
  Serial.begin(115200);
  line.reserve(128);
  Serial.println("READY");
}

void loop() {
  while (Serial.available()) {
    char ch = Serial.read();
    if (ch == '\n') {
      Serial.println(line);
      line = "";
    } else if (ch != '\r') {
      line += ch;
    }
  }
}
