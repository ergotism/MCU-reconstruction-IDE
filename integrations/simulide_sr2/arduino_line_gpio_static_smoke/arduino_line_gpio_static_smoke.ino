// Independent control for Arduino line-to-GPIO test: no String/heap.
// Same terminal protocol, GPIO and UART replies as arduino_line_gpio_smoke.
// Not a rewrite of the user's firmware and not a generator specialization.
#include <string.h>

static char line[181];
static uint8_t used;
const uint8_t outputPin = 38;

void setup() {
  pinMode(outputPin, OUTPUT);
  digitalWrite(outputPin, LOW);
  Serial.begin(115200);
  Serial.println("READY");
}

void loop() {
  while (Serial.available()) {
    char ch = (char)Serial.read();
    if (ch == '\r') continue;
    if (ch == '\n') {
      // Match String::trim for whitespace, without assuming the test input
      // always arrives as a single hardware or software UART read.
      while (used && (line[used - 1] == ' ' || line[used - 1] == '\t')) --used;
      line[used] = '\0';
      const char *start = line;
      while (*start == ' ' || *start == '\t') ++start;
      if (strcmp(start, "G26 S0 P0") == 0) {
        digitalWrite(outputPin, HIGH);
        Serial.println("G26: axis 0 driver=OFF");
      } else if (strcmp(start, "G26 S1 P0") == 0) {
        digitalWrite(outputPin, LOW);
        Serial.println("G26: axis 0 driver=ON");
      }
      used = 0;
    } else if (used < 180) {
      line[used++] = ch;
    }
  }
}
