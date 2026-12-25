// Single-call link control: initialise Serial but do not read or print.
// Checks whether object/core linkage alone includes methods not called here.
void setup() { Serial.begin(115200); }
void loop() {}
