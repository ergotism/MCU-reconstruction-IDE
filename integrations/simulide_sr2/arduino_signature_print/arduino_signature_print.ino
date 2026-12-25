// Single-operation link control: Arduino core plus a Print call, no RX API.
// Same toolchain as the independently compiled read control.
void setup() {
  Serial.begin(115200);
  Serial.print("SIGNATURE_PRINT");
}
void loop() {}
