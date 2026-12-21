void setup() {
  pinMode(LED_BUILTIN, OUTPUT);  // 将内置 LED 引脚设为输出
}

void loop() {
  digitalWrite(LED_BUILTIN, HIGH);  // 点亮
  delay(1000);                      // 等待 1 秒
  digitalWrite(LED_BUILTIN, LOW);   // 熄灭
  delay(1000);                      // 等待 1 秒
}
