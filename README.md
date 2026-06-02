# wazuh-security-rules
**# Правила обнаружения Wazuh для [ваша специализация/задачи]

В этом репозитории собраны кастомные правила и декодеры для Wazuh SIEM, созданные мной для обнаружения специфических угроз и аномалий.

## 📋 Содержание

*   `rules/local_rules.xml` — набор кастомных правил
*   `decoders/local_decoder.xml` — набор кастомных декодеров

## 🔍 Пример правила: Обнаружение брутфорса SSH через Wazuh

Это правило обнаруживает 5 неудачных попыток входа по SSH с одного IP-адреса за 60 секунд и генерирует оповещение уровня 12 (критический).

```xml
<!-- Файл: local_rules.xml -->
<group name="ssh,custom,bruteforce,">
  <!-- Базовое правило для одного неудачного входа -->
  <rule id="110010" level="5">
    <if_sid>5710</if_sid> <!-- Стандартное правило Wazuh для failed SSH login -->
    <description>SSH authentication failed</description>
    <group>authentication_failed,</group>
  </rule>

  <!-- Корреляционное правило для брутфорса -->
  <rule id="110020" level="12" frequency="5" timeframe="60" ignore=“60">
    <if_matched_sid>110010</if_matched_sid>
    <same_source_ip />
    <description>🚨 SSH Brute Force Attack detected: 5+ failures in 60 seconds</description>
    <group>bruteforce,attack,</group>
  </rule>
</group>**
