# Лекция 7. Система мониторинга сетевого трафика «ТехноПрофи»

Код: `traffic_monitor.py`

## Выполненные задания
| Задание | Реализация |
|---|---|
| 1.1 DDoS по пакетам в секунду | `NetworkTrafficAnalyzer.detect_ddos()` |
| 1.2 Журнал аудита | `NetworkTrafficAnalyzer.audit()`, файл `audit_log.jsonl` |
| 1.3 Оповещения Telegram/Slack | `NetworkTrafficAnalyzer.send_alert()` (токены в переменных окружения `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `SLACK_WEBHOOK_URL`) |
| 2 ROI | функция `calculate_roi()` |
| 3 Биометрия | класс `BiometricAuth` |
| 3 AWS, Azure | класс `CloudIntegration` |
| 3 MISP, OTX | класс `ThreatIntelligence` |

Данные трафика имитационные. Без токенов и ключей оповещения и проверки по базам угроз работают в тестовом режиме. Числа в `calculate_roi()` — условные допущения.
