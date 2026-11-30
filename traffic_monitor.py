#система мониторинга сетевого трафика предприятия
#дисциплина: информационная безопасность бизнес-процессов
import os
import json
from datetime import datetime, timedelta
from collections import defaultdict

import pandas as pd
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt


class NetworkTrafficAnalyzer:

    def __init__(self, company_name="ТехноПрофи"):
        self.company_name = company_name
        self.policy_violations = []

        #политики безопасности предприятия
        self.security_policies = {
            'max_daily_external_traffic': 10737418240,  #10 гб
            'blocked_ports': [21, 23, 135, 139, 445],
            'work_hours': {'start': 9, 'end': 18},
            'sensitive_hosts': ['192.168.1.1', '192.168.1.2', '192.168.1.3'],  #серверы с финансовыми документами
        }

        #пороги аномалий
        self.anomaly_patterns = {
            'port_scan': {'threshold': 100, 'window_minutes': 5},
            'ddos_attack': {'pps_threshold': 1000, 'min_sources': 20},  #пакетов в секунду на одну цель
        }

        #настройки оповещений берутся из переменных окружения
        self.telegram_token = os.getenv('TELEGRAM_BOT_TOKEN')
        self.telegram_chat = os.getenv('TELEGRAM_CHAT_ID')
        self.slack_webhook = os.getenv('SLACK_WEBHOOK_URL')
        self.audit_file = 'audit_log.jsonl'

        print(f"Инициализирован анализатор трафика для: {company_name}")
        self.audit('SYSTEM_START', 'запуск системы мониторинга')

    #---------- генерация данных ----------
    def simulate_traffic_data(self, hours=24, users=50):
        print(f"\nГенерация имитационных данных за {hours} часов...")
        np.random.seed(42)

        departments_list = ['Финансы', 'IT', 'Маркетинг', 'HR', 'Продажи', 'Руководство']
        protocols_list = ['HTTP', 'HTTPS', 'SSH', 'SMTP', 'FTP', 'DNS', 'RDP']
        port_map = {'HTTP': 80, 'HTTPS': 443, 'SSH': 22, 'SMTP': 25,
                    'FTP': 21, 'DNS': 53, 'RDP': 3389}
        start_time = datetime.now() - timedelta(hours=hours)

        rows = []
        for i in range(10000):
            ts = start_time + timedelta(seconds=int(np.random.randint(0, hours * 3600)))
            src = f"192.168.1.{np.random.randint(1, users + 1)}"
            dept = np.random.choice(departments_list, p=[0.1, 0.2, 0.15, 0.1, 0.3, 0.15])
            if np.random.random() > 0.7:  #30% внешний трафик
                dst = ".".join(str(np.random.randint(1, 255)) for _ in range(4))
            else:
                dst = f"192.168.1.{np.random.randint(1, users + 1)}"
            proto = np.random.choice(protocols_list, p=[0.3, 0.4, 0.05, 0.05, 0.05, 0.1, 0.05])
            size = min(int(np.random.lognormal(mean=10, sigma=2)), 65535)
            packets = max(1, size // 1500)
            rows.append((ts, src, dst, proto, port_map[proto], size, packets, dept))

        #учебная атака: ddos на веб-сервер 192.168.1.10 (около 1500 пакетов в секунду, 20 секунд)
        attack_start = start_time + timedelta(hours=hours // 2)
        for sec in range(20):
            for k in range(30):
                bot = f"203.0.113.{np.random.randint(1, 101)}"
                rows.append((attack_start + timedelta(seconds=sec), bot, "192.168.1.10",
                             'HTTPS', 443, 60000, 50, 'IT'))

        #учебный случай: обращения к ip из базы угроз
        for k in range(5):
            rows.append((attack_start + timedelta(minutes=k), "192.168.1.33",
                         "198.51.100.7", 'HTTPS', 443, 5000, 4, 'Финансы'))

        self.traffic_df = pd.DataFrame(rows, columns=[
            'timestamp', 'source_ip', 'destination_ip', 'protocol',
            'port', 'size_bytes', 'packets', 'department'])
        self.traffic_df = self.traffic_df.sort_values('timestamp').reset_index(drop=True)
        self.traffic_df['is_external'] = ~self.traffic_df['destination_ip'].str.startswith('192.168.1.')
        print(f"Сгенерировано {len(self.traffic_df)} записей трафика")
        return self.traffic_df

    #---------- задание 1.2: журнал аудита ----------
    def audit(self, event, details, severity='INFO'):
        #каждая запись: время, событие, описание, уровень
        record = {'time': datetime.now().isoformat(timespec='seconds'),
                  'event': event, 'details': details, 'severity': severity}
        with open(self.audit_file, 'a', encoding='utf-8') as f:
            f.write(json.dumps(record, ensure_ascii=False) + '\n')

    #---------- задание 1.3: оповещения telegram / slack ----------
    def send_alert(self, violation):
        text = (f"[{self.company_name}] {violation['severity']}: {violation['type']}\n"
                f"Источник: {violation['source']}\n{violation['details']}")
        sent = False
        if (self.telegram_token and self.telegram_chat) or self.slack_webhook:
            import requests
        if self.telegram_token and self.telegram_chat:
            requests.post(f"https://api.telegram.org/bot{self.telegram_token}/sendMessage",
                          json={'chat_id': self.telegram_chat, 'text': text}, timeout=10)
            sent = True
        if self.slack_webhook:
            requests.post(self.slack_webhook, json={'text': text}, timeout=10)
            sent = True
        if not sent:
            #токены не заданы, поэтому только печатаем сообщение
            print(f"[оповещение, токены не заданы]\n{text}\n")
        self.audit('ALERT_SENT', f"{violation['type']} от {violation['source']}", violation['severity'])

    #---------- задание 1.1: ddos по пакетам в секунду ----------
    def detect_ddos(self):
        cfg = self.anomaly_patterns['ddos_attack']
        df = self.traffic_df.copy()
        df['second'] = df['timestamp'].dt.floor('1s')
        #пакеты в секунду по каждой цели и число уникальных источников
        stats = df.groupby(['destination_ip', 'second']).agg(
            pps=('packets', 'sum'), sources=('source_ip', 'nunique')).reset_index()
        attacks = stats[(stats['pps'] > cfg['pps_threshold']) & (stats['sources'] >= cfg['min_sources'])]

        found = []
        for dst, grp in attacks.groupby('destination_ip'):
            found.append({
                'type': 'DDOS_ATTACK',
                'timestamp': grp['second'].min(),
                'source': f"{int(grp['sources'].max())} внешних источников",
                'details': f"Пик {int(grp['pps'].max())} пакетов/с на {dst}",
                'severity': 'HIGH'})
        return found

    #---------- нарушения политик ----------
    def detect_policy_violations(self):
        print("\n" + "=" * 60)
        print("АНАЛИЗ НАРУШЕНИЙ ПОЛИТИК БЕЗОПАСНОСТИ")
        print("=" * 60)
        violations = []

        #1. заблокированные порты
        blocked = self.traffic_df[self.traffic_df['port'].isin(self.security_policies['blocked_ports'])]
        if not blocked.empty:
            print(f"Обнаружено использование заблокированных портов: {len(blocked)} случаев")
            for _, row in blocked.head().iterrows():
                violations.append({'type': 'BLOCKED_PORT', 'timestamp': row['timestamp'],
                                   'source': row['source_ip'],
                                   'details': f"Использование порта {row['port']}",
                                   'severity': 'HIGH'})

        #2. трафик в нерабочее время
        self.traffic_df['hour'] = self.traffic_df['timestamp'].dt.hour
        wh = self.security_policies['work_hours']
        after = self.traffic_df[(self.traffic_df['hour'] < wh['start']) |
                                (self.traffic_df['hour'] > wh['end'])]
        if len(after) > 100:
            print(f"Подозрительная активность в нерабочее время: {len(after)} событий")
            for dept, count in after.groupby('department').size().items():
                if count > 50:
                    violations.append({'type': 'AFTER_HOURS_ACTIVITY', 'timestamp': datetime.now(),
                                       'source': f"Отдел {dept}",
                                       'details': f"{count} сетевых событий в нерабочее время",
                                       'severity': 'MEDIUM'})

        #3. сканирование портов
        self.traffic_df['time_window'] = self.traffic_df['timestamp'].dt.floor('5min')
        scan = self.traffic_df.groupby(['source_ip', 'time_window']).agg(
            {'port': 'nunique', 'destination_ip': 'nunique'}).reset_index()
        scans = scan[(scan['port'] > 50) & (scan['destination_ip'] > 10)]
        if not scans.empty:
            print(f"Обнаружено потенциальное сканирование портов: {len(scans)} случаев")
            for _, row in scans.iterrows():
                violations.append({'type': 'PORT_SCAN', 'timestamp': row['time_window'],
                                   'source': row['source_ip'],
                                   'details': f"Обращение к {row['port']} портам за 5 минут",
                                   'severity': 'HIGH'})

        #4. ddos
        ddos = self.detect_ddos()
        if ddos:
            print(f"Обнаружена DDoS-атака: {len(ddos)} цель(и)")
        violations.extend(ddos)

        self.policy_violations = violations
        return violations

    #---------- анализ паттернов ----------
    def analyze_traffic_patterns(self):
        print("\n" + "=" * 60)
        print("АНАЛИЗ ПАТТЕРНОВ ТРАФИКА")
        print("=" * 60)
        df = self.traffic_df

        print("\nРаспределение по протоколам:")
        for protocol, count in df['protocol'].value_counts().items():
            print(f"  {protocol}: {count} ({count / len(df) * 100:.1f}%)")

        print("\nСетевой трафик по отделам:")
        dept = df.groupby('department').agg({'size_bytes': 'sum', 'source_ip': 'nunique'})
        dept = dept.sort_values('size_bytes', ascending=False)
        for name, row in dept.iterrows():
            print(f"  {name}: {row['size_bytes'] / 1024 ** 2:.1f} МБ от {row['source_ip']} пользователей")

        external = int(df['is_external'].sum())
        print(f"\nВнешний трафик: {external} событий ({external / len(df) * 100:.1f}%)")
        print(f"Внутренний трафик: {len(df) - external} событий ({(len(df) - external) / len(df) * 100:.1f}%)")

        total_mb = df['size_bytes'].sum() / 1024 ** 2
        print(f"\nОбщий объём трафика: {total_mb:.1f} МБ")
        if total_mb > self.security_policies['max_daily_external_traffic'] / 1024 ** 2:
            print("ПРЕВЫШЕН ЛИМИТ ВНЕШНЕГО ТРАФИКА!")

    #---------- отчёт ----------
    def generate_security_report(self):
        print("\n" + "=" * 60)
        print("ОТЧЕТ ПО БЕЗОПАСНОСТИ СЕТЕВОГО ТРАФИКА")
        print("=" * 60)
        print(f"Предприятие: {self.company_name}")
        print(f"Период анализа: {self.traffic_df['timestamp'].min()} - {self.traffic_df['timestamp'].max()}")
        print(f"Всего событий: {len(self.traffic_df)}")

        if self.policy_violations:
            print(f"\nОБНАРУЖЕННЫЕ НАРУШЕНИЯ: {len(self.policy_violations)}")
            types = defaultdict(int)
            for v in self.policy_violations:
                types[v['type']] += 1
            for t, count in types.items():
                print(f"  - {t}: {count} случаев")
        else:
            print("\nКритических нарушений не обнаружено")

        print("\n" + "-" * 60)
        print("РЕКОМЕНДАЦИИ ПО УЛУЧШЕНИЮ БЕЗОПАСНОСТИ:")
        recs = []
        http = (self.traffic_df['protocol'] == 'HTTP').sum()
        https = (self.traffic_df['protocol'] == 'HTTPS').sum()
        if http > https * 0.5:
            recs.append("Увеличить использование HTTPS вместо HTTP для шифрования трафика")
        found = {v['type'] for v in self.policy_violations}
        if 'AFTER_HOURS_ACTIVITY' in found:
            recs.append("Внедрить строгий контроль доступа в нерабочее время")
        if 'PORT_SCAN' in found:
            recs.append("Настроить IDS/IPS для автоматического блокирования сканирования портов")
        if 'DDOS_ATTACK' in found:
            recs.append("Настроить ограничение частоты запросов и защиту от DDoS на периметре")
        if 'NO_BIOMETRIC_SESSION' in found:
            recs.append("Требовать биометрическую проверку для доступа к финансовым серверам")
        if 'THREAT_INTEL_MATCH' in found:
            recs.append("Заблокировать адреса из баз угроз на межсетевом экране")
        for i, rec in enumerate(recs, 1):
            print(f"{i}. {rec}")
        return recs

    #---------- визуализация ----------
    def visualize_traffic(self):
        fig, axes = plt.subplots(2, 2, figsize=(14, 10))
        fig.suptitle(f'Анализ сетевого трафика предприятия {self.company_name}', fontsize=16)
        df = self.traffic_df

        hourly = df.groupby(df['timestamp'].dt.hour).size()
        axes[0, 0].bar(hourly.index, hourly.values)
        axes[0, 0].set_title('Трафик по часам суток')
        axes[0, 0].set_xlabel('Час')
        axes[0, 0].set_ylabel('Количество событий')

        proto = df['protocol'].value_counts()
        axes[0, 1].pie(proto.values, labels=proto.index, autopct='%1.1f%%')
        axes[0, 1].set_title('Распределение по протоколам')

        dept = df.groupby('department')['size_bytes'].sum() / 1024 ** 2
        axes[1, 0].bar(dept.index, dept.values)
        axes[1, 0].set_title('Объём трафика по отделам (МБ)')
        axes[1, 0].tick_params(axis='x', rotation=45)

        ext = int(df['is_external'].sum())
        axes[1, 1].bar(['Внутренний', 'Внешний'], [len(df) - ext, ext], color=['lightblue', 'lightcoral'])
        axes[1, 1].set_title('Внутренний vs внешний трафик')

        plt.tight_layout()
        plt.savefig('network_traffic_analysis.png', dpi=150, bbox_inches='tight')
        plt.close(fig)
        print("Графики сохранены в файл 'network_traffic_analysis.png'")


#---------- задание 3.1: биометрическая аутентификация ----------
class BiometricAuth:

    def __init__(self, api_url=None, api_key=None):
        self.api_url = api_url or os.getenv('BIOMETRIC_API_URL')
        self.api_key = api_key or os.getenv('BIOMETRIC_API_KEY')
        self.authenticated_ips = set()  #рабочие станции, где пользователь прошёл проверку

    def verify(self, user_id, token):
        #если адрес системы не задан, работает тестовый режим
        if not self.api_url:
            return token.startswith('valid')
        import requests
        r = requests.post(f"{self.api_url}/verify", json={'user_id': user_id, 'token': token},
                          headers={'Authorization': f'Bearer {self.api_key}'}, timeout=5)
        return bool(r.json().get('match', False))

    def login(self, workstation_ip, user_id, token):
        ok = self.verify(user_id, token)
        if ok:
            self.authenticated_ips.add(workstation_ip)
        return ok

    def check_access(self, df, sensitive_hosts):
        #обращения к финансовым серверам с станций без биометрической проверки
        hits = df[df['destination_ip'].isin(sensitive_hosts) &
                  ~df['source_ip'].isin(self.authenticated_ips)]
        result = []
        for src, grp in hits.groupby('source_ip'):
            result.append({'type': 'NO_BIOMETRIC_SESSION', 'timestamp': grp['timestamp'].min(),
                           'source': src, 'severity': 'HIGH',
                           'details': f"{len(grp)} обращений к финансовым серверам без биометрической проверки"})
        return result


#---------- задание 3.2: облачные сервисы aws и azure ----------
class CloudIntegration:

    def parse_aws_flow_log(self, lines):
        #формат vpc flow logs v2: version account iface src dst srcport dstport proto packets bytes start end action status
        rows = []
        for line in lines:
            p = line.split()
            if len(p) < 14 or p[0] == 'version':
                continue
            rows.append((datetime.fromtimestamp(int(p[10])), p[3], p[4], 'AWS',
                         int(p[6]), int(p[9]), int(p[8]), 'AWS'))
        return pd.DataFrame(rows, columns=['timestamp', 'source_ip', 'destination_ip', 'protocol',
                                           'port', 'size_bytes', 'packets', 'department'])

    def parse_azure_nsg_log(self, doc):
        #формат nsg flow logs v2: время,src,dst,srcport,dstport,протокол,направление,решение,состояние,пакеты,байты,пакеты,байты
        rows = []
        for rec in doc.get('records', []):
            for rule in rec['properties']['flows']:
                for flow in rule['flows']:
                    for t in flow['flowTuples']:
                        f = t.split(',')
                        if len(f) < 13:
                            continue
                        rows.append((datetime.fromtimestamp(int(f[0])), f[1], f[2], 'AZURE',
                                     int(f[4]), int(f[10] or 0) + int(f[12] or 0),
                                     int(f[9] or 0) + int(f[11] or 0), 'AZURE'))
        return pd.DataFrame(rows, columns=['timestamp', 'source_ip', 'destination_ip', 'protocol',
                                           'port', 'size_bytes', 'packets', 'department'])

    def fetch_aws_logs(self, log_group, hours=1, region='eu-central-1'):
        #загрузка логов из cloudwatch (нужен пакет boto3 и ключи aws)
        import boto3
        client = boto3.client('logs', region_name=region)
        end = datetime.now()
        start = end - timedelta(hours=hours)
        events = client.filter_log_events(logGroupName=log_group,
                                          startTime=int(start.timestamp() * 1000),
                                          endTime=int(end.timestamp() * 1000))['events']
        return self.parse_aws_flow_log([e['message'] for e in events])


#---------- задание 3.3: базы данных угроз ----------
class ThreatIntelligence:

    def __init__(self, local_bad_ips=None):
        self.misp_url = os.getenv('MISP_URL')
        self.misp_key = os.getenv('MISP_API_KEY')
        self.otx_key = os.getenv('OTX_API_KEY')
        self.local_bad_ips = set(local_bad_ips or [])  #запасной список, если api недоступен

    def check_misp(self, ip):
        import requests
        r = requests.post(f"{self.misp_url}/attributes/restSearch",
                          json={'returnFormat': 'json', 'value': ip},
                          headers={'Authorization': self.misp_key, 'Accept': 'application/json'},
                          timeout=10)
        return len(r.json().get('response', {}).get('Attribute', [])) > 0

    def check_otx(self, ip):
        import requests
        r = requests.get(f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
                         headers={'X-OTX-API-KEY': self.otx_key}, timeout=10)
        return r.json().get('pulse_info', {}).get('count', 0) > 0

    def is_malicious(self, ip):
        if ip in self.local_bad_ips:
            return 'LOCAL'
        try:
            if self.misp_url and self.misp_key and self.check_misp(ip):
                return 'MISP'
            if self.otx_key and self.check_otx(ip):
                return 'OTX'
        except Exception:
            pass  #источник недоступен, пропускаем
        return None

    def scan_traffic(self, df):
        result = []
        external = df[df['is_external']]
        for ip in external['destination_ip'].unique():
            source = self.is_malicious(ip)
            if source:
                grp = external[external['destination_ip'] == ip]
                result.append({'type': 'THREAT_INTEL_MATCH', 'timestamp': grp['timestamp'].min(),
                               'source': ', '.join(sorted(grp['source_ip'].unique())),
                               'details': f"Адрес {ip} найден в базе угроз ({source})",
                               'severity': 'HIGH'})
        return result


#---------- задание 2: расчёт roi ----------
def calculate_roi(years=3, discount_rate=0.10):
    #все числа условные, их нужно заменить данными предприятия и отчёта ponemon institute
    capex = 30000            #внедрение системы, usd
    opex = 18000             #эксплуатация в год, usd

    #1. стоимость инцидентов безопасности
    incidents_per_year = 0.5
    incident_cost = 250000
    prevention = 0.30        #доля предотвращённых инцидентов
    faster_detection = 0.25  #снижение ущерба за счёт быстрого обнаружения
    loss_before = incidents_per_year * incident_cost
    loss_after = incidents_per_year * (1 - prevention) * incident_cost * (1 - faster_detection)
    benefit_incidents = loss_before - loss_after

    #2. снижение времени простоя
    hours = 2000
    availability_before, availability_after = 0.990, 0.995
    downtime_hour_cost = 6000
    benefit_downtime = (availability_after - availability_before) * hours * downtime_hour_cost

    #3. сокращение потерь от утечек данных
    leak_cost = 60000
    leaks_per_year = 1
    leak_reduction = 0.5
    benefit_leaks = leaks_per_year * leak_cost * leak_reduction

    annual_benefit = benefit_incidents + benefit_downtime + benefit_leaks
    pv_benefit = sum(annual_benefit / (1 + discount_rate) ** y for y in range(1, years + 1))
    pv_cost = capex + sum(opex / (1 + discount_rate) ** y for y in range(1, years + 1))
    roi = (pv_benefit - pv_cost) / pv_cost * 100
    payback = capex / (annual_benefit - opex) * 12

    print("\n" + "=" * 60)
    print("РАСЧЁТ ROI (горизонт 3 года)")
    print("=" * 60)
    print(f"Выгода от снижения инцидентов:   {benefit_incidents:>10,.0f} USD/год")
    print(f"Выгода от снижения простоев:     {benefit_downtime:>10,.0f} USD/год")
    print(f"Выгода от снижения утечек:       {benefit_leaks:>10,.0f} USD/год")
    print(f"Суммарная выгода:                {annual_benefit:>10,.0f} USD/год")
    print(f"Приведённая выгода (PV):         {pv_benefit:>10,.0f} USD")
    print(f"Приведённые затраты (PV):        {pv_cost:>10,.0f} USD")
    print(f"ROI:                             {roi:>10.0f} %")
    print(f"Срок окупаемости:                {payback:>10.1f} мес.")
    return roi


#---------- точка входа ----------
def main():
    print("=" * 70)
    print("СИСТЕМА МОНИТОРИНГА СЕТЕВОГО ТРАФИКА ПРЕДПРИЯТИЯ")
    print("=" * 70)

    analyzer = NetworkTrafficAnalyzer(company_name="ТехноПрофи")
    traffic_data = analyzer.simulate_traffic_data(hours=24, users=50)
    analyzer.analyze_traffic_patterns()
    violations = analyzer.detect_policy_violations()

    #биометрия: на станциях 1-25 пользователи прошли проверку
    bio = BiometricAuth()
    for u in range(1, 26):
        bio.login(f"192.168.1.{u}", f"user{u}", "valid-token")
    violations += bio.check_access(traffic_data, analyzer.security_policies['sensitive_hosts'])

    #базы угроз: локальный список вместо реальных api
    intel = ThreatIntelligence(local_bad_ips=['198.51.100.7'])
    violations += intel.scan_traffic(traffic_data)

    #облако: пример разбора одной строки aws vpc flow log
    cloud = CloudIntegration()
    aws_line = "2 123456789010 eni-0a1b 10.0.0.5 203.0.113.9 51000 443 6 10 8000 1767225600 1767225660 ACCEPT OK"
    print("\nПример записи из AWS VPC Flow Log:")
    print(cloud.parse_aws_flow_log([aws_line]).to_string())

    analyzer.policy_violations = violations
    for v in violations:
        analyzer.audit('VIOLATION', f"{v['type']}: {v['source']} - {v['details']}", v['severity'])
    for v in violations:
        if v['type'] in ('DDOS_ATTACK', 'THREAT_INTEL_MATCH', 'PORT_SCAN'):
            analyzer.send_alert(v)

    analyzer.generate_security_report()
    analyzer.visualize_traffic()
    calculate_roi()

    print("\n" + "=" * 70)
    print("КЕЙС УСПЕШНО ЗАВЕРШЁН")
    print("=" * 70)


if __name__ == "__main__":
    main()
