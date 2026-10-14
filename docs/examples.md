# Примеры работы

Все команды ниже предполагают активное окружение, выполненные `configure` и `login`. Команды записи создают черновик. Публикация выполняется отдельно. Значения примеров не являются данными реальной инфраструктуры.

## Выбор услуги и зоны

```bash
nic-dns services
nic-dns --service 'YOUR_SERVICE' zones
export NIC_SERVICE='YOUR_SERVICE'
export NIC_ZONE='example.com'
nic-dns status
```

В JSON услуг найдите `name`; передавайте его как `--service`. В JSON зон найдите `name`, `service`, `has_changes`, `enable`. `has_changes=true` означает наличие неопубликованного черновика. CLI автоматически кодирует кириллические имена зоны и записей в Punycode.

```bash
nic-dns --service 'YOUR_SERVICE' --zone 'пример.рф' records
nic-dns --service 'YOUR_SERVICE' --zone 'example.com' records
```

Аргументы командной строки имеют приоритет над `NIC_SERVICE` и `NIC_ZONE`.

## Просмотр и фильтрация

```bash
nic-dns records
nic-dns records --type A
nic-dns records --name www
nic-dns records --name www --type AAAA
nic-dns records --type SOA
nic-dns records --type TXT
nic-dns records | jq '.[] | {id, name, type, ttl}'
nic-dns records | jq '.[] | select(.type == "MX")'
```

`jq` устанавливается отдельно и не требуется CLI. Фильтрация `--name` — точное сравнение с именем, возвращённым NIC.RU. Сначала посмотрите формат `name` в полном списке. Корень зоны обычно обозначается `@`, но ориентируйтесь на существующие записи вашей зоны.

## A, AAAA, CNAME

```bash
nic-dns add A www --ttl 300 --field a=192.0.2.10 --dry-run
nic-dns add A www --ttl 300 --field a=192.0.2.10
nic-dns commit --yes

nic-dns add AAAA www --ttl 300 --field aaaa=2001:db8::10
nic-dns commit --yes

nic-dns add CNAME shop --ttl 600 --field cname=www.example.com.
nic-dns commit --yes
```

`--dry-run` для добавления проверяет поля и XML локально, не обращаясь к NIC.RU и не требуя токена. Он не проверяет тарифные ограничения и совместимость с уже существующими записями. Без `--ttl` значение TTL опускается: применяются правила зоны и API. TTL задаётся в секундах и должен быть положительным. Абсолютные DNS-имена целей заканчивайте точкой. CNAME обычно нельзя совмещать с другими данными на одном имени; для корня зоны проверьте ограничения DNS и вашего провайдера.

## Корень зоны, wildcard и IDN

```bash
nic-dns add A @ --ttl 300 --field a=192.0.2.20
nic-dns commit --yes
nic-dns add A '*' --ttl 300 --field a=192.0.2.30
nic-dns commit --yes
nic-dns add A 'тест' --ttl 300 --field a=192.0.2.40
nic-dns commit --yes
```

Кавычки вокруг `*` предотвращают подстановку файлов оболочкой. IDN преобразуется только в именах, не в TXT-значениях.

## MX и почтовые TXT

```bash
nic-dns add MX @ --ttl 3600 --field preference=10 --field exchange=mail.example.com.
nic-dns commit --yes
nic-dns add MX @ --ttl 3600 --field preference=20 --field exchange=backup-mail.example.com.
nic-dns commit --yes
nic-dns add TXT @ --ttl 3600 --field 'txt=v=spf1 ip4:192.0.2.10 -all'
nic-dns commit --yes
nic-dns add TXT _dmarc --ttl 3600 --field 'txt=v=DMARC1; p=none; rua=mailto:dmarc@example.com'
nic-dns commit --yes
nic-dns add TXT selector1._domainkey --ttl 3600 --field 'txt=v=DKIM1; k=rsa; p=REPLACE_WITH_PUBLIC_KEY'
nic-dns commit --yes
```

В DKIM используется публичный ключ из вашей почтовой системы. SPF/DMARC из примера нельзя переносить в рабочий домен без настройки под его отправителей. Не создавайте несколько конкурирующих SPF-записей на одном имени. Длинные DKIM/TXT и разбиение на строки проверяйте по требованиям API и почтового поставщика. CLI передаёт TXT библиотеке без самостоятельного разбиения.

## Проверка владения доменом и ACME

```bash
nic-dns add TXT @ --ttl 300 --field 'txt=vendor-verification=EXAMPLE_VALUE'
nic-dns commit --yes
nic-dns add TXT _acme-challenge --ttl 300 --field 'txt=EXAMPLE_ACME_CHALLENGE'
nic-dns commit --yes
nic-dns records --name _acme-challenge --type TXT
```

После проверки удалите только запись с нужным ID. Этот CLI не является плагином Certbot и не реализует автоматический жизненный цикл ACME. Наличие нескольких TXT на `_acme-challenge` может быть необходимым для параллельных проверок.

## SRV, NS, PTR и другие поддерживаемые типы

```bash
nic-dns add SRV _sip._tcp --ttl 3600 --field priority=10 --field weight=20 --field port=5060 --field target=sip.example.com.
nic-dns commit --yes
nic-dns add NS delegated --field ns=ns1.example.net.
nic-dns commit --yes
nic-dns add PTR 10 --ttl 3600 --field ptr=host.example.com. --dry-run
nic-dns add DNAME old --ttl 3600 --field dname=new.example.net. --dry-run
nic-dns add HINFO host --ttl 3600 --field hardware=x86_64 --field os=Linux --dry-run
nic-dns add RP @ --ttl 3600 --field mbox=admin.example.com. --field txt=contact.example.com. --dry-run
nic-dns add NAPTR @ --ttl 3600 --field order=100 --field preference=10 --field flags=S --field service=SIP+D2U --field regexp= --field replacement=_sip._udp.example.com. --dry-run
```

`NSRecord` в используемой библиотеке не принимает TTL, поэтому `--ttl` для NS запрещён. PTR применяется в обратной зоне, которой вы вправе управлять; добавление PTR в обычную прямую зону не изменит обратный DNS IP-адреса. Для NAPTR CLI требует все перечисленные поля; пустое значение задаётся как `--field regexp=`. Примеры редких типов даны с `--dry-run`, чтобы сначала проверить форму.

| Тип | Обязательные `--field` |
| --- | --- |
| A | a |
| AAAA | aaaa |
| CNAME | cname |
| MX | preference, exchange |
| TXT | txt |
| NS | ns |
| SRV | priority, weight, port, target |
| PTR | ptr |
| DNAME | dname |
| HINFO | hardware, os |
| NAPTR | order, preference, flags, service, regexp, replacement |
| RP | mbox, txt |

CLI проверяет набор полей, семейство IP-адресов и положительный TTL. Остальные ограничения проверяют модель и сервер. Для SOA и неподдерживаемых типов используйте предусмотренные NIC.RU способы, предварительно проверив текущую зону.

## Удаление по ID

```bash
nic-dns records --name www --type A
nic-dns delete 100000 --dry-run
nic-dns delete 100000
nic-dns commit --yes
```

Замените `100000` фактическим ID из результата `records`. CLI проверяет наличие ID именно в выбранной зоне. `delete --dry-run` читает серверные данные, показывает выбранную запись, ничего не удаляет. При существующем черновике добавьте `--allow-pending`, осознанно продолжая работу с ним.

## Изменить IP без отдельной публикации удаления

```bash
nic-dns records --name www --type A
nic-dns add A www --ttl 300 --field a=198.51.100.10
nic-dns delete 100000 --allow-pending
nic-dns records --name www --type A
nic-dns status
nic-dns commit --yes
```

Если промежуточная команда завершилась ошибкой, не запускайте commit автоматически: проверьте черновик. После публикации изменённая запись получит новый ID. CLI не реализует операцию upsert и не гарантирует отсутствие дубликатов при повторном запуске add.

## Несколько записей одним черновиком

```bash
nic-dns status
nic-dns add A api --ttl 300 --field a=192.0.2.50
nic-dns add AAAA api --ttl 300 --field aaaa=2001:db8::50 --allow-pending
nic-dns add TXT api --ttl 300 --field txt=environment-test --allow-pending
nic-dns records --name api
nic-dns commit --yes
```

При отказе от всего черновика:

```bash
nic-dns status
nic-dns rollback --yes
nic-dns status
```

`rollback` не отменяет уже опубликованную ревизию. Для возвращения опубликованных данных создайте обратные изменения или используйте возможности восстановления NIC.RU.

## Экспорт и ревизии

```bash
mkdir -p backups
chmod 700 backups
umask 077
nic-dns zonefile > backups/example.com.zone
nic-dns records > backups/example.com.records.json
nic-dns revisions
```

Каталог `backups/` игнорируется Git. Файл зоны выводится так, как его вернула библиотека; CLI не меняет и не проверяет его формат. При ошибке shell-перенаправление может уже создать пустой файл, поэтому проверяйте код завершения и содержимое перед использованием резервной копии. Список ревизий содержит номер, дату и IP изменения.

## Проверка опубликованного DNS

```bash
dig example.com NS +short
dig @YOUR_AUTHORITATIVE_SERVER www.example.com A
dig @YOUR_AUTHORITATIVE_SERVER www.example.com AAAA
dig @YOUR_AUTHORITATIVE_SERVER example.com MX
dig @YOUR_AUTHORITATIVE_SERVER _acme-challenge.example.com TXT
dig www.example.com A
```

Подставьте фактический авторитетный сервер из делегирования. Сначала проверяйте его, затем рекурсивный резолвер. Кеши могут показывать старые значения до истечения прежнего TTL. Снижение TTL после изменения не очищает уже существующий кеш. Для переноса заранее уменьшите TTL и дождитесь истечения старого.

## Скрипт с обработкой ошибок

```bash
#!/usr/bin/env bash
set -euo pipefail
export NIC_SERVICE='YOUR_SERVICE'
export NIC_ZONE='example.com'
nic-dns status
nic-dns add A deploy --ttl 300 --field a=192.0.2.80
nic-dns records --name deploy --type A
# Выполняйте публикацию только после проверки ожидаемого черновика.
nic-dns commit --yes
```

Используйте этот сценарий только с единственным редактором зоны. При остановке после add останется черновик; его нужно проверить или отменить вручную. Не добавляйте автоматический rollback при любой ошибке: он может отменить изменения другого оператора.

## Несколько профилей

```bash
nic-dns --state-dir "$HOME/.config/nic-dns-staging" configure
nic-dns --state-dir "$HOME/.config/nic-dns-staging" login
nic-dns --state-dir "$HOME/.config/nic-dns-production" configure
nic-dns --state-dir "$HOME/.config/nic-dns-production" login
nic-dns --state-dir "$HOME/.config/nic-dns-staging" --service 'STAGING_SERVICE' --zone 'staging.example.com' records
```

Для каждого профиля используйте собственное приложение и подходящий scope. Каждый профиль хранит один токен; повторный login заменяет предыдущий.

## Использование nic-api непосредственно из Python

Этот пример использует защищённые настройки CLI и не печатает токен:

```python
from pathlib import Path
from nic_api import DnsApi
from nic_api.models import ARecord, TXTRecord
from nic_dns.cli import read_json, private_write

state = Path.home() / '.config/nic-dns-manager'
credentials = read_json(state / 'credentials.json')
api = DnsApi(
    credentials['client_id'], credentials['client_secret'],
    token=read_json(state / 'token.json'),
    token_updater_clb=lambda token: private_write(state / 'token.json', token),
)
api.default_service = 'YOUR_SERVICE'
api.default_zone = 'example.com'
zones = api.zones()
zone = next(z for z in zones if z.name == api.default_zone)
if zone.has_changes:
    raise RuntimeError('Сначала проверьте существующий черновик')
added = api.add_record([
    ARecord(name='python-test', a='192.0.2.90', ttl=300),
    TXTRecord(name='python-test', txt='created-by-python', ttl=300),
])
for record in added:
    print(record.id, record.name, record.record_type)
# После проверки:
api.commit()
```

Python API не наследует проверки, таймауты и скрытие ошибок CLI. Для производственного скрипта добавьте обработку ошибок и таймауты, не логируйте сырые HTTP-ответы. При нескольких процессах обеспечьте последовательную работу с зоной и токеном.

Дополнительные возможности библиотеки, которые намеренно не выставлены командами CLI:

```python
api.get_default_ttl()
api.set_default_ttl(3600)
api.get_masters()
api.get_xfer()
api.list_revisions()
api.get_revision(123)  # чтение файла конкретной ревизии
# Следующие операции изменяют настройки; сначала проверьте последствия.
# api.set_revision(123)
# api.set_zonefile(zonefile_text)
# api.set_masters(['192.0.2.1'])
# api.set_xfer(['192.0.2.2'])
# api.add_zone('new.example.com')
# api.move_zone('example.com', 'ANOTHER_SERVICE')
# api.delete_zone('example.com')
```

Не предполагается, что все операции настроек зоны имеют одинаковую семантику черновика: сверяйтесь с [DNS API NIC.RU](https://www.nic.ru/help/upload/file/API_DNS-hosting.pdf) перед их выполнением. Исходная документация библиотеки: [nic-api](https://pypi.org/project/nic-api/).
