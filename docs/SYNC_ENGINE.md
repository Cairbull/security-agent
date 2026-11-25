# Sync Engine Runtime — архитектурная спецификация

Статус: согласованная целевая архитектура Session Lifecycle. Она отделяет уже существующую функциональность от целевого поведения; описание целевого поведения не означает, что оно реализовано.

## 1. Назначение и границы

Синхронизация разделена на планирование и исполнение. `SyncScheduler` выбирает источник, режим синхронизации и момент запуска по `SyncPolicy` и checkpoint состояния. `SyncEngine` исполняет выбранный запуск: управляет lease/fencing, `SourceRun`, логической сессией, `SyncContext`, страницами, транзакциями и checkpoint. Scheduler не выполняет сбор страниц и не меняет данные источника; Collector не выбирает режим или окно и не работает с БД.

| Компонент | Ответственность |
|---|---|
| Settings и SyncPolicy | Settings загружает конфигурацию; из Settings явно строится неизменяемый `SyncPolicy`, передаваемый Scheduler/Engine. Поток конфигурации: `.env → Settings → SyncPolicy`. |
| SyncScheduler | Определяет, какой режим синхронизации наступил по расписанию и отдельным checkpoint incremental/reconciliation; передаёт выбранную работу Engine. |
| SyncEngine | Выполняет SourceRun и SyncSession, lease/fencing, транзакции, cursor и session checkpoint, watermark, ограниченные повторы и контролируемую финализацию. |
| Collector | Получает страницу, проверяет ответ источника и преобразует его в `CollectorPage`/`RawSourceRecord`; stateless, без БД, SourceRun, SourceSyncState и Storage. |
| Source Registry | Хранит идентичность источника, `enabled`, историю SourceRun и SourceSyncState. |
| Source Record Storage | Хранит идентичность исходной записи, канонизацию, hash, ревизии и проверку размера. |
| Notification Service | Независимо доставляет уведомления. Сбой канала, включая Telegram, не меняет результат синхронизации. |

Первый Session Lifecycle и специализированный Collector реализуются только для NVD. Общие реестры, SourceRun, lease и Storage остаются пригодными для остальных зарегистрированных источников. Сетевые вызовы выполняются вне транзакций БД. Для NVD HTTP timeout не должен превышать 30 секунд. Lease длится 5 минут и продлевается после каждой успешно сохранённой страницы.

## 2. Конфигурация и контракты

Конфигурация строится явно: `.env → Settings → SyncPolicy`. Scheduler и Engine получают `SyncPolicy` как зависимость; они не читают окружение напрямую. Все параметры политики должны валидироваться при построении Settings/Policy. Состав и значения параметров, кроме явно заданных в разделе 9, не следует считать утверждёнными по умолчанию.

Целевой Collector получает неизменяемый контекст текущего запроса:

```python
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

SyncMode = Literal["initial", "incremental", "reconciliation"]
SyncPhase = Literal[
    "initial_history",
    "initial_catchup",
    "incremental",
    "reconciliation",
]

@dataclass(frozen=True)
class SyncContext:
    mode: SyncMode
    phase: SyncPhase
    session_id: str
    window_index: int
    window_start: datetime
    window_end: datetime
    historical_start: datetime | None = None
    initial_session_started_at: datetime | None = None
```

Контракт Collector: `fetch_page(cursor: str | None = None, context: SyncContext | None = None) -> CollectorPage`. Scheduled execution всегда вызывает его с positional cursor и непустым контекстом, построенным из сохранённого `ActiveSyncSession`; перед Fetch Engine fenced-транзакцией проверяет lease, enabled, `needs_review`, сессию и cursor. Legacy execution без сессии вызывает старый однопараметричный `fetch_page(cursor)` и не создаёт фиктивный контекст. Все даты контекста — timezone-aware UTC. Внутренние интервалы всегда полуоткрытые: `[start, end)`. Контекст описывает неизменные границы текущего окна и не содержит Engine/DB объектов, SourceRun, SourceSyncState или секретов. Cursor хранит только версионированную позицию Collector, включая NVD `startIndex`; границы окна в cursor не дублируются.

Для сравнения NVD `totalResults` Collector должен получить зафиксированное значение текущего окна при каждом Fetch. Текущий `SyncContext` в этом документе такого поля не содержит; `CollectorPage` также пока не описывает возврат `totalResults`. Будущий контракт должен передавать ожидаемое значение Collector и возвращать Engine полученное значение и признак расхождения (либо эквивалентные данные через явно определённый механизм). Это требование к будущему контракту, а не описание существующих полей.

`CollectorPage.has_more` и `SyncResult.more_pages` означают, что существует следующая страница **в текущем контексте и окне**. `more_pages=False` завершает пагинацию этого окна; это само по себе не означает завершение логической сессии. `SyncResult.session_pending` означает, что SyncSession остаётся незавершённой после данного SourceRun. Например, при bounded остановке сессия pending; после последней страницы окна она также может оставаться pending, если есть следующее окно/фаза. Cursor/`next_cursor` требуется, когда `more_pages=True`; `session_pending` не подменяет это правило.

Для initial session `created_at` — фиксированное время её начала. Engine копирует его в `initial_session_started_at`; в фазе catch-up сохраняется инвариант `catchup_start == created_at`. Engine строит каждый `SyncContext` из сохранённой сессии, а не из последнего времени запуска. Collector не кэширует контекст и не хранит состояние между вызовами.

## 3. SourceRun, SyncSession и checkpoint

`SourceRun` — один технический запуск Engine с собственным lease и результатом. `SyncSession` — полная логическая синхронизация, которая может продолжаться в нескольких SourceRun. Отдельная таблица SyncSession не нужна: текущая активная сессия хранится в nullable `SourceSyncState.active_sync_session`; `NULL` означает, что активной сессии нет. Отдельное session status table не создаётся.

`SourceSyncState` хранит состояние источника, cursor, lease, ошибки и checkpoint. Раздельные checkpoint расписания:

| Поле | Назначение |
|---|---|
| `data_watermark` | Верхняя граница завершённого основного потока, используемая для incremental планирования. |
| `last_reconciliation_upper_bound` | Верхняя граница последней завершённой reconciliation-сессии, используемая отдельно для reconciliation планирования. |
| `active_sync_session` | Версионированный неизменяемый план незавершённой сессии и её текущая фаза/окно. |
| `cursor` | Collector-owned позиция страницы в текущем окне. |

Checkpoint не взаимозаменяемы. `last_success_at` остаётся временем успешного SourceRun, а не watermark данных. Scheduler определяет due отдельно для incremental и reconciliation по их checkpoint и политике расписания.

`active_sync_session` содержит как минимум версию формата, `session_id`, mode/phase, `window_index`, `window_start`, `window_end`, `created_at` и фиксированные границы/параметры соответствующего плана. Поля, не относящиеся к режиму, могут быть `null`. Пример initial history session:

```json
{
  "version": 1,
  "session_id": "opaque-stable-id",
  "mode": "initial",
  "phase": "initial_history",
  "window_index": 0,
  "window_start": "1999-01-01T00:00:00Z",
  "window_end": "1999-04-30T00:00:00Z",
  "created_at": "2026-01-01T00:00:00Z",
  "historical_start": "1999-01-01T00:00:00Z",
  "history_upper_bound": "2026-01-01T00:00:00Z",
  "catchup_start": null,
  "catchup_upper_bound": null,
  "target_watermark": null,
  "incremental_start": null,
  "incremental_overlap_days": null,
  "reconciliation_upper_bound": null,
  "reconciliation_start": null,
  "reconciliation_overlap_days": null
}
```

Пример показывает состояние `initial_history`: catch-up поля остаются `null`, пока сессия в этой фазе. При переходе к `initial_catchup` Engine устанавливает `catchup_start == created_at` и фиксирует `catchup_upper_bound`. Пример иллюстрирует формат `ActiveSyncSession` в текущем дереве, а не гарантию, что Engine уже сохраняет или исполняет его. Для incremental план сохраняет вычисленные `incremental_start`, `target_watermark` и применённое перекрытие. Для reconciliation сохраняются `reconciliation_start`, `reconciliation_upper_bound`, окно и применённое перекрытие. Resume использует сохранённые значения и не вычисляет границы заново из текущих настроек.

Расширенная сверка baseline `totalResults` и отметка окна для reconciliation остаются возможным будущим расширением активной сессии. Текущий NVD Collector перечитывает `totalResults` на каждом ответе, не сохраняет baseline и не требует изменения контракта/состояния сессии.

## 4. Watermark и завершение checkpoint

`data_watermark` — фиксированная верхняя граница NVD `lastModified`, до которой полностью обработаны основной поток и все запланированные окна/фазы соответствующей сессии. Он не равен `last_success_at`, `SourceRun.finished_at`, времени HTTP-запроса или получения ответа.

Watermark соответствующего checkpoint продвигается только при полной успешной финализации соответствующей логической сессии. Для initial sync `data_watermark` остаётся `NULL` до окончания истории и catch-up. Incremental сессия обновляет основной `data_watermark`; reconciliation обновляет только `last_reconciliation_upper_bound` и не изменяет основной watermark. Bounded/failed run, ошибка страницы, потеря lease или частичная сессия не продвигают checkpoint.

Плановая reconciliation ограничена lookback диапазоном и не доказывает обработку всех более ранних дат. При пропуске расписания её диапазон может расширяться по отдельному checkpoint согласно правилам раздела 6.3.

## 5. NVD session flows

NVD CVE API 2.0 использует offset pagination `startIndex`/`resultsPerPage`, фильтры дат и ограничение диапазона запроса. Окна фиксируются Engine до первого Fetch и имеют внутренние полуоткрытые границы `[start, end)`. Внешняя API-семантика дат должна быть проверена до реализации адаптации границ. См. [официальную документацию NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities).

### 5.1. Initial historical load

1. Если `data_watermark IS NULL` и активной сессии нет, Scheduler выбирает initial sync, а Engine создаёт initial session.
2. При создании фиксируются начало истории и `history_upper_bound` для фазы.
3. `initial_history` запрашивает CVE по последовательным окнам публикации, не превышающим лимит NVD API.
4. При переходе к `initial_catchup` Engine устанавливает `catchup_start` равным времени создания initial session (`created_at`) и фиксирует `catchup_upper_bound`. Используется `lastModified`, диапазон разбивается на окна.
5. После всех catch-up окон Engine одной fenced транзакцией фиксирует соответствующий watermark, очищает cursor и `active_sync_session`, завершает SourceRun и освобождает lease.

Catch-up предназначен для получения CVE, изменившихся во время длительной истории. Он не гарантирует обнаружение исторической CVE, пропущенной из-за изменения offset в publication window и не менявшейся во время catch-up. Reconciliation уменьшает этот риск только для покрываемого диапазона.

### 5.2. Incremental session

1. После initial session Scheduler использует `data_watermark = W` и политику incremental расписания.
2. При создании сессии Engine фиксирует `target_watermark = U`, `incremental_start = W - overlap_days` и применённое перекрытие. Предварительное начальное перекрытие — 7 дней; оно конфигурируется.
3. Фаза запрашивает `lastModified` в последовательных окнах до `target_watermark`.
4. Только по полной финализации сессии `data_watermark` становится `U`.

При первом incremental запуске после initial sync начало запроса с перекрытием намеренно повторяет часть данных; Storage дедуплицирует одинаковые ревизии.

### 5.3. Reconciliation session

Reconciliation — отдельная сессия по `lastModified`, ограниченная lookback диапазоном. Предварительный первый lookback — 30 дней; точная периодичность запуска остаётся открытой. Для первой сессии, когда `last_reconciliation_upper_bound IS NULL`, начало — зафиксированный верхний предел минус lookback. Для последующих сессий пусть `C` — предыдущий завершённый reconciliation checkpoint, `U` — новый зафиксированный upper bound, `L` — lookback, `O` — настраиваемый overlap. Начало выбирается так, чтобы покрыть пропущенное расписание и перекрытие: более раннее из `C - O` и `U - L`. Если диапазон расширился, он режется на последовательные окна.

При завершении всех окон записывается `last_reconciliation_upper_bound = U`; bounded/failed run сохраняет старый checkpoint и текущую сессию. Reconciliation не меняет `data_watermark`.

## 6. NVD pagination, интервалы и полнота

### 6.1. Границы интервалов

Внутренние интервалы Engine имеют семантику `[start, end)` и сохраняются без изменения. NVD Collector передаёт ISO 8601 UTC с миллисекундами: начало округляется вниз, конец вверх. Таким образом, представление запроса не сужает исходный диапазон; точные миллисекундные границы остаются прежними. В проверенном эксперименте NVD включал обе границы, поэтому соседние API-запросы могут пересекаться в общей граничной точке. Дубликаты CVE безопасны для хранения благодаря дедупликации по CVE ID и hash исходного payload; изменение payload создаёт новую редакцию. Не следует трактовать это перекрытие как изменение внутренней семантики окон.

Если NVD возвращает пустую страницу при `startIndex < totalResults`, Collector сообщает ошибку парсинга вместо завершения окна. Пустая страница принимается как последняя, если `startIndex >= totalResults`. Ответы HTTP 500, 502, 503 и 504 маппятся на `CollectorNetworkError` и могут попасть в существующие ограниченные повторы Sync Engine; 404 остаётся `CollectorResponseError`.

### 6.2. `totalResults` по окну

Текущий NVD Collector использует `totalResults` ответа для решения о наличии следующей страницы и перечитывает его на каждом запросе; значение не сохраняется в `active_sync_session`. Поскольку состав выборки может измениться, результат сравнения не трактуется как snapshot-гарантия. Изменение offset-позиций может привести к пропуску или повторной выдаче записей.

`SyncContext`, `ActiveSyncSession` и `CollectorPage` не содержат baseline `totalResults` и не требуют изменения общего контракта для текущего поведения.

### 6.3. Ограничения полноты

Offset pagination не имеет установленной здесь гарантии snapshot isolation или стабильных offset-позиций между запросами. Изменение набора результатов может привести к дублям или пропускам; архитектура не заявляет, что offset pagination lossless.

Фиксированные окна, upper boundary, cursor resume, incremental overlap, reconciliation, повторное чтение `totalResults` и дедупликация уменьшают отдельные риски, но не гарантируют отсутствие пропусков. Reconciliation ограничена своим диапазоном и не является полной исторической сверкой. Нельзя заявлять exactly-once или отсутствие пропусков.

## 7. Планирование и исполнение SourceRun

### 7.1. Выбор работы Scheduler

Scheduler вычисляет due отдельно для incremental и reconciliation по `SyncPolicy` и их checkpoint. Initial выбирается, если основной watermark отсутствует и активной сессии нет. Если активная сессия существует, она имеет приоритет и продолжается независимо от того, что другое расписание стало due. Если одновременно due и incremental, и reconciliation, incremental выбирается первым; reconciliation может быть выбрана при следующем запуске, если остаётся due. Это правило выбора не переносит ответственность за планирование в Engine.

### 7.2. Создание и resume SourceRun

Engine в короткой транзакции SQLite `BEGIN IMMEDIATE`:

1. Находит включённый Source и проверяет активное владение.
2. При действующем lease отклоняет параллельный запуск.
3. При истёкшем lease закрывает прежний running SourceRun как `RUN_INTERRUPTED`, учитывает отказ один раз и сохраняет ранее committed cursor/session/checkpoint.
4. Создаёт новый SourceRun и lease, читает checkpoint и активную сессию.
5. При наличии валидной активной сессии продолжает её неизменённый план; при отсутствии создаёт выбранный Scheduler режим.
6. Строит `SyncContext` и вызывает Collector.

Ни один watermark не меняется вне проверки текущего `active_run_id`, running SourceRun и действующего lease.

### 7.3. Планирование окон и страниц

Окна рассчитывает Engine или его чистая доменная функция, не Collector и не cursor parser. До первого Fetch Engine сохраняет `window_index=0`, `window_start`, `window_end` и фиксированные границы всей фазы в `active_sync_session`. Максимальная длительность NVD date-filter окна определяется ограничением API. После полной пагинации окна Engine атомарно сохраняет следующее окно/фазу и начальный cursor. После последнего окна Engine переходит к следующей фазе либо завершает логическую сессию.

На resume Engine загружает сохранённые границы и не пересчитывает их. Для новой страницы того же окна передаёт сохранённый cursor; для нового окна Collector получает начальную позицию. `more_pages` отражает только наличие страницы в этом окне, а `session_pending` — незавершённость полной SyncSession.

### 7.4. Транзакции и bounded runs

HTTP выполняется вне транзакции. Перед Fetch и перед сохранением Engine проверяет enabled, lease и fencing. В одной транзакции сохраняются записи страницы, cursor/checkpoint страницы, счётчики SourceRun и продление lease.

Финальная страница полной сессии, её записи, очистка cursor/session, продвижение соответствующего watermark/checkpoint, успешное завершение SourceRun/SourceSyncState и освобождение lease фиксируются атомарно.

`max_pages` ограничивает число сохранённых страниц одного SourceRun. При достижении лимита SourceRun успешно завершается, lease освобождается, активная сессия и checkpoint продолжения сохраняются. Результат имеет `session_pending=True`; `more_pages` определяется наличием следующей страницы текущего окна. Следующий SourceRun продолжает эту же сессию с новым lease. Частичный прогресс не считается завершением сессии.

### 7.5. Ошибки, crash и takeover

- Ошибка до commit страницы откатывает данные и checkpoint этой страницы; следующий запуск повторяет её с последней сохранённой позиции.
- Crash после commit страницы оставляет записи и cursor согласованными.
- Ошибка после нескольких committed страниц сохраняет эти данные, cursor и активную сессию; watermark не продвигается.
- При истечении lease во время Fetch прежний владелец отбрасывает ответ при проверке fencing; новый владелец продолжает с последнего committed состояния.
- Поздний сбой не продвигает watermark, пока все окна и фазы соответствующей сессии не завершены.
- Некорректный cursor, JSON сессии или противоречивый checkpoint приводят к fail closed; автоматический сброс состояния запрещён.

## 8. Восстановление и ошибки целостности

Legacy cursor без валидной соответствующей активной сессии не интерпретируется как checkpoint для новой модели. Engine fail closed и не сбрасывает cursor/session автоматически.

Recovery CLI предоставляет оператору явный выбор с подтверждением:

- **resume** — продолжить существующую валидную сессию без изменения её фиксированных границ;
- **reset** — контролируемо закрыть старую сессию и создать новую сессию с начальной позицией выбранного режима.

Recovery выполняется транзакционно с проверкой lease/fencing. Для `needs_review` восстановление также требует явного подтверждения оператора. Обычное завершение SourceRun не сбрасывает счётчик ошибок парсинга страницы. При malformed session JSON или inconsistent checkpoint Engine останавливается без попытки починить состояние автоматически.

## 9. Политика ошибок и уведомлений

### 9.1. Сетевые ошибки и ограничение SourceRun

Временные сетевые ошибки получают ограниченные retries внутри SourceRun, затем ожидают следующего планового запуска. Начальные настраиваемые значения: 3 HTTP-вызова всего, включая первый; задержки между тремя попытками — 10 и 30 секунд; 60 секунд — настраиваемый максимальный backoff для будущих retry sequences, а не третья задержка в этой последовательности. Общий лимит времени SourceRun — настраиваемые 5 минут. После исчерпания retries сессия/checkpoint сохраняются для продолжения по расписанию.

### 9.2. Ошибки парсинга и `needs_review`

Ошибки парсинга учитываются для конкретной проблемной страницы внутри одной SyncSession и сохраняются между SourceRun. Идентификатор страницы определяется так:

```text
cursor_fingerprint = SHA256("cursor:null")                         # cursor is null
cursor_fingerprint = SHA256("cursor:text:" + UTF8(cursor))          # cursor is text
page_error_key = SHA256(UTF8(JSON([session_id, phase, window_index, cursor_fingerprint])))
```

JSON сериализуется компактно, без пробелов и с `ensure_ascii=False`; итоговые хеши записываются строчными hex-символами. `cursor_fingerprint` — криптографический хеш текущего cursor; исходный cursor не сохраняется как идентификатор ошибки. Отдельный префикс для `null` отличает начальную страницу от пустой текстовой строки. Счётчик относится к одной странице в одной SyncSession; переход к другой фазе или окну даёт другой ключ. Ключ и соответствующая страница должны распознаваться между разными SourceRun.

Первая ошибка планирует повтор через 15 минут. Вторая ошибка той же страницы переводит NVD в `needs_review`. Счётчик не сбрасывается при обычном завершении SourceRun.

Текущие `SyncContext` и `ActiveSyncSession` не определяют хранение page error counters. Будущая реализация должна хранить счётчик по `page_error_key` в состоянии сессии либо в другой явно выбранной структуре, переживающей SourceRun. Если выбранное хранение требует дополнительного поля/структуры в `active_sync_session`, это потребует изменения будущего контракта/сериализуемого состояния; решение о миграции здесь не принимается.

`needs_review` хранится в SourceSyncState и блокирует создание новых NVD-сессий; другие источники продолжают работать. Выход из `needs_review` требует явного подтверждения оператора через recovery CLI. Для него доступны подтверждённые оператором resume существующей сессии или controlled reset с созданием новой сессии. Политика не предполагает автоматического сброса счётчика.

### 9.3. Контролируемые ошибки и уведомления

Текущие классы Collector ошибок отображаются в контролируемые коды: `COLLECTOR_NETWORK_ERROR`, `COLLECTOR_TIMEOUT_ERROR`, `COLLECTOR_RATE_LIMIT_ERROR`, `COLLECTOR_RESPONSE_ERROR`, `COLLECTOR_PARSING_ERROR`, `COLLECTOR_CURSOR_ERROR`. Некорректный DTO — `INVALID_COLLECTOR_PAGE`, некорректный payload — `SOURCE_RECORD_INVALID`, БД — `DATABASE_ERROR`, цикл — `CURSOR_CYCLE`; неизвестное исключение — `SYNC_INTERNAL_ERROR`.

Notification Service отделён от SyncEngine. Временные ошибки группируются с cooldown; ошибки парсинга и сохранения вызывают уведомление; критические ошибки целостности и checkpoint уведомляются немедленно. Недоступность Telegram или другого транспорта не меняет итог синхронизации и не должна терять состояние её checkpoint.

## 10. Схема, миграции и совместимость

Существующие миграции не редактируются. В текущем рабочем дереве уже присутствует отдельная migration `0006_source_sync_session_state`, добавляющая nullable `data_watermark`, `active_sync_session` и `last_reconciliation_upper_bound` в `source_sync_state`; модель `SourceSyncState` содержит соответствующие поля. Наличие файлов в рабочем дереве не означает, что миграция применена к любой существующей базе.

Миграция 0006 оставляет новые поля существующих источников пустыми и не меняет cursor автоматически, не пересчитывает `last_success_at` и не утверждает полноту прежних сборов. Перед использованием нового NVD session lifecycle старый cursor без валидной сессии требует explicit recovery; автоматический reset запрещён.

`SourceRun.status` остаётся `running`, `succeeded` или `failed`; отдельный статус `partial` и отдельная SyncSession таблица не добавляются. Текущая модель ограничивает `SourceSyncState.status` значениями `never_run`, `running`, `succeeded`, `failed`; для утверждённого `needs_review` потребуется согласованное изменение модели и отдельная schema migration после 0006. Изменение модели без обновления CHECK constraint не обеспечивает рабочий статус.

Текущая модель не задаёт хранение page error counters или window `totalResults` baseline/флага reconciliation. Если будущая реализация не сможет хранить их в расширенном состоянии активной сессии и потребует отдельного поля/структуры БД, схема потребует отдельного согласованного изменения. Эта спецификация не проектирует такую миграцию. Не следует менять Source Record Storage только ради watermark/session lifecycle.

## 11. Открытые вопросы

Следующие вопросы остаются открытыми и не разрешаются этой спецификацией:

1. Подтверждённая API семантика включительности/точности границ NVD, необходимая для перевода `[start, end)` без дыр. Доменное начало Initial History агента зафиксировано как `1999-01-01T00:00:00Z`; это не утверждение о полноте NVD с этой даты.
2. Точная периодичность запуска reconciliation; формула покрытия диапазона при задержке или пропуске расписания задана в разделе 5.3.
3. Нужны ли `session_id` и дополнительные session audit поля в SourceRun; в MVP их можно получить из `active_sync_session`.
4. Официальные фактические NVD rate limits, API key policy и безопасный темп запросов; эти значения необходимо проверить до NVD Collector.
5. Поддерживает ли NVD API стабильный порядок или snapshot для выборки; гарантия snapshot pagination здесь не установлена.
6. Как recovery CLI идентифицирует конкретную проблемную страницу для resume после parsing error, если Collector не может выдать следующий cursor. Реализация должна соответствовать утверждённому per-page счётчику и не сбрасывать его молча.

## 12. Текущая реализация и границы целевой архитектуры

В текущем дереве есть SourceRun, SourceSyncState, SQLite lease/fencing, транзакционное сохранение страниц и cursor, `SyncContext` DTO, versioned `ActiveSyncSession` JSON codec, `SyncPolicy`, Clock/Sleeper, SyncScheduler, `SqliteSchedulerRepository`, `run_scheduled_sync()` и `SyncStaleDecisionError`. Миграции 0006 и 0007 подготовлены в рабочем дереве; наличие файлов не означает, что они применены к каждой базе.

Для scheduled `run_source_sync` создание новой ActiveSyncSession и восстановление существующей выполняются при захвате lease. Проверка решения, создание SourceRun, lease и сохранение нового session plan атомарны; новый план сохраняется до Fetch. Initial History использует постоянную нижнюю границу `1999-01-01T00:00:00Z`. При resume Engine проверяет JSON/version и session ID, сохраняет границы плана и cursor; cursor без сессии приводит к fail closed. Перед каждым scheduled Fetch Engine повторно проверяет lease/fencing, enabled, `needs_review`, сохранённый план и ожидаемый cursor в fenced-транзакции и формирует SyncContext из прочитанного плана. Прямой legacy-вызов `run_source_sync` без ScheduleDecision сохраняет прежнее поведение без создания SyncSession и вызывает Collector только с cursor. `SyncResult.session_pending` отражает наличие незавершённой логической сессии независимо от `more_pages`, который относится к текущему окну.

Session Lifecycle для Initial Sync реализован: Engine сохраняет и возобновляет план, проходит окна Initial History, атомарно переводит последнюю страницу History в Initial Catch-up и при последней странице Catch-up атомарно сохраняет записи и счётчики, продвигает `data_watermark`, обновляет `last_initial_completed_at` и `last_success_at`, очищает сессию и cursor, завершает SourceRun и освобождает lease. После этой terminal-транзакции `session_pending=False`; bounded остановка до неё сохраняет сессию для resume. Создание/возобновление сессий Incremental и Reconciliation, их окна и контекст поддерживаются, но terminal finalization и продвижение соответствующих mode-specific checkpoints для этих режимов не входят в реализованный lifecycle.

Ограничения текущей фазы: deadline проверяется после возврата из Fetch и после сохранения страницы; если после сохранения остаются страницы, SourceRun завершается с сохранённым cursor до следующего Fetch. Deadline не может прервать уже выполняющийся блокирующий `Collector.fetch_page()`. Recovery CLI, lifecycle parsing-счётчика и передача NVD `totalResults` между Fetch и Notification Service ещё не реализованы; `SyncContext` и `ActiveSyncSession` не хранят `totalResults` и parsing-счётчики.

Этот документ описывает утверждённое целевое поведение и отдельно отмечает реализованные компоненты; само наличие целевого контракта не означает, что он уже доступен в runtime.
