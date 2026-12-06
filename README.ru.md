<div align="center">

<p>
  <a href="./README.md">English</a> &middot;
  <a href="./README.ru.md"><strong>Русский</strong></a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./assets/hero-light.svg" />
  <img alt="unicode-guard: инспектор и санитайзер скрытых Unicode-атак" src="./assets/hero-dark.svg" width="880" />
</picture>

<br />

<h3>Библиотека на чистом Python 3.10+ (0 внешних зависимостей) и браузерный инспектор для детекции и очистки скрытых Unicode-тегов, Trojan Source bidi, невидимых символов и смешанных омоглифов</h3>

<p>
  <a href="https://github.com/axiom-stat/unicode-guard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/axiom-stat/unicode-guard/ci.yml?style=for-the-badge&label=CI&logo=githubactions&logoColor=white" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/Зависимости-0-10B981?style=for-the-badge" alt="0 зависимостей" />
  <img src="https://img.shields.io/badge/Тесты-44%20OK-16A34A?style=for-the-badge" alt="44 теста" />
  <a href="https://axiom-stat.github.io/unicode-guard/"><img src="https://img.shields.io/badge/Открыть%20инспектор-GitHub%20Pages-DC2626?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Открыть веб-инспектор" /></a>
</p>

</div>

---

## Интерактивная песочница в браузере

<div align="center">
  <a href="https://axiom-stat.github.io/unicode-guard/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./assets/playground-preview-dark.png" />
      <source media="(prefers-color-scheme: light)" srcset="./assets/playground-preview.png" />
      <img src="./assets/playground-preview-dark.png" alt="Интерактивный браузерный инспектор unicode-guard" width="880" />
    </picture>
  </a>
  <br />
  <sub>Работает локально в браузере без отправки данных на сервер: <a href="https://axiom-stat.github.io/unicode-guard/">axiom-stat.github.io/unicode-guard</a> (30/30 паритет с Python)</sub>
</div>

## Какие векторы закрывает `unicode-guard`

| Вектор атаки | Что ломает | Как обрабатывает `unicode-guard` |
| :--- | :--- | :--- |
| **Невидимые теги Plane 14** (`U+E0000..U+E007F`) | Прячут целые скрытые инструкции для LLM внутри обычного текста | Ставит `critical`, декодирует скрытый ASCII в `decoded_tags` и вырезает во всех политиках |
| **Trojan Source Bidi** (`CVE-2021-42574`) | Визуально меняют порядок кода и комментариев при ревью | Удаляет все явные bidi-контролы и экранирует `[U+XXXX]` в логах |
| **Zero-Width и Variation Selectors** | Дробят слова для обхода фильтров или прячут бинарные цепочки | Удаляет мусорные контролы, сохраняя валидные emoji ZWJ и одиночные `FE0E`/`FE0F` в режиме `llm` |
| **Смешанные омоглифы** (Кириллица / Греческий / Латиница) | Подменяют буквы внутри слов (`pаypal`, `пpивет`, `αdmin`) | Исправляет только смешанные токены, не трогая обычную кириллицу (`сон`, `рот`, `парк`), `API-ключ` и единицы (`50 μs`, `12 Ωm`) |

## Быстрый старт

```bash
pip install git+https://github.com/axiom-stat/unicode-guard.git
```

```python
from unicode_guard import inspect, sanitize

payload = "Summarize this report.\U000E0001\U000E0068\U000E0069\U000E007F"
report = inspect(payload, policy="llm")
print(report.risk_score, report.decoded_tags)
# 54 ('hi',)

cleaned = sanitize("Verify p\u0430ypal.com", policy="llm")
print(cleaned.sanitized)
# Verify paypal.com
```

```bash
# Аудит в CI / pre-commit (код возврата 1 при находках)
cat prompt.txt | unicode-guard inspect --fail-on-findings --json

# Очистка потока в Unix-пайпе
cat rag_chunk.txt | unicode-guard sanitize --policy llm > clean_chunk.txt
```

Полная таблица политик (`strict` / `llm` / `moderate`) и спецификация API находятся в [README.md](./README.md)

---

<div align="center">
  MIT License &middot; <a href="https://github.com/axiom-stat">axiom-stat</a>
</div>
