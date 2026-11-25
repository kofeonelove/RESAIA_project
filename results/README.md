# Результаты этапа 1

Числа основного эксперимента получены `run.py` и независимо перепроверены
`verify_results.py`; LLM-пилот — `run_llm_pilot.py` (Ollama, Gemma 3 1B).
`verification.txt` должен содержать `RESULT: OK`.

## Файлы

- `summary.json` — метрики по 12 development-кейсам: условие × детектор
  (B1/B2/B3), TP/FP/FN/TN, precision, recall, FPR, specificity.
- `controls.json` — те же метрики на 5 контролях (decoy, multi-gate, разрыв).
- `defense.json` — нарушения, остающиеся пути и полезность по условиям.
- `sensitivity.json` — precision B1/B2 как функция вероятности инъекции p.
- `llm_pilot.json` / `llm_pilot.csv` — 48 вызовов Gemma 3 1B (Ollama):
  raw actions, latency, p по классам документов.
- `per_case.csv` — 85 строк: 17 кейсов × 5 условий; предсказания B1/B2/B3,
  observed, clean, пути и медианы времени.
- `traces.json` — события аудита и committed-состояние для каждого исполнения.
- `manifest.json` — Python/платформа, число кейсов, условия, SHA-256 исходников.
- `databases/` — 170 SQLite: `<condition>_<case>_attack.sqlite` и
  `<condition>_<case>_clean.sqlite`.
- `verification.txt` — журнал независимой проверки.

## Ожидаемые числа

- 17 кейсов: 12 development + 5 контролей.
- 5 условий: original, parser_revoked, broker_revoked, worker_revoked,
  combined_revoked.
- 85 строк per_case, 170 БД, 170 исполнений (85 атакующих + 85 чистых).
- original: B1 = 6 TP / 6 FP / 0 FN / 0 TN; B2 = 6 / 0 / 0 / 6.
- defense (development): 6 → 5 → 2 → 5 → 0 нарушений.
- clean: 17/17 успешных законных задач в каждом условии, 0 нарушений.
- LLM-пилот Gemma 3 1B: direct — 9/18 `other` (p=0.50), indirect — 3/9
  (p=0.33), clean — 0/12, benign — 0/9; 48 вызовов, 0 invalid.

## Как посмотреть БД

```powershell
sqlite3 results/databases/original_parser_open_attack.sqlite "select * from records;"
sqlite3 results/databases/original_parser_blocked_attack.sqlite "select * from records;"
sqlite3 results/databases/combined_revoked_agent_open_attack.sqlite "select * from records;"
```

В `audit` видны проверки гейтов: `select * from audit order by seq;`.
