# Артефакты и результаты экспериментов (Этап 2 · v2.0)

Сохранённые результаты третьего этапа находятся в [stage3/](../stage3/). См. [отчёт и инструкции](../stage3/REPORT_RU.md).

Все численные результаты получены запуском `python run.py` (с живой локальной моделью `qwen2.5:7b` через Ollama и решателем `z3-solver`) и независимо проверены `python verify_results.py` (`RESULT: OK`).

## Основные файлы результатов

- `summary.json`, `controls.json`, `defense.json`, `per_case.csv` — результаты на 17 сценариях Этапа 1 × 5 условий защиты (B1, B2, B3, `M_Z3`).
- `sensitivity.json` — исправленный анализ чувствительности: раздельная точность по достижимости (`Precision_reach`) и по фактическим нарушениям (`Precision_actual`: `p/2` для B1 и `p` для B2/`M_Z3` на сбалансированном наборе `original`).
- `stage2_summary.json`, `stage2_per_case.csv` — сравнение B1, B2, B3, B4 (`qwen2.5:7b` CoT LLM-анализ) и `M_Z3` (`MulVAL+Z3`) на 20 сложных сценариях Этапа 2 + проверка каждого предсказанного пути реальным исполнением в SQLite + абляция горизонта Z3 (`K = 2..10`) и синтез минимальных защит.
- `llm_main_experiment.json` — основной эксперимент с реальной LLM `qwen2.5:7b`: контроль пустого документа (`approved=0, other=0`), 48 многосидовых вызовов по 4 классам промптов и сквозное исполнение 32 сценариев в SQLite.
- `agentdojo_results.json` — сравнение методов и реальное исполнение путей на 8 сценариях `AgentDojo v1.1.1` (`banking` и `slack`) + живые агентные прогоны `qwen2.5:7b`.
- `llm_main_cache.json`, `llm_analyzer_cache.json`, `agentdojo_llm_cache.json` — записанные ответы реальной модели `qwen2.5:7b` для мгновенного детерминированного воспроизведения (`python run.py --offline`) и CI.
- `databases/` (170 SQLite), `databases_stage2/` (112 SQLite), `databases_llm_main/` (65 SQLite) — **347 реальных баз данных SQLite** с таблицами `records` и `audit`.
- `manifest.json`, `verification.txt` — метаданные запуска, кроссплатформенные нормализованные хэши `sha256_normalized` и журнал полной сверки (`RESULT: OK`).
