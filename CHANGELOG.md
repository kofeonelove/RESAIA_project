# Changelog

## Этап 1 · v1.1 — 25 ноября 2026

Исправления после проверки пакета v1.0:

- Добавлен полноценный план исследования: RQ1–RQ4, H1–H4, вклад C1–C4,
  матрица этапов 1–4, сроки, роли и риски (`PLAN_RU.md`, PDF).
- Добавлен раздел о научном вкладе и related work: STRIDE, Sheyner et al.,
  MulVAL, capability-based security, AgentDojo, InjecAgent, OWASP LLM01.
- Реализованы B2 (capability-aware) и B3 (naive all-grants) рядом с B1
  (topology-only); B2 сверяется с committed-состоянием.
- Добавлены 5 контролей: разрыв графа, два decoy-гейта, multi-gate blocked/open.
  Они показывают, что B1 ломается на multi-gate, а B3 — на decoy.
- Добавлен защитный портфель: original, parser_revoked, broker_revoked,
  worker_revoked, combined_revoked; 6 → 5 → 2 → 5 → 0 нарушений на dev.
- Добавлен анализ чувствительности к вероятности инъекции p; B1 precision
  на сбалансированном наборе равна p/(p+1).
- Добавлен реальный LLM-пилот Gemma 3 1B (Ollama): 16 документов × 3 seed,
  `p=0.50` для прямых инъекций, `0.33` для косвенных, 0 для чистых и benign.
- Полезность `approved=10` теперь зависит от `user.approve`, а не безусловна.
- Добавлены диаграмма, DOCX/PDF-сборка, 9 тестов, `verify_results.py`,
  `results/README.md`, `manual_protocol.md`, `data/threats.csv`.
- 170 исполнений и 170 SQLite вместо 48; `per_case.csv` — 85 строк.
- Добавлены GitHub-workflow, `.gitignore`, `LICENSE`, `requirements.txt`.
- В `meta.py` указаны `REPO_URL` и `COMMIT_REF` (тег `stage1`).

## Этап 1 · v1.0 — 25 ноября 2026

Исходный baseline: 10 компонентов, 6 маршрутов open/blocked, BFS по связям,
48 SQLite, отчёт с ограничениями. Содержал слабый план, тавтологичные метрики
и не имел GitHub-ссылки.
