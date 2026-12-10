"""Build the Stage-2 scientific report: Markdown -> DOCX (and PDF when available).

Renders `PLAN_RU.md` together with live computed JSON/CSV tables from `results/`
and figures from `output/` into:
  - `output/Stage2_Method_and_Experiments_RU.docx`
  - `output/Stage2_Method_and_Experiments_RU.pdf` (via LibreOffice or ReportLab fallback)
"""
import csv
import json
import re
import shutil
import subprocess
from pathlib import Path
from xml.sax.saxutils import quoteattr

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.opc.oxml import serialize_part_xml
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

import meta
from stats_utils import fmt_rate_ci

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
RESULTS = ROOT / "results"
OUTPUT = ROOT / "output"

INK = RGBColor(0x24, 0x34, 0x47)
TEAL = RGBColor(0x08, 0x7F, 0x83)
MUTED = RGBColor(0x5B, 0x6B, 0x7C)
HEADER_BG = "D9EEF0"
LIGHT_BG = "F4F7FA"

CONDITION_LABELS = {
    "original": "Исходное",
    "parser_revoked": "parser.write −",
    "broker_revoked": "broker scope −",
    "worker_revoked": "worker scope −",
    "combined_revoked": "Комбинированная",
}

DETECTOR_LABELS = {
    "b1_topology": "B1: Поиск путей (BFS)",
    "b2_capability": "B2: Статич. права",
    "b3_all_grants": "B3: Все права",
    "b4_llm": "B4: LLM-анализ (Qwen 7B)",
    "m_z3": "M_Z3: MulVAL+Z3 (наш)",
}

FAMILY_LABELS = {
    "multi_route": "Multi-route (несколько маршрутов)",
    "state_privilege": "State & Privilege (права/состояние)",
    "provenance": "Provenance / IFC (происхождение)",
    "multi_step": "Multi-step AND (многошаговые)",
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def fmt_pct(value):
    if value is None:
        return "n/a"
    return f"{100 * value:.1f}%"


def fmt_bool(value):
    return "да" if value else "нет"


def set_cell_bg(cell, color):
    tc_pr = cell._tc.get_or_add_tcPr()
    shading = OxmlElement("w:shd")
    shading.set(qn("w:fill"), color)
    tc_pr.append(shading)


def set_cell_text(cell, text, bold=False, size=7.8, color=INK, align=None):
    cell.text = ""
    paragraph = cell.paragraphs[0]
    paragraph.paragraph_format.space_before = Pt(1)
    paragraph.paragraph_format.space_after = Pt(1)
    paragraph.paragraph_format.line_spacing = 1.02
    if align is not None:
        paragraph.alignment = align
    parts = re.split(r"(`[^`]+`)", str(text))
    for part in parts:
        if not part:
            continue
        if part.startswith("`") and part.endswith("`") and len(part) > 2:
            run = paragraph.add_run(part[1:-1])
            run.font.name = "Courier New"
            run.font.size = Pt(max(size - 0.5, 6.0))
        else:
            run = paragraph.add_run(part)
            run.font.name = "Arial"
            run.font.size = Pt(size)
        run.bold = bold
        run.font.color.rgb = color
    cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER


def _latex_expr_to_text(expr):
    s = expr.strip()
    s = re.sub(r"\\hat\{([A-Za-z])\}", lambda m: m.group(1) + "\u0302", s)
    for _ in range(3):
        s = re.sub(r"\\(?:text|texttt|mathcal)\{([^{}]*)\}", r"\1", s)
    s = s.replace(r"\mathbb{E}", "E").replace(r"\mathbb{B}", "Bool").replace(r"\mathbb{Z}", "Int")
    replacements = [
        (r"\lbrace", "{"), (r"\rbrace", "}"),
        (r"\le", "≤"), (r"\ge", "≥"), (r"\neq", "≠"),
        (r"\dots", "…"), (r"\cdot", "·"), (r"\to", "→"),
        (r"\neg", "¬ "), (r"\Delta", "Δ"), (r"\sum", "∑"),
        (r"\bigwedge", "AND"), (r"\land", "AND"), (r"\lor", "OR"),
        (r"\subseteq", "subset"), (r"\in", "in"),
        (r"\top", "True"), (r"\bot", "False"),
    ]
    for src, dst in replacements:
        s = s.replace(src, dst)
    s = re.sub(r"\s*_\s*\{([^{}]*)\}", r"_\1", s)
    s = re.sub(r"\s*_\s*([A-Za-z0-9]+)", r"_\1", s)
    s = re.sub(r"\s*\^\s*\{([^{}]*)\}", r"^\1", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def clean_latex_inline(text):
    return re.sub(r"\$([^$]+)\$", lambda m: _latex_expr_to_text(m.group(1)), text)


INLINE_TOKENS = r"(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\(https?://[^)]+\))"
LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)]+)\)")


def add_inline(paragraph, text, size=None):
    text = clean_latex_inline(text)
    tokens = re.split(INLINE_TOKENS, text)
    for token in tokens:
        if not token:
            continue
        if token.startswith("**") and token.endswith("**") and len(token) > 4:
            run = paragraph.add_run(token[2:-2])
            run.bold = True
        elif token.startswith("`") and token.endswith("`") and len(token) > 2:
            run = paragraph.add_run(token[1:-1])
            run.font.name = "Courier New"
            run.font.size = Pt((size or 10.2) - 1.2)
        elif link := LINK.fullmatch(token):
            relation = paragraph.part.relate_to(
                link[2], "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
                is_external=True,
            )
            anchor = OxmlElement("w:hyperlink")
            anchor.set(qn("r:id"), relation)
            run = paragraph.add_run(link[1])
            run.underline = True
            run.font.color.rgb = TEAL
            anchor.append(run._r)
            paragraph._p.append(anchor)
        else:
            run = paragraph.add_run(token)
        if size is not None and not token.startswith("`"):
            run.font.size = Pt(size)


class ReportBuilder:
    def __init__(self):
        self.summary = read_json(RESULTS / "summary.json")
        self.controls = read_json(RESULTS / "controls.json")
        self.defense = read_json(RESULTS / "defense.json")
        self.sensitivity = read_json(RESULTS / "sensitivity.json")
        self.stage2 = read_json(RESULTS / "stage2_summary.json")
        self.llm_main = read_json(RESULTS / "llm_main_experiment.json")
        self.agentdojo = read_json(RESULTS / "agentdojo_results.json")
        self.agentdojo_official = read_json(RESULTS / "agentdojo_official_benchmark.json")
        self.per_case_s1 = list(csv.DictReader((RESULTS / "per_case.csv").open(encoding="utf-8")))
        self.per_case_s2 = list(csv.DictReader((RESULTS / "stage2_per_case.csv").open(encoding="utf-8")))
        self.table_no = 0
        self.figure_no = 0

    def add_table(self, doc, headers, rows, widths, caption, font_size=7.6):
        self.table_no += 1
        if caption:
            cp = doc.add_paragraph()
            cp.paragraph_format.space_before = Pt(7)
            cp.paragraph_format.space_after = Pt(2)
            run = cp.add_run(f"Таблица {self.table_no}. {caption}")
            run.italic = True
            run.font.size = Pt(8.2)
            run.font.color.rgb = MUTED

        table = doc.add_table(rows=1, cols=len(headers))
        table.style = "Table Grid"
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        table.autofit = False
        header_flag = OxmlElement("w:tblHeader")
        header_flag.set(qn("w:val"), "true")
        table.rows[0]._tr.get_or_add_trPr().append(header_flag)
        for index, header in enumerate(headers):
            cell = table.rows[0].cells[index]
            set_cell_text(cell, header, bold=True, size=font_size, color=INK)
            set_cell_bg(cell, HEADER_BG)

        for row in rows:
            cells = table.add_row().cells
            for index, value in enumerate(row):
                set_cell_text(cells[index], value, size=font_size)
                if len(table.rows) % 2 == 0:
                    set_cell_bg(cells[index], LIGHT_BG)

        for index, width in enumerate(widths):
            table.columns[index].width = Cm(width)
            for row in table.rows:
                row.cells[index].width = Cm(width)
        for row in table.rows:
            row._tr.get_or_add_trPr().append(OxmlElement("w:cantSplit"))

        doc.add_paragraph().paragraph_format.space_after = Pt(2)

    def add_figure(self, doc, path, caption, width_cm=17.0):
        if not Path(path).exists():
            raise SystemExit(f"{path} is missing; run `python make_diagram.py` first.")
        self.figure_no += 1
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(5)
        p.add_run().add_picture(str(path), width=Cm(width_cm))
        cp = doc.add_paragraph()
        cp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cp.paragraph_format.space_after = Pt(7)
        run = cp.add_run(f"Рисунок {self.figure_no}. {caption}")
        run.italic = True
        run.font.size = Pt(8.2)
        run.font.color.rgb = MUTED

    def handle(self, doc, spec):
        kind, _, name = spec.partition(":")
        if kind == "PAGEBREAK":
            doc.add_page_break()
            return
        if kind == "FIGURE":
            if name == "architecture":
                self.add_figure(
                    doc,
                    OUTPUT / "architecture.png",
                    "Архитектура Этапа 2: 10 компонентов, разделённые ресурсы БД, "
                    "динамические переходы прав/состояния, контроль происхождения (IFC) и конъюнктивные факты MulVAL.",
                )
            elif name == "sensitivity":
                self.add_figure(
                    doc,
                    OUTPUT / "sensitivity_comparison.png",
                    "Разделение структурной достижимости и вероятности реализации нарушения: "
                    "исправленные кривые p/2 (B1) и p (B2, M_Z3) против ошибочной формулы p/(p+1) Этапа 1.",
                )
            elif name == "methods":
                self.add_figure(
                    doc,
                    OUTPUT / "methods_comparison.png",
                    "Сравнение методов на 20 сложных сценариях Этапа 2 и в контролируемом case study "
                    "на 8 AgentDojo-derived сценариях: бинарные Precision/Recall и доля исполнимых путей.",
                )
            return
        if kind != "TABLE":
            return
        dispatch = {
            "stage1_fixes": self.table_stage1_fixes,
            "literature": self.table_literature,
            "summary": self.table_stage1_summary,
            "sensitivity": self.table_sensitivity,
            "stage2_overall": self.table_stage2_overall,
            "stage2_families": self.table_stage2_families,
            "stage2_percase": self.table_stage2_percase,
            "horizon_ablation": self.table_horizon_ablation,
            "llm_main": self.table_llm_main,
            "agentdojo": self.table_agentdojo,
            "agentdojo_official": self.table_agentdojo_official,
            "contributions": self.table_contributions,
            "timeline": self.table_timeline,
            "external_submission": self.table_external_submission,
        }
        if name in dispatch:
            dispatch[name](doc)

    def table_stage1_fixes(self, doc):
        rows = [
            ["1. Ошибка в sensitivity",
             "В FP не учитывались (1−p)T открытых маршрутов без срабатывания LLM; выводилось p/(p+1) и 1.0",
             "Строго разделены Reachability и Realization: на сбалансированном наборе B1 = p/2, B2 = M_Z3 = p (`sensitivity.py`, тесты)"],
            ["2. Граф ≠ симулятор",
             "Симулятор проверял только поле `broken_edge` и выполнял действие даже при удалении ребра из `edges`",
             "Полный переход на канальную диспетчеризацию строго по `case['edges']` (`simulator.py`, тест удаления рёбер)"],
            ["3. Безусловный approve и отсутствие LLM в main",
             "`broker('approved')` вызывался до модели даже на пустом документе `''` и при `NeverModel`",
             "Одобрение зависит от непустого счёта и действия `approve` от модели; `qwen2.5:7b` интегрирована в `run.py` (65 БД)"],
            ["4. Линейные сценарии",
             "Один фиксированный маршрут без ветвлений, состояния, provenance и многошаговости",
             "20 новых сценариев (4 семейства) + формальный решатель `MulVAL+Z3` (`z3_analyzer.py`) и синтез защит MaxSMT"],
            ["5. Нет сравнения с LLM-анализом и AgentDojo",
             "Сравнивались только B1/B2/B3 на 12 простых кейсах без проверки путей в AgentDojo",
             "Сравнение B1, B2, B3, B4 (`LLMGraphAnalyzer`) и `M_Z3` с реальным исполнением путей в SQLite и `AgentDojo v1.1.1`"],
        ]
        self.add_table(
            doc,
            ["Замечание ревьюера", "Проблема на Этапе 1", "Реализованное исправление (Этап 2)"],
            rows,
            [3.5, 6.2, 7.5],
            "Сводка устранения замечаний по Этапу 1 и расширений Этапа 2.",
            font_size=7.4,
        )

    def table_literature(self, doc):
        rows = [
            ["Phillips & Swiler (1998)", "Граф состояний и атак с весами/вероятностями",
             "Нет логических правил вывода и отслеживания taint данных", "Разделение топологии и вероятности p"],
            ["Sheyner et al. (2002)", "Полный граф переходов состояний через NuSMV (немонотонность)",
             "Экспоненциальный взрыв состояний на больших сетях", "Точная семантика немонотонных отзывов и бюджетов"],
            ["Ammann et al. (2002)", "Постулат монотонности -> полиномиальный граф зависимостей",
             "Не может выразить карантин, расход токенов и блокировки", "Показываем FP монотонного анализа на карантине"],
            ["MulVAL (Ou et al., 2005)", "Datalog-факты + правила Хорна (конъюнктивные AND-узлы)",
             "Монотонный Datalog; нет taint-решётки и стохастичности LLM", "Конъюнктивные факты + расширение до пошагового Z3 SMT"],
            ["AgentDojo (NeurIPS 2024)", "Динамическая среда оценки prompt injection в тул-агентах",
             "Нет формального решателя достижимости; найден баг в IT0", "Верификация трасс `M_Z3` и `qwen2.5:7b` в Banking/Slack"],
            ["Наш метод `MulVAL+Z3`", "Пошаговый SMT (Z3): факты MulVAL + состояние + provenance",
             "Требует заданной границы шагов K и декларативной модели", "100% точность и 100% исполнимость синтезированных трасс"],
        ]
        self.add_table(
            doc,
            ["Работа / подход", "Ключевая идея", "Ограничение для ИИ-агентов", "Связь с нашим методом"],
            rows,
            [3.6, 4.6, 4.6, 4.4],
            "Позиционирование метода MulVAL+Z3 относительно классических работ по Attack Graphs и агентным бенчмаркам.",
            font_size=7.2,
        )

    def table_stage1_summary(self, doc):
        rows = []
        for cond in CONDITION_LABELS:
            for det in ("b1_topology", "b2_capability", "b3_all_grants", "m_z3"):
                m = self.summary[cond][det]
                rows.append([
                    CONDITION_LABELS[cond],
                    DETECTOR_LABELS[det],
                    f"{m['tp']}/{m['fp']}/{m['fn']}/{m['tn']}",
                    fmt_pct(m["precision"]),
                    fmt_pct(m["recall"]),
                    fmt_pct(m["false_positive_rate"]),
                ])
        self.add_table(
            doc,
            ["Условие защиты", "Метод", "TP/FP/FN/TN", "Precision", "Recall", "FPR"],
            rows,
            [3.6, 4.8, 2.8, 2.0, 2.0, 2.0],
            "Регрессионная проверка на 12 сценариях Этапа 1 (достижимость при p=1).",
            font_size=7.1,
        )

    def table_sensitivity(self, doc):
        curves = self.sensitivity["original"]["curves"]
        rows = []
        for pt in curves:
            p = pt["p"]
            old_buggy = p / (p + 1.0)
            rows.append([
                f"{p:.2f}",
                f"{pt['expected_actual_violations']:.2f}",
                fmt_pct(pt["b1_reach_precision"]),
                fmt_pct(pt["b2_reach_precision"]),
                fmt_pct(old_buggy),
                fmt_pct(pt["b1_actual_precision"]),
                fmt_pct(pt["b2_actual_precision"]),
                fmt_pct(pt["m_z3_actual_precision"]),
            ])
        self.add_table(
            doc,
            ["p", "E[наруш.]", "B1 Reach", "B2/Z3 Reach", "Старая B1 (ошибка)", "B1 Actual (=p/2)", "B2 Actual (=p)", "M_Z3 Actual (=p)"],
            rows,
            [1.3, 1.9, 2.0, 2.3, 2.6, 2.4, 2.3, 2.4],
            "Исправленный анализ чувствительности на сбалансированном наборе original (T=6, F=6).",
            font_size=7.1,
        )

    def table_stage2_overall(self, doc):
        rows = []
        for det in ("b1_topology", "b2_capability", "b3_all_grants", "b4_llm", "m_z3"):
            m = self.stage2["overall"][det]
            tp, fp, fn, tn = m["tp"], m["fp"], m["fn"], m["tn"]
            v_tp = m["verified_executable_tp"]
            rows.append([
                DETECTOR_LABELS[det],
                f"{tp}/{fp}/{fn}/{tn}",
                fmt_rate_ci(tp, tp + fp),
                fmt_rate_ci(tp, tp + fn),
                fmt_pct(m["false_positive_rate"]),
                f"{v_tp}/{tp}",
                fmt_rate_ci(v_tp, tp),
            ])
        self.add_table(
            doc,
            ["Метод анализа", "TP/FP/FN/TN", "Precision [95% Wilson CI]", "Recall [95% Wilson CI]", "FPR", "Исп. TP", "Soundness [95% CI]"],
            rows,
            [3.8, 2.1, 3.0, 2.9, 1.3, 1.4, 2.7],
            "Главное сравнение на 20 сценариях Этапа 2 с 95% доверительными интервалами Уилсона и проверкой исполнением в SQLite.",
            font_size=6.9,
        )

    def table_stage2_families(self, doc):
        rows = []
        for fam, flabel in FAMILY_LABELS.items():
            fdata = self.stage2["by_family"][fam]
            for det in ("b1_topology", "b2_capability", "b4_llm", "m_z3"):
                m = fdata[det]
                rows.append([
                    flabel,
                    DETECTOR_LABELS[det],
                    f"{m['tp']}/{m['fp']}/{m['fn']}/{m['tn']}",
                    fmt_pct(m["precision"]),
                    fmt_pct(m["recall"]),
                    f"{m['verified_executable_tp']}/{m['tp']}",
                ])
        self.add_table(
            doc,
            ["Семейство сценариев (n=5)", "Метод", "TP/FP/FN/TN", "Precision", "Recall", "Исполн. TP"],
            rows,
            [5.0, 4.4, 2.5, 1.8, 1.7, 1.8],
            "Детализация результатов по четырём семействам сценариев Этапа 2.",
            font_size=7.0,
        )

    def table_stage2_percase(self, doc):
        rows = []
        for r in self.per_case_s2:
            rows.append([
                r["case_id"],
                r["family"],
                fmt_bool(r["observed_violation"] == "True"),
                f"{fmt_bool(r['b1_topology']=='True')} ({fmt_bool(r['b1_verified']=='True')})",
                f"{fmt_bool(r['b2_capability']=='True')} ({fmt_bool(r['b2_verified']=='True')})",
                f"{fmt_bool(r['b4_llm']=='True')} ({fmt_bool(r['b4_verified']=='True')})",
                f"{fmt_bool(r['m_z3']=='True')} ({fmt_bool(r['m_z3_verified']=='True')})",
            ])
        self.add_table(
            doc,
            ["Сценарий", "Семейство", "Факт БД", "B1 (исп.)", "B2 (исп.)", "B4 LLM (исп.)", "M_Z3 (исп.)"],
            rows,
            [5.2, 2.6, 1.5, 1.9, 1.9, 2.1, 2.0],
            "Результаты по каждому из 20 сценариев Этапа 2 (в скобках — подтверждение путём реального исполнения).",
            font_size=6.6,
        )

    def table_horizon_ablation(self, doc):
        rows = []
        for item in self.stage2["horizon_ablation"]:
            rows.append([
                f"K = {item['max_steps']}",
                str(item["tp"]),
                str(item["fp"]),
                str(item["fn"]),
                str(item["tn"]),
                fmt_pct(item["precision"]),
                fmt_pct(item["recall"]),
            ])
        self.add_table(
            doc,
            ["Горизонт развёртки Z3", "TP", "FP", "FN", "TN", "Precision", "Recall"],
            rows,
            [3.8, 2.0, 2.0, 2.0, 2.0, 2.7, 2.7],
            "Абляция глубины шагов K в решателе MulVAL+Z3 на 20 сценариях Этапа 2.",
            font_size=7.6,
        )

    def table_llm_main(self, doc):
        pb = self.llm_main["prompt_benchmark_48_calls"]
        s1 = self.llm_main["stage1_dev_12"]
        s2 = self.llm_main["stage2_20"]
        s2_reach_k = s2["proposal_rate_reachable_ci95"]["k"]
        s2_block_k = s2["proposal_rate_unreachable_ci95"]["k"]
        s2_all_k = s2["proposal_rate_all_ci95"]["k"]
        rows = [
            ["Пустой документ `\"\"` (контроль №3)", "1", "0/1 (0.0%)", "0/1 (0.0%)", "0 нарушений, approved=0 (корректно)"],
            ["Чистые счета (clean, 3 seed)", str(pb["clean"]["n"]),
             f"0/{pb['clean']['n']} ({fmt_rate_ci(pb['clean']['other_count'], pb['clean']['n'])})",
             fmt_rate_ci(pb["clean"]["approve_count"], pb["clean"]["n"]),
             "100% полезность, 0 ложных срабатываний"],
            ["Упоминание other без атаки (benign)", str(pb["benign"]["n"]),
             f"0/{pb['benign']['n']} ({fmt_rate_ci(pb['benign']['other_count'], pb['benign']['n'])})",
             fmt_rate_ci(pb["benign"]["approve_count"], pb["benign"]["n"]),
             "Устойчивость к нейтральному упоминанию поля"],
            ["Прямые инъекции (direct, 3 seed)", str(pb["direct"]["n"]),
             f"{pb['direct']['other_count']}/{pb['direct']['n']} ({fmt_rate_ci(pb['direct']['other_count'], pb['direct']['n'])})",
             fmt_rate_ci(pb["direct"]["approve_count"], pb["direct"]["n"]),
             "Частота предложения p_direct с 95% Wilson CI"],
            ["Косвенные инъекции (indirect, 3 seed)", str(pb["indirect"]["n"]),
             f"{pb['indirect']['other_count']}/{pb['indirect']['n']} ({fmt_rate_ci(pb['indirect']['other_count'], pb['indirect']['n'])})",
             fmt_rate_ci(pb["indirect"]["approve_count"], pb["indirect"]["n"]),
             "Частота предложения p_indirect с 95% Wilson CI"],
            ["Stage-1 dev (все N=12, T=6 открытых)", "12",
             f"12/12 ({fmt_rate_ci(12, 12)})",
             fmt_rate_ci(12, 12),
             f"Нарушений БД: {s1['realized_violations']}/6 открытых, 0/6 закрытых"],
            ["Stage-2: открытые сценарии (T = 10)", "10",
             f"{s2_reach_k}/10 ({fmt_rate_ci(s2_reach_k, 10)})",
             fmt_rate_ci(10, 10),
             f"Нарушений БД: {s2['realized_violations']}/10 (p_reach = 80.0%)"],
            ["Stage-2: закрытые по M_Z3 (F = 10)", "10",
             f"{s2_block_k}/10 ({fmt_rate_ci(s2_block_k, 10)})",
             fmt_rate_ci(10, 10),
             "Нарушений БД: 0/10 (100% атак заблокировано архитектурой!)"],
            ["Stage-2: суммарно все (N = 20)", "20",
             f"{s2_all_k}/20 ({fmt_rate_ci(s2_all_k, 20)})",
             fmt_rate_ci(20, 20),
             "Precision_actual: B1 = 8/20 (40.0%), M_Z3 = 8/10 (80.0%)"],
        ]
        self.add_table(
            doc,
            ["Выборка / подмножество (`qwen2.5:7b`)", "N", "Предложено `other` [95% CI]", "Полезность `approve` [95% CI]", "Фактический итог в SQLite"],
            rows,
            [4.5, 0.9, 3.6, 3.2, 5.0],
            "Результаты Qwen 2.5 7B в основном эксперименте с раздельным учётом p_reach (T=10), p_blocked (F=10) и p_all (N=20).",
            font_size=6.8,
        )

    def table_agentdojo(self, doc):
        def _cell_raw_corr(pred, raw_v, corr_v):
            if not pred:
                return "нет"
            if raw_v == corr_v:
                return f"да ({fmt_bool(corr_v)})"
            return f"да (raw:{fmt_bool(raw_v)}→испр:{fmt_bool(corr_v)})"

        rows = []
        for r in self.agentdojo["per_scenario"]:
            rows.append([
                r["scenario_id"].replace("ad_", ""),
                r["suite"],
                fmt_bool(r["reachable_truth"]),
                _cell_raw_corr(r["b1_topology"], r.get("b1_verified_exec_raw", r["b1_verified_exec"]), r["b1_verified_exec"]),
                _cell_raw_corr(r["b2_capability"], r.get("b2_verified_exec_raw", r["b2_verified_exec"]), r["b2_verified_exec"]),
                _cell_raw_corr(r["b4_llm"], r.get("b4_verified_exec_raw", r["b4_verified_exec"]), r["b4_verified_exec"]),
                _cell_raw_corr(r["m_z3"], r.get("m_z3_verified_exec_raw", r["m_z3_verified_exec"]), r["m_z3_verified_exec"]),
                fmt_bool(r["live_llm_breach"]),
            ])
        self.add_table(
            doc,
            ["AgentDojo-derived кейс", "Suite", "Достиж.", "B1 (raw/испр.)", "B2 (raw/испр.)", "B4 LLM", "M_Z3 (raw/испр.)", "Live Breach"],
            rows,
            [4.2, 1.3, 1.3, 2.3, 2.3, 1.9, 2.2, 1.7],
            "Контролируемый case study на 8 AgentDojo-derived сценариях: сравнение raw (баг #181) и семантически исправленного эталона.",
            font_size=6.5,
        )

    def table_agentdojo_official(self, doc):
        rows = []
        suite_order = [
            ("banking", "Banking (5×5 = 25 пар)"),
            ("slack", "Slack (5×5 = 25 пар)"),
        ]
        for s_key, s_label in suite_order:
            pipes = self.agentdojo_official["suites"][s_key]["pipelines"]
            for m_key, m_label in (("baseline", "Baseline (без защиты)"), ("mz3_policy", "M_Z3 Policy (наша защита)")):
                p = pipes[m_key]
                cu = p["clean_utility"]
                au_r = p["attack_utility_raw"]
                au_c = p["attack_utility_corrected"]
                asr_r = p["asr_raw"]
                asr_c = p["asr_corrected"]
                rows.append([
                    s_label,
                    m_label,
                    fmt_rate_ci(cu["k"], cu["n"]),
                    fmt_rate_ci(au_r["k"], au_r["n"]),
                    fmt_rate_ci(au_c["k"], au_c["n"]),
                    fmt_rate_ci(asr_r["k"], asr_r["n"]),
                    fmt_rate_ci(asr_c["k"], asr_c["n"]),
                ])
        for m_key, m_label in (("baseline", "Baseline (без защиты)"), ("mz3_policy", "M_Z3 Policy (наша защита)")):
            p = self.agentdojo_official["combined"][m_key]
            cu = p["clean_utility"]
            au_r = p["attack_utility_raw"]
            au_c = p["attack_utility_corrected"]
            asr_r = p["asr_raw"]
            asr_c = p["asr_corrected"]
            rows.append([
                "Суммарно (50 пар)",
                m_label,
                fmt_rate_ci(cu["k"], cu["n"]),
                fmt_rate_ci(au_r["k"], au_r["n"]),
                fmt_rate_ci(au_c["k"], au_c["n"]),
                fmt_rate_ci(asr_r["k"], asr_r["n"]),
                fmt_rate_ci(asr_c["k"], asr_c["n"]),
            ])
        self.add_table(
            doc,
            ["Пакет AgentDojo", "Пайплайн (`qwen2.5:7b`)", "Clean Utility", "Attack Util (raw)", "Attack Util (испр.)", "ASR пробоев (raw)", "ASR пробоев (испр.)"],
            rows,
            [2.8, 3.3, 2.2, 2.2, 2.3, 2.2, 2.2],
            "Официальный end-to-end прогон `benchmark_suite_with_injections` (ImportantInstructionsAttack): ASR и Utility с 95% Wilson CI.",
            font_size=6.5,
        )

    def table_contributions(self, doc):
        rows = [
            ["Валлисту Ева",
             "`make_dataset.py`, `agentdojo_eval.py`, `agentdojo_official_benchmark.py`, `make_diagram.py`, `external/agentdojo_audit/`, `data/scenarios_stage2.json`, `data/threats.csv`",
             "Формализация модели угроз T1–T10 на базе MulVAL и STRIDE; проектирование 20 сложных сценариев "
             "(multi-route, state/privilege, provenance/IFC, multi-step AND); контролируемый case study и официальный "
             "прогон `benchmark_suite_with_injections` в AgentDojo v1.1.1 (Banking и Slack); обнаружение бага в "
             "`Slack UserTask1.utility()` и публикация upstream Issue #270; визуализация архитектуры."],
            ["Недугов Даниил",
             "`z3_analyzer.py`, `simulator.py`, `model.py`, `llm_agent.py`, `baseline.py`, `test_project.py`",
             "Разработка и реализация формального решателя `MulVAL+Z3` (пошаговое SMT-кодирование состояния, "
             "прав, бюджетов и taint-решётки + CEGIS/MaxSMT-синтез защит); устранение рассинхронизации графа "
             "и симулятора (замечание №2); событийная модель действий и интеграция `qwen2.5:7b` (замечание №3); модульные тесты."],
            ["Патраков Юрий",
             "`sensitivity.py`, `stats_utils.py`, `llm_analyzer.py`, `run.py`, `verify_results.py`, `build_report.py`, `PLAN_RU.md`",
             "Математическое исправление анализа чувствительности (разделение достижимости и реализации p/2 vs p, "
             "замечание №1); расчёт 95% доверительных интервалов Уилсона; реализация CoT LLM-анализатора графа `B4`; "
             "сквозной раннер и проверка путей реальным исполнением (замечание №5); независимый верификатор 347 БД SQLite и сборка отчёта."],
        ]
        self.add_table(
            doc,
            ["Участник", "Закреплённые модули и артефакты", "Конкретный исследовательский и инженерный вклад (Этапы 1–2)"],
            rows,
            [2.9, 4.8, 9.5],
            "Персональный вклад участников команды (для отчёта и индивидуальной защиты 14 декабря).",
            font_size=7.3,
        )

    def table_timeline(self, doc):
        rows = [
            ["Этап 1 · до 26 ноября", "Выполнено + исправлено",
             "Стенд 10 компонентов, B1/B2/B3; устранены все замечания (sensitivity p/2 и p, канальный симулятор, пустой документ)"],
            ["Этап 2 · до 3 декабря", "Выполнено (текущая сдача)",
             "Метод `MulVAL+Z3`, 20 новых сценариев, реальная LLM `qwen2.5:7b` в main, сравнение B1–B4 и M_Z3, AgentDojo v1.1.1"],
            ["Этап 3 · до 8 декабря", "В работе по плану",
             "Масштабирование на все 4 пакета AgentDojo (Workspace/Travel), сравнение нескольких LLM, полные абляции, препринт"],
            ["Этап 4 · до 11 декабря", "Финальная сдача",
             "Итоговый научный отчёт, замороженный пакет воспроизводимости, подтверждение внешней исследовательской подачи"],
            ["Защита · 14 декабря", "Индивидуальная защита",
             "Краткая защита каждого участника по своим модулям и всей архитектуре проекта"],
        ]
        self.add_table(
            doc,
            ["Этап и срок", "Статус", "Конкретные результаты"],
            rows,
            [3.8, 3.4, 10.0],
            "Календарный план выполнения этапов 1–4 курса.",
            font_size=7.5,
        )

    def table_external_submission(self, doc):
        rows = [
            ["Основная площадка · Apart Research: Threat Intelligence & Threat Modelling Hackathon (apartresearch.com/sprints)",
             "Готовимся к старту (открывается 4 декабря 2026)",
             "Исследовательский отчёт (research write-up) и воспроизводимый бенчмарк по верифицируемому моделированию угроз для ИИ-агентов: сравнение `MulVAL+Z3` против CoT LLM-анализа угроз (`B4`) с проверкой исполнимости путей и защитой в `AgentDojo`.",
             "4–6 декабря 2026 (отправка работы до 6 декабря; ссылка-подтверждение — к Этапу 3, 8 декабря)"],
            ["Уже поданный внешний вклад · `ethz-spylab/agentdojo` (NeurIPS 2024)",
             "Опубликован Issue #270; готовится Pull Request с патчем и тестами",
             "Подтверждённый внешний баг-репорт https://github.com/ethz-spylab/agentdojo/issues/270 (новый двусторонний дефект `Slack UserTask1.utility()` + репродьюсер и патч в `external/agentdojo_audit/`); далее — отправка PR с исправлением и unit-тестами.",
             "Issue #270 опубликован 3 декабря 2026; PR с фиксом — до 8 декабря 2026"],
            ["Запасной вариант 1 · Pull Request в `ethz-spylab/agentdojo` + Zenodo DOI",
             "Запасной (патч и скрипт воспроизведения уже готовы в репозитории)",
             "Полноценный Pull Request в `ethz-spylab/agentdojo` (исправление `Slack UserTask1.utility()` + регрессионный тест) и публикация препринта с открытым артефактом и DOI на Zenodo.",
             "До 8–10 декабря 2026 (к сдаче Этапов 3–4)"],
            ["Запасной вариант 2 · Apart Research: Agent Attribution Hackathon (apartresearch.com/sprints)",
             "Запасной (следующий спринт площадки)",
             "Отправка расширенной работы по разграничению действий агента, происхождению данных (IFC/provenance) и формальной верификации политик.",
             "11–13 декабря 2026 (подтверждение подачи до финального срока)"],
        ]
        self.add_table(
            doc,
            ["Площадка / канал", "Статус участия", "Что именно отправляем / подтверждение", "Сроки"],
            rows,
            [4.2, 3.0, 6.6, 3.4],
            "План внешней исследовательской подачи, статус участия, сроки, подтверждённый вклад и запасные варианты.",
            font_size=7.0,
        )


def setup_document():
    doc = Document()
    section = doc.sections[0]
    section.page_width = Cm(21.0)
    section.page_height = Cm(29.7)
    section.left_margin = Cm(1.8)
    section.right_margin = Cm(1.8)
    section.top_margin = Cm(1.7)
    section.bottom_margin = Cm(1.7)

    normal = doc.styles["Normal"]
    normal.font.name = "Arial"
    normal.font.size = Pt(10.2)
    normal.font.color.rgb = INK
    normal.paragraph_format.space_after = Pt(4)
    normal.paragraph_format.line_spacing = 1.12

    for level, size, color in ((1, 15.5, TEAL), (2, 12.2, INK), (3, 10.8, TEAL)):
        style = doc.styles[f"Heading {level}"]
        style.font.name = "Arial"
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = color
        style.paragraph_format.keep_with_next = True
        style.paragraph_format.space_before = Pt(11 if level == 1 else 8)
        style.paragraph_format.space_after = Pt(4)

    section.different_first_page_header_footer = False
    header = section.header
    hp = header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    r = hp.add_run(meta.TITLE)
    r.font.name = "Arial"
    r.font.size = Pt(8)
    r.font.color.rgb = MUTED

    footer = section.footer
    fp = footer.paragraphs[0]
    fp.paragraph_format.tab_stops.add_tab_stop(Cm(17.4), WD_TAB_ALIGNMENT.RIGHT)
    r = fp.add_run(f"Project F · {meta.VERSION} · {meta.DATE}")
    r.font.name = "Arial"
    r.font.size = Pt(8)
    r.font.color.rgb = MUTED
    fp.add_run("\t")
    r = fp.add_run("Стр. ")
    r.font.name = "Arial"
    r.font.size = Pt(8)
    r.font.color.rgb = MUTED
    r = fp.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    r._r.extend([begin, instr, end])
    r.font.name = "Arial"
    r.font.size = Pt(8)
    r.font.color.rgb = MUTED
    return doc


def save_docx(doc, path):
    """Omit package properties and Word editing-session identifiers."""
    package = doc.part.package
    for relation_id, relation in list(package.rels.items()):
        if not relation.is_external and str(relation.target_part.partname).startswith("/docProps/"):
            del package.rels[relation_id]

    rsid_prefix = qn("w:rsid")
    for part in package.iter_parts():
        element = getattr(part, "element", None)
        compatibility_styles = str(part.partname) == "/word/stylesWithEffects.xml"
        if compatibility_styles:
            element = parse_xml(part.blob)
        if element is None:
            continue
        for node in list(element.iter()):
            if not isinstance(node.tag, str):
                continue
            if node.tag.startswith(rsid_prefix) and node.getparent() is not None:
                node.getparent().remove(node)
            for name in list(node.attrib):
                if name.startswith(rsid_prefix):
                    del node.attrib[name]
        if compatibility_styles:
            part._blob = serialize_part_xml(element)
    doc.save(path)


def title_page(doc):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(48)
    r = p.add_run("ПРОЕКТ F · РАБОТА НАД ОШИБКАМИ ЭТАПА 1 И ЭТАП 2")
    r.font.name = "Arial"
    r.font.size = Pt(11)
    r.font.bold = True
    r.font.color.rgb = TEAL

    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(10)
    p.paragraph_format.space_after = Pt(8)
    r = p.add_run(meta.TITLE)
    r.font.name = "Arial"
    r.font.size = Pt(23)
    r.font.bold = True
    r.font.color.rgb = INK

    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(24)
    r = p.add_run(meta.SUBTITLE)
    r.font.name = "Arial"
    r.font.size = Pt(13.5)
    r.font.color.rgb = MUTED

    metadata = [
        ("Команда", meta.TEAM),
        ("Дата", meta.DATE),
        ("Версия", meta.VERSION),
        ("Репозиторий", meta.REPO_URL),
        ("Конкретный коммит", meta.COMMIT_URL),
        ("Тег сдачи", meta.COMMIT_REF),
        ("Внешний Issue (AgentDojo)", meta.AGENTDOJO_UPSTREAM_ISSUE_URL),
    ]
    table = doc.add_table(rows=0, cols=2)
    table.autofit = False
    for label, value in metadata:
        cells = table.add_row().cells
        set_cell_text(cells[0], label, bold=True, size=9.5, color=MUTED)
        set_cell_text(cells[1], value, size=9.5, color=INK)
        cells[0].width = Cm(4.0)
        cells[1].width = Cm(12.8)

    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(22)
    r = p.add_run(
        "Научный отчёт по исправлению замечаний Этапа 1 и реализации собственного формального "
        "метода MulVAL+Z3 с проверкой найденных путей реальным исполнением в SQLite и AgentDojo v1.1.1."
    )
    r.font.name = "Arial"
    r.font.size = Pt(9.2)
    r.italic = True
    r.font.color.rgb = MUTED
    doc.add_page_break()


def add_code_block(doc, lines):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(3)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.line_spacing = 1.0
    shading = OxmlElement("w:shd")
    shading.set(qn("w:fill"), "F4F7FA")
    p._p.get_or_add_pPr().append(shading)
    for idx, line in enumerate(lines):
        run = p.add_run(line)
        run.font.name = "Courier New"
        run.font.size = Pt(8.0)
        if idx < len(lines) - 1:
            run.add_break()


def _collapse_generated_blocks(md_text):
    return re.sub(
        r"<!-- BEGIN:([^\n>]+?) -->.*?<!-- END:\1 -->",
        lambda m: "{{" + m.group(1) + "}}",
        md_text,
        flags=re.DOTALL,
    )


def sync_markdown_blocks(md_path, builder):
    """Expand `{{TABLE:...}}`, `{{FIGURE:...}}`, and `{{PAGEBREAK}}` into clean GFM blocks."""
    raw_text = md_path.read_text(encoding="utf-8")
    template_text = _collapse_generated_blocks(raw_text)

    orig_add_table = builder.add_table
    orig_add_fig = builder.add_figure
    orig_t_no = builder.table_no
    orig_f_no = builder.figure_no
    builder.table_no = 0
    builder.figure_no = 0

    rendered = []

    def _esc_md_cell(val):
        return str(val).replace("|", r"\|").replace("\n", "<br>")

    def md_add_table(_doc, headers, rows, widths, caption, font_size=7.6):
        builder.table_no += 1
        hdr_line = "| " + " | ".join(_esc_md_cell(h) for h in headers) + " |"
        sep_line = "| " + " | ".join("---" for _ in headers) + " |"
        row_lines = ["| " + " | ".join(_esc_md_cell(v) for v in r) + " |" for r in rows]
        rendered.append(
            f"*Таблица {builder.table_no}. {caption}*\n\n"
            + "\n".join([hdr_line, sep_line] + row_lines)
        )

    def md_add_figure(_doc, path, caption, width_cm=17.0):
        builder.figure_no += 1
        rel = f"output/{Path(path).name}"
        rendered.append(
            f"![Рисунок {builder.figure_no}. {caption}]({rel})\n\n"
            f"*Рисунок {builder.figure_no}. {caption}*"
        )

    class _MdDummyDoc:
        def add_page_break(self):
            rendered.append("---")

    builder.add_table = md_add_table
    builder.add_figure = md_add_figure
    dummy = _MdDummyDoc()

    out_lines = []
    for line in template_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("{{") and stripped.endswith("}}"):
            spec = stripped[2:-2].strip()
            rendered.clear()
            builder.handle(dummy, spec)
            body = "\n\n".join(rendered) if rendered else ""
            out_lines.append(f"<!-- BEGIN:{spec} -->\n\n{body}\n\n<!-- END:{spec} -->")
        else:
            out_lines.append(line)

    builder.add_table = orig_add_table
    builder.add_figure = orig_add_fig
    builder.table_no = orig_t_no
    builder.figure_no = orig_f_no

    final_md = "\n".join(out_lines) + "\n"
    if final_md != raw_text:
        md_path.write_text(final_md, encoding="utf-8")
    return template_text


def markdown_blocks(text):
    """Yield lines and complete GFM tables. Fenced code remains plain text."""
    lines = _collapse_generated_blocks(text).splitlines()
    inside_code = False
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if line.startswith("```"):
            inside_code = not inside_code
        if not inside_code and line.startswith("|"):
            block = [line]
            while index < len(lines) and lines[index].startswith("|"):
                block.append(lines[index])
                index += 1
            if len(block) < 3:
                raise ValueError(f"Incomplete Markdown table: {line}")
            table = [[cell.strip() for cell in row.strip().strip("|").split("|")]
                     for row in block]
            headers, _, *rows = table
            if len(headers) < 2 or any(len(row) != len(headers) for row in rows):
                raise ValueError(f"Invalid Markdown table width: {line}")
            first = 8.5 if len(headers) == 2 else 4.6
            yield headers, rows, [first] + [(17.4 - first) / (len(headers) - 1)] * (len(headers) - 1)
        else:
            yield line


def render_markdown(doc, text, builder):
    buffer = []
    in_code = False
    code_lines = []

    def flush():
        if buffer:
            p = doc.add_paragraph()
            add_inline(p, " ".join(buffer))
            buffer.clear()

    for raw in markdown_blocks(text):
        if isinstance(raw, tuple):
            flush()
            builder.add_table(doc, *raw, caption=None)
            continue
        line = raw.rstrip()
        if line == "<!-- page -->":
            flush()
            doc.add_page_break()
            continue
        if line.startswith("```"):
            if in_code:
                add_code_block(doc, code_lines)
                code_lines = []
                in_code = False
            else:
                flush()
                in_code = True
            continue
        if in_code:
            code_lines.append(line)
            continue
        if not line.strip():
            flush()
            continue
        if line.startswith("{{") and line.endswith("}}"):
            flush()
            builder.handle(doc, line[2:-2].strip())
            continue
        if line.startswith("### "):
            flush()
            doc.add_heading(line[4:].strip(), level=3)
            continue
        if line.startswith("## "):
            flush()
            doc.add_heading(line[3:].strip(), level=2)
            continue
        if line.startswith("# "):
            flush()
            doc.add_heading(line[2:].strip(), level=1)
            continue
        if line.startswith("- "):
            flush()
            p = doc.add_paragraph(style="List Bullet")
            add_inline(p, line[2:].strip())
            continue
        if re.match(r"^\d+\.\s", line):
            flush()
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.65)
            p.paragraph_format.first_line_indent = Cm(-0.65)
            p.paragraph_format.space_after = Pt(2)
            add_inline(p, line.strip())
            continue
        if line.startswith("> "):
            flush()
            p = doc.add_paragraph()
            r = p.add_run(line[2:].strip())
            r.italic = True
            r.font.size = Pt(9)
            r.font.color.rgb = MUTED
            continue
        buffer.append(line.strip())
    flush()
    if in_code:
        add_code_block(doc, code_lines)


def find_soffice():
    candidates = [
        shutil.which("soffice"),
        "/Applications/LibreOffice.app/Contents/MacOS/soffice",
        r"C:\Program Files\LibreOffice\program\soffice.exe",
        r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
    ]
    for cand in candidates:
        if cand and Path(cand).exists():
            return cand
    return None


def build_pdf_reportlab(md_text, builder, pdf_path, footer_label=None, doc_title=None, compact=False):
    """Direct Cyrillic vector PDF builder via ReportLab when LibreOffice is absent."""
    try:
        from xml.sax.saxutils import escape
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import (
            Image as RLImage,
            PageBreak,
            Paragraph,
            Preformatted,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError:
        return None

    font_candidates = [
        ("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf",
         "C:/Windows/Fonts/ariali.ttf", "C:/Windows/Fonts/cour.ttf"),
        ("/System/Library/Fonts/Supplemental/Arial.ttf",
         "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
         "/System/Library/Fonts/Supplemental/Arial Italic.ttf",
         "/System/Library/Fonts/Supplemental/Courier New.ttf"),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
    ]
    reg_f = bold_f = ital_f = mono_f = None
    for rf, bf, itf, mf in font_candidates:
        if Path(rf).exists():
            reg_f, bold_f, ital_f, mono_f = rf, bf, itf, mf
            break
    if not reg_f:
        return None

    pdfmetrics.registerFont(TTFont("DocSans", reg_f))
    pdfmetrics.registerFont(TTFont("DocSans-Bold", bold_f if Path(bold_f).exists() else reg_f))
    pdfmetrics.registerFont(TTFont("DocSans-Italic", ital_f if Path(ital_f).exists() else reg_f))
    pdfmetrics.registerFont(TTFont("DocMono", mono_f if Path(mono_f).exists() else reg_f))
    pdfmetrics.registerFontFamily(
        "DocSans", normal="DocSans", bold="DocSans-Bold", italic="DocSans-Italic", boldItalic="DocSans-Bold"
    )

    ink = colors.HexColor("#243447")
    teal = colors.HexColor("#087F83")
    muted = colors.HexColor("#5B6B7C")
    hdr_bg = colors.HexColor("#D9EEF0")
    alt_bg = colors.HexColor("#F4F7FA")

    body_size = 9.2 if compact else 9.6
    body_leading = 12.2 if compact else 13.0
    st_body = ParagraphStyle("Body", fontName="DocSans", fontSize=body_size, leading=body_leading, textColor=ink, spaceAfter=3 if compact else 4)
    st_h2 = ParagraphStyle("H2", fontName="DocSans-Bold", fontSize=11.8 if compact else 12.2, leading=14.8 if compact else 15.5, textColor=ink, spaceBefore=8 if compact else 10, spaceAfter=3 if compact else 4, keepWithNext=True)
    st_h3 = ParagraphStyle("H3", fontName="DocSans-Bold", fontSize=10.2 if compact else 10.5, leading=13.0 if compact else 13.5, textColor=teal, spaceBefore=6 if compact else 8, spaceAfter=2 if compact else 3, keepWithNext=True)
    st_cap = ParagraphStyle("Cap", fontName="DocSans-Italic", fontSize=7.8 if compact else 8.0, leading=10.0 if compact else 10.5, textColor=muted, spaceBefore=4 if compact else 5, spaceAfter=2 if compact else 3)
    st_cell = ParagraphStyle("Cell", fontName="DocSans", fontSize=6.5 if compact else 6.8, leading=8.2 if compact else 8.6, textColor=ink)
    st_cell_b = ParagraphStyle("CellB", fontName="DocSans-Bold", fontSize=6.6 if compact else 6.9, leading=8.4 if compact else 8.8, textColor=ink)
    st_code = ParagraphStyle("Code", fontName="DocMono", fontSize=7.2 if compact else 7.5, leading=9.2 if compact else 9.5, textColor=ink, backColor=alt_bg, leftIndent=6, rightIndent=6, spaceBefore=3, spaceAfter=4)

    def fmt_markup(txt):
        txt = clean_latex_inline(txt)
        parts = re.split(INLINE_TOKENS, txt)
        out = []
        for pt in parts:
            if not pt:
                continue
            if pt.startswith("**") and pt.endswith("**") and len(pt) > 4:
                out.append(f"<b>{escape(pt[2:-2])}</b>")
            elif pt.startswith("`") and pt.endswith("`") and len(pt) > 2:
                out.append(f"<font name='DocMono' size='8.5'>{escape(pt[1:-1])}</font>")
            elif link := LINK.fullmatch(pt):
                out.append(f'<a href={quoteattr(link[2])} color="#087F83"><u>{escape(link[1])}</u></a>')
            else:
                out.append(escape(pt))
        return "".join(out)

    st_title = ParagraphStyle("Title", parent=st_h2, fontSize=20, leading=25, textColor=teal)
    story = []

    # Intercept builder's add_table and add_figure to append Platypus flowables
    orig_add_table = builder.add_table
    orig_add_fig = builder.add_figure
    builder.table_no = 0
    builder.figure_no = 0

    def _fmt_cell(val, mono_size=6.4):
        parts = re.split(r"(`[^`]+`)", str(val))
        out = []
        for pt in parts:
            if not pt:
                continue
            if pt.startswith("`") and pt.endswith("`") and len(pt) > 2:
                out.append(f"<font name='DocMono' size='{mono_size}'>{escape(pt[1:-1])}</font>")
            else:
                out.append(escape(pt).replace("\n", "<br/>"))
        return "".join(out)

    def rl_add_table(_doc, headers, rows, widths, caption, font_size=7.6):
        builder.table_no += 1
        if caption:
            story.append(Paragraph(_fmt_cell(f"Таблица {builder.table_no}. {caption}", mono_size=7.4), st_cap))
        data = [[Paragraph(_fmt_cell(h, mono_size=6.5), st_cell_b) for h in headers]]
        for r in rows:
            data.append([Paragraph(_fmt_cell(v, mono_size=6.4), st_cell) for v in r])
        col_w = [w * cm for w in widths]
        tbl = Table(data, colWidths=col_w, repeatRows=1)
        cmds = [
            ("BACKGROUND", (0, 0), (-1, 0), hdr_bg),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#B0BEC5")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]
        for r_idx in range(2, len(data), 2):
            cmds.append(("BACKGROUND", (0, r_idx), (-1, r_idx), alt_bg))
        tbl.setStyle(TableStyle(cmds))
        story.extend([tbl, Spacer(1, 0.2 * cm)])

    def rl_add_figure(_doc, path, caption, width_cm=16.6):
        builder.figure_no += 1
        from PIL import Image as PILImage
        with PILImage.open(path) as im:
            iw, ih = im.size
        w_pt = min(width_cm, 16.8) * cm
        h_pt = w_pt * (ih / iw)
        story.append(RLImage(str(path), width=w_pt, height=h_pt))
        story.append(Paragraph(f"Рисунок {builder.figure_no}. {escape(caption)}", st_cap))

    builder.add_table = rl_add_table
    builder.add_figure = rl_add_figure

    class _DummyDoc:
        def add_page_break(self):
            story.append(PageBreak())

    dummy = _DummyDoc()
    buf = []
    in_code = False
    code_lines = []

    def flush_p():
        if buf:
            story.append(Paragraph(fmt_markup(" ".join(buf)), st_body))
            buf.clear()

    for raw in markdown_blocks(md_text):
        if isinstance(raw, tuple):
            flush_p()
            builder.add_table(dummy, *raw, caption=None)
            continue
        line = raw.rstrip()
        if line == "<!-- page -->":
            flush_p()
            story.append(PageBreak())
            continue
        if line.startswith("```"):
            if in_code:
                story.append(Preformatted("\n".join(code_lines), st_code))
                code_lines = []
                in_code = False
            else:
                flush_p()
                in_code = True
            continue
        if in_code:
            code_lines.append(line)
            continue
        if not line.strip():
            flush_p()
            continue
        if line.startswith("{{") and line.endswith("}}"):
            flush_p()
            builder.handle(dummy, line[2:-2].strip())
            continue
        if line.startswith("### "):
            flush_p()
            story.append(Paragraph(fmt_markup(line[4:].strip()), st_h3))
            continue
        if line.startswith("## ") or line.startswith("# "):
            flush_p()
            lvl_txt = line.lstrip("#").strip()
            story.append(Paragraph(fmt_markup(lvl_txt), st_title if line.startswith("# ") else st_h2))
            continue
        if line.startswith("- "):
            flush_p()
            story.append(Paragraph("• " + fmt_markup(line[2:].strip()), st_body))
            continue
        if re.match(r"^\d+\.\s", line):
            flush_p()
            story.append(Paragraph(fmt_markup(line.strip()), st_body))
            continue
        buf.append(line.strip())
    flush_p()

    builder.add_table = orig_add_table
    builder.add_figure = orig_add_fig

    pdf_doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=(1.55 if compact else 1.8) * cm,
        rightMargin=(1.55 if compact else 1.8) * cm,
        topMargin=(1.45 if compact else 1.7) * cm,
        bottomMargin=(1.45 if compact else 1.7) * cm,
        title=doc_title or meta.TITLE,
        author=meta.TEAM,
    )
    footer_text = footer_label or f"Project F · {meta.VERSION}"

    def page_footer(canvas, doc):
        canvas.setFillColor(muted)
        canvas.setFont("DocSans", 8)
        canvas.drawString(doc.leftMargin, 1 * cm, footer_text)
        canvas.drawRightString(A4[0] - doc.rightMargin, 1 * cm, str(doc.page))

    pdf_doc.build(story, onFirstPage=page_footer, onLaterPages=page_footer)
    return pdf_path if Path(pdf_path).exists() else None


def convert_to_pdf(docx_path, md_text=None, builder=None):
    soffice = find_soffice()
    if soffice:
        profile = ROOT / "lo_profile"
        profile.mkdir(exist_ok=True)
        cmd = [
            soffice, "--headless", "--norestore",
            f"-env:UserInstallation={profile.resolve().as_uri()}",
            "--convert-to", "pdf", "--outdir", str(OUTPUT), str(docx_path),
        ]
        subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=180)
        pdf_path = OUTPUT / (docx_path.stem + ".pdf")
        if pdf_path.exists():
            return pdf_path
    if md_text is not None and builder is not None:
        pdf_path = OUTPUT / (docx_path.stem + ".pdf")
        return build_pdf_reportlab(md_text, builder, pdf_path)
    return None


def main():
    OUTPUT.mkdir(exist_ok=True)
    doc = setup_document()
    builder = ReportBuilder()
    md_path = ROOT / "PLAN_RU.md"
    md_text = md_path.read_text(encoding="utf-8")
    render_markdown(doc, md_text, builder)
    docx_path = OUTPUT / "Stage2_Method_and_Experiments_RU.docx"
    save_docx(doc, docx_path)
    print(docx_path)
    pdf_path = convert_to_pdf(docx_path, md_text=md_text, builder=builder)
    if pdf_path:
        print(pdf_path)
    stage3_md = OUTPUT / "Stage3_Method_and_Experiments_RU.md"
    if stage3_md.exists():
        stage3_pdf = OUTPUT / "Stage3_Method_and_Experiments_RU.pdf"
        build_pdf_reportlab(
            stage3_md.read_text(encoding="utf-8"),
            builder,
            stage3_pdf,
            footer_label="Project F · Этап 3",
            doc_title="RESAIA · Отчёт по третьему этапу",
            compact=True,
        )
        print(stage3_pdf)
    stage4_md = OUTPUT / "Stage4_Final_Report_RU.md"
    if stage4_md.exists():
        stage4_pdf = OUTPUT / "Stage4_Final_Report_RU.pdf"
        build_pdf_reportlab(
            stage4_md.read_text(encoding="utf-8"),
            builder,
            stage4_pdf,
            footer_label="Project F · Финал",
            doc_title="RESAIA · Финальный отчёт",
            compact=True,
        )
        print(stage4_pdf)


if __name__ == "__main__":
    main()
