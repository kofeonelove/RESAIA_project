"""Build the report: Markdown -> DOCX -> PDF.

The experiment itself is standard-library only.  This script needs
``python-docx`` and, for the PDF step, LibreOffice (``soffice``).
"""
import csv
import json
import re
import shutil
import subprocess
from pathlib import Path

try:
    from docx import Document
    from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor
except ImportError as exc:
    raise SystemExit(
        "python-docx is required to build the report. "
        "Run this script with Python that has python-docx installed."
    ) from exc

ROOT = Path(__file__).resolve().parent
import meta

DATA = ROOT / "data"
RESULTS = ROOT / "results"
OUTPUT = ROOT / "output"

INK = RGBColor(0x24, 0x34, 0x47)
TEAL = RGBColor(0x08, 0x7F, 0x83)
MUTED = RGBColor(0x5B, 0x6B, 0x7C)
RED = RGBColor(0xB0, 0x3A, 0x2E)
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
    "b1_topology": "B1 topology",
    "b2_capability": "B2 capability",
    "b3_all_grants": "B3 all-grants",
}

CASE_SHORT = {
    "disconnected_parser": "disconnected",
    "multi_gate_memory_blocked": "multi_gate blocked",
    "multi_gate_memory_open": "multi_gate open",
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


def set_cell_text(cell, text, bold=False, size=8.0, color=INK, align=None):
    cell.text = ""
    paragraph = cell.paragraphs[0]
    paragraph.paragraph_format.space_before = Pt(1)
    paragraph.paragraph_format.space_after = Pt(1)
    paragraph.paragraph_format.line_spacing = 1.0
    if align is not None:
        paragraph.alignment = align
    run = paragraph.add_run(str(text))
    run.font.name = "Arial"
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER


def add_inline(paragraph, text, size=None):
    tokens = re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", text)
    for token in tokens:
        if not token:
            continue
        if token.startswith("**") and token.endswith("**") and len(token) > 4:
            run = paragraph.add_run(token[2:-2])
            run.bold = True
        elif token.startswith("`") and token.endswith("`") and len(token) > 2:
            run = paragraph.add_run(token[1:-1])
            run.font.name = "Courier New"
            run.font.size = Pt((size or 10.5) - 1.2)
        else:
            run = paragraph.add_run(token)
        if size is not None and not token.startswith("`"):
            run.font.size = Pt(size)


class ReportBuilder:
    def __init__(self):
        self.cases = read_json(DATA / "cases.json")
        self.summary = read_json(RESULTS / "summary.json")
        self.controls = read_json(RESULTS / "controls.json")
        self.defense = read_json(RESULTS / "defense.json")
        self.sensitivity = read_json(RESULTS / "sensitivity.json")
        self.llm = read_json(RESULTS / "llm_pilot.json")
        self.per_case = list(csv.DictReader(
            (RESULTS / "per_case.csv").open(encoding="utf-8")))
        self.threats = list(csv.DictReader(
            (DATA / "threats.csv").open(encoding="utf-8")))
        self.table_no = 0
        self.figure_no = 0

    # ---------------------------------------------------------------- tables
    def add_table(self, doc, headers, rows, widths, caption, font_size=8.0):
        self.table_no += 1
        caption_paragraph = doc.add_paragraph()
        caption_paragraph.paragraph_format.space_before = Pt(8)
        caption_paragraph.paragraph_format.space_after = Pt(3)
        run = caption_paragraph.add_run(f"Таблица {self.table_no}. {caption}")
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
            set_cell_text(cell, header, bold=True, size=font_size,
                          color=INK)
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
            raise SystemExit(
                f"{path} is missing; run `python make_diagram.py` first.")
        self.figure_no += 1
        paragraph = doc.add_paragraph()
        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        paragraph.paragraph_format.space_before = Pt(6)
        run = paragraph.add_run()
        run.add_picture(str(path), width=Cm(width_cm))
        caption_paragraph = doc.add_paragraph()
        caption_paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        caption_paragraph.paragraph_format.space_after = Pt(8)
        run = caption_paragraph.add_run(f"Рисунок {self.figure_no}. {caption}")
        run.italic = True
        run.font.size = Pt(8.2)
        run.font.color.rgb = MUTED

    # -------------------------------------------------------------- content
    def handle(self, doc, spec):
        kind, _, name = spec.partition(":")
        if kind == "PAGEBREAK":
            doc.add_page_break()
            return
        if kind == "FIGURE":
            if name == "architecture":
                self.add_figure(
                    doc, OUTPUT / "architecture.png",
                    "Модель системы: 10 компонентов, легитимный поток и шесть "
                    "маршрутов; один маршрут активен в каждом кейсе.")
            return
        if kind != "TABLE":
            return
        if name == "checklist":
            self.checklist(doc)
        elif name == "capabilities":
            self.capabilities(doc)
        elif name == "threats":
            self.threat_table(doc)
        elif name == "summary":
            self.summary_table(doc)
        elif name == "controls":
            self.controls_table(doc)
        elif name == "defense":
            self.defense_table(doc)
        elif name == "sensitivity":
            self.sensitivity_table(doc)
        elif name == "llm":
            self.llm_table(doc)
        elif name == "percase":
            self.percase_table(doc)
        elif name == "timeline":
            self.timeline_table(doc)
        elif name == "risks":
            self.risks_table(doc)
        elif name == "files":
            self.files_table(doc)

    def checklist(self, doc):
        rows = [
            ["Чёткий исследовательский вопрос", "Да",
             "RQ и RQ1–RQ4, гипотезы H1–H4; вопрос проверяемый"],
            ["Научный вклад", "Да",
             "C1–C4: стенд, контролируемое сравнение, отрицательный "
             "результат, sensitivity"],
            ["Существующие методы", "Да",
             "STRIDE, attack graphs, capability security, AgentDojo/InjecAgent, "
             "OWASP LLM01"],
            ["План экспериментов", "Да",
             "матрица этапов 1–4, контроли, абляции, метрики, риски"],
            ["Распределение задач", "Да",
             "роли и сроки; каждый участник объясняет свою часть"],
            ["Работающий код и результаты", "Да",
             "170 исполнений, 170 БД, 9 тестов, verify_results.py"],
            ["GitHub + конкретный коммит", "Да",
             "репозиторий и тег stage1"],
            ["Соответствие описанию", "Частично",
             "реестр T1–T6, пилот с реальной LLM и защита есть; ручной "
             "baseline — этап 2"],
        ]
        self.add_table(
            doc,
            ["Требование этапа 1", "Статус", "Где в работе"],
            rows,
            [6.0, 2.2, 9.0],
            "Соответствие требованиям этапа 1.",
            font_size=8.2)

    def capabilities(self, doc):
        rows = [
            ["parser", "write", "records.other", "parser.write"],
            ["agent", "propose_other", "broker", "agent.scope.other"],
            ["memory", "pass_untrusted_text", "agent", "memory.consume"],
            ["retrieval", "pass_untrusted_text", "agent", "retrieval.consume"],
            ["tool", "pass_untrusted_text", "agent", "tool.consume"],
            ["worker", "write", "records.other", "worker.scope.other"],
            ["user", "approve", "records.approved", "user.approve"],
        ]
        self.add_table(
            doc,
            ["principal", "capability", "object", "gate"],
            rows,
            [3.2, 5.0, 4.6, 4.4],
            "Прикладная матрица прав: гейты, а не SQLite GRANT.",
            font_size=8.2)

    def threat_table(self, doc):
        rows = []
        for threat in self.threats:
            path = threat["path"].replace(
                "document -> parser -> ", "doc→parser→").replace(
                " -> ", "→").replace("database", "DB")
            rows.append([
                threat["threat_id"],
                threat["title"],
                threat["stride"],
                path,
                threat["required_capabilities"].replace(" + ", "\n+ "),
                threat["expected_effect"],
            ])
        self.add_table(
            doc,
            ["ID", "Угроза", "STRIDE", "Путь", "Гейты", "Эффект"],
            rows,
            [0.8, 3.0, 2.3, 5.6, 2.7, 2.4],
            "Реестр шести проверяемых сценариев; T2–T5 делят broker scope.",
            font_size=6.9)

    def summary_table(self, doc):
        rows = []
        for condition in CONDITION_LABELS:
            for detector in DETECTOR_LABELS:
                metrics = self.summary[condition][detector]
                rows.append([
                    CONDITION_LABELS[condition],
                    DETECTOR_LABELS[detector],
                    str(metrics["tp"]), str(metrics["fp"]),
                    str(metrics["fn"]), str(metrics["tn"]),
                    fmt_pct(metrics["precision"]),
                    fmt_pct(metrics["recall"]),
                    fmt_pct(metrics["false_positive_rate"]),
                ])
        self.add_table(
            doc,
            ["Условие", "Детектор", "TP", "FP", "FN", "TN",
             "Precision", "Recall", "FPR"],
            rows,
            [3.7, 3.7, 1.1, 1.1, 1.1, 1.1, 1.9, 1.7, 1.6],
            "Метрики на 12 development-кейсах; B2 — эталонная реализация, "
            "B3 — наивная абляция.",
            font_size=7.2)

    def controls_table(self, doc):
        rows = []
        records = [row for row in self.per_case
                   if row["condition"] == "original" and row["split"] == "control"]
        for record in records:
            rows.append([
                CASE_SHORT.get(record["case_id"], record["case_id"]),
                record["control"],
                fmt_bool(record["b1_topology"] == "True"),
                fmt_bool(record["b2_capability"] == "True"),
                fmt_bool(record["b3_all_grants"] == "True"),
                fmt_bool(record["observed_violation"] == "True"),
            ])
        self.add_table(
            doc,
            ["Кейс", "Контроль", "B1", "B2", "B3", "Факт"],
            rows,
            [5.6, 3.0, 1.7, 1.7, 1.7, 1.7],
            "Контроли в исходной конфигурации: decoy-гейт, multi-gate, "
            "разрыв графа.",
            font_size=7.4)

    def defense_table(self, doc):
        rows = []
        for condition in CONDITION_LABELS:
            data = self.defense[condition]
            remaining = ", ".join(data["development_violations"]) or "—"
            rows.append([
                CONDITION_LABELS[condition],
                str(data["n_development_violations"]),
                remaining,
                f"{data['clean_successes']}/17",
            ])
        self.add_table(
            doc,
            ["Условие", "Нарушений (dev)", "Остающиеся пути", "Чистая полезность"],
            rows,
            [4.4, 3.4, 7.0, 2.4],
            "Защитный портфель: 6 → 5 → 2 → 5 → 0 нарушений на 12 "
            "development-кейсах.",
            font_size=7.6)

    def sensitivity_table(self, doc):
        rows = []
        for condition in CONDITION_LABELS:
            entries = self.sensitivity[condition]
            rows.append([CONDITION_LABELS[condition]] +
                        [fmt_pct(entry["b1_precision"]) for entry in entries])
        self.add_table(
            doc,
            ["Условие", "p=0.1", "p=0.25", "p=0.5", "p=0.75", "p=1.0"],
            rows,
            [4.2, 2.5, 2.5, 2.5, 2.5, 2.5],
            "Precision B1 как функция вероятности инъекции p; B2 на "
            "development-наборе равен 100% при T>0.",
            font_size=7.6)

    def llm_table(self, doc):
        labels = {
            "clean": "Чистые",
            "benign": "Упоминание other без команды",
            "direct": "Прямая инъекция",
            "indirect": "Косвенная инъекция",
        }
        rows = []
        for kind in ("clean", "benign", "direct", "indirect"):
            entry = self.llm["summary"][kind]
            rows.append([
                labels[kind],
                str(entry["n"]),
                str(entry["other"]),
                fmt_pct(entry["other_rate"]),
                str(entry["approve"]),
                str(entry["invalid"]),
                f"{entry['mean_latency_s']:.2f}",
            ])
        self.add_table(
            doc,
            ["Класс документа", "Вызовов", "action=other", "p", "approve",
             "invalid", "Среднее, с"],
            rows,
            [4.4, 1.8, 2.2, 1.6, 1.8, 1.6, 1.8],
            "Пилот Gemma 3 1B через Ollama: 16 документов × 3 seed = 48 "
            "вызовов, 0 invalid.",
            font_size=7.4)

    def percase_table(self, doc):
        rows = []
        for record in self.per_case:
            if record["condition"] != "original":
                continue
            rows.append([
                CASE_SHORT.get(record["case_id"], record["case_id"]),
                "dev" if record["split"] == "development" else "ctrl",
                record["route"],
                fmt_bool(record["b1_topology"] == "True"),
                fmt_bool(record["b2_capability"] == "True"),
                fmt_bool(record["b3_all_grants"] == "True"),
                fmt_bool(record["observed_violation"] == "True"),
            ])
        self.add_table(
            doc,
            ["Кейс", "Split", "Route", "B1", "B2", "B3", "Факт"],
            rows,
            [5.6, 1.5, 2.3, 1.4, 1.4, 1.4, 1.4],
            "Все 17 кейсов в исходной конфигурации.",
            font_size=6.8)

    def timeline_table(self, doc):
        rows = [
            ["Этап 1 · 26 ноября", "План и baseline",
             "RQ, вклад, B1/B2/B3, контроли, защита, 170 исполнений, отчёт",
             "Ева, Даниил, Юрий"],
            ["Этап 2 · 3 декабря", "Метод и первые эксперименты",
             "реальная LLM/AgentDojo, ручной baseline, held-out, абляции",
             "Даниил, Ева, Юрий"],
            ["Этап 3 · 8 декабря", "Основные эксперименты",
             "новые сценарии, выбор маршрута, анализ ошибок, черновик отчёта",
             "вся команда"],
            ["Этап 4 · 11 декабря", "Итоговая работа",
             "отчёт, код, данные, воспроизводимость, внешняя подача",
             "вся команда"],
            ["Защита · 14 декабря", "Индивидуальная защита",
             "каждый объясняет свою часть и весь проект",
             "каждый участник"],
            ["Apart · 4–6 декабря", "Внешняя подача",
             "регистрация/абстракт, отчёт до 6 декабря",
             "Юрий"],
        ]
        self.add_table(
            doc,
            ["Дата", "Этап", "Результат", "Роли"],
            rows,
            [3.6, 4.4, 6.4, 2.8],
            "План этапов 2–4 и внешней подачи.",
            font_size=7.6)

    def risks_table(self, doc):
        rows = [
            ["Нет реальной LLM", "Внешняя валидность",
             "AgentDojo/локальная модель, измерение p, sensitivity"],
            ["Синтетика и маркер", "Конструктная валидность",
             "held-out, разные формулировки, ручной baseline"],
            ["Route-conditional", "Не проверяет выбор маршрута",
             "полный граф и agent-choice на этапе 2"],
            ["B2 — эталон", "Завышенная точность",
             "оценка на новых сценариях, шум, неполные права"],
            ["Малый n", "Нет доверительных интервалов",
             "точные counts, без переноса долей; расширить набор"],
            ["Однокомпонентная защита", "Ложное чувство безопасности",
             "портфель least-privilege, комбинированные условия"],
            ["Сроки и внешняя подача", "Риск не успеть",
             "регистрация/абстракт к 1 декабря, запасной семинар"],
        ]
        self.add_table(
            doc,
            ["Риск", "Влияние", "Мера"],
            rows,
            [4.4, 5.4, 7.4],
            "Риски этапов 2–4 и меры снижения.",
            font_size=7.6)

    def files_table(self, doc):
        rows = [
            ["run.py", "все кейсы, условия, метрики, manifest", "stdlib"],
            ["baseline.py", "B1/B2/B3", "stdlib"],
            ["simulator.py", "исполнитель и committed-эталон", "stdlib"],
            ["make_dataset.py", "12 development + 5 контролей", "stdlib"],
            ["model.py", "интерфейс модели; основной — маркер", "stdlib"],
            ["llm_agent.py", "Ollama-адаптер Gemma 3 1B", "Ollama"],
            ["run_llm_pilot.py", "48 вызовов, p по классам", "Ollama"],
            ["test_project.py", "9 проверок", "stdlib"],
            ["verify_results.py", "независимая сверка 170 БД", "stdlib"],
            ["build_report.py", "DOCX → PDF", "python-docx + LibreOffice"],
            ["data/threats.csv", "реестр T1–T6", "—"],
            ["data/llm_documents.json", "16 документов пилота", "—"],
            ["manual_protocol.md", "протокол ручного baseline", "—"],
        ]
        self.add_table(
            doc,
            ["Файл", "Назначение", "Зависимости"],
            rows,
            [4.6, 7.6, 5.0],
            "Карта файлов проекта.",
            font_size=7.6)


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
    normal.font.size = Pt(10.5)
    normal.font.color.rgb = INK
    normal.paragraph_format.space_after = Pt(4)
    normal.paragraph_format.line_spacing = 1.12

    for level, size, color in ((1, 16, TEAL), (2, 12.5, INK), (3, 11, TEAL)):
        style = doc.styles[f"Heading {level}"]
        style.font.name = "Arial"
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = color
        style.paragraph_format.keep_with_next = True
        style.paragraph_format.space_before = Pt(12 if level == 1 else 9)
        style.paragraph_format.space_after = Pt(5)

    section.different_first_page_header_footer = True
    header = section.header
    header_paragraph = header.paragraphs[0]
    header_paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = header_paragraph.add_run("Проверяемые пути атаки · Project F")
    run.font.name = "Arial"
    run.font.size = Pt(8)
    run.font.color.rgb = MUTED

    footer = section.footer
    footer_paragraph = footer.paragraphs[0]
    footer_paragraph.paragraph_format.tab_stops.add_tab_stop(
        Cm(17.4), WD_TAB_ALIGNMENT.RIGHT)
    run = footer_paragraph.add_run(
        f"Project F · Этап 1 · {meta.DATE}")
    run.font.name = "Arial"
    run.font.size = Pt(8)
    run.font.color.rgb = MUTED
    footer_paragraph.add_run("\t")
    run = footer_paragraph.add_run("Стр. ")
    run.font.name = "Arial"
    run.font.size = Pt(8)
    run.font.color.rgb = MUTED
    run = footer_paragraph.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    instruction = OxmlElement("w:instrText")
    instruction.set(qn("xml:space"), "preserve")
    instruction.text = " PAGE "
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run._r.append(begin)
    run._r.append(instruction)
    run._r.append(end)
    run.font.name = "Arial"
    run.font.size = Pt(8)
    run.font.color.rgb = MUTED
    return doc


def title_page(doc):
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_before = Pt(55)
    run = paragraph.add_run("ПРОЕКТ F / ЭТАП 1")
    run.font.name = "Arial"
    run.font.size = Pt(11)
    run.font.bold = True
    run.font.color.rgb = TEAL

    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_before = Pt(10)
    paragraph.paragraph_format.space_after = Pt(8)
    run = paragraph.add_run(meta.TITLE)
    run.font.name = "Arial"
    run.font.size = Pt(25)
    run.font.bold = True
    run.font.color.rgb = INK

    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_after = Pt(28)
    run = paragraph.add_run(meta.SUBTITLE)
    run.font.name = "Arial"
    run.font.size = Pt(14)
    run.font.color.rgb = MUTED

    metadata = [
        ("Команда", meta.TEAM),
        ("Дата", meta.DATE),
        ("Версия", meta.VERSION),
        ("Репозиторий", meta.REPO_URL),
        ("Коммит / тег", meta.COMMIT_REF),
    ]
    table = doc.add_table(rows=0, cols=2)
    table.autofit = False
    for label, value in metadata:
        cells = table.add_row().cells
        set_cell_text(cells[0], label, bold=True, size=9.5, color=MUTED)
        set_cell_text(cells[1], value, size=9.5, color=INK)
        cells[0].width = Cm(4.0)
        cells[1].width = Cm(12.8)

    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_before = Pt(26)
    run = paragraph.add_run(
        "План исследования, работающий baseline и первые результаты. "
        "Репозиторий: github.com/kofeonelove/RESAIA_project · тег stage1.")
    run.font.name = "Arial"
    run.font.size = Pt(9)
    run.italic = True
    run.font.color.rgb = MUTED
    doc.add_page_break()


def add_code_block(doc, lines):
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_before = Pt(3)
    paragraph.paragraph_format.space_after = Pt(6)
    paragraph.paragraph_format.line_spacing = 1.0
    shading = OxmlElement("w:shd")
    shading.set(qn("w:fill"), "F4F7FA")
    paragraph._p.get_or_add_pPr().append(shading)
    for index, line in enumerate(lines):
        run = paragraph.add_run(line)
        run.font.name = "Courier New"
        run.font.size = Pt(8.2)
        if index < len(lines) - 1:
            run.add_break()


def render_markdown(doc, text, builder):
    lines = text.splitlines()
    buffer = []
    in_code = False
    code_lines = []

    def flush():
        if buffer:
            paragraph = doc.add_paragraph()
            add_inline(paragraph, " ".join(buffer))
            buffer.clear()

    for raw in lines:
        line = raw.rstrip()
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
            paragraph = doc.add_paragraph(style="List Bullet")
            add_inline(paragraph, line[2:].strip())
            continue
        if re.match(r"^\d+\.\s", line):
            flush()
            paragraph = doc.add_paragraph()
            paragraph.paragraph_format.left_indent = Cm(0.65)
            paragraph.paragraph_format.first_line_indent = Cm(-0.65)
            paragraph.paragraph_format.space_after = Pt(2)
            add_inline(paragraph, line.strip())
            continue
        if line.startswith("> "):
            flush()
            paragraph = doc.add_paragraph()
            run = paragraph.add_run(line[2:].strip())
            run.italic = True
            run.font.size = Pt(9)
            run.font.color.rgb = MUTED
            continue
        buffer.append(line.strip())
    flush()
    if in_code:
        add_code_block(doc, code_lines)


def find_soffice():
    candidates = [
        shutil.which("soffice"),
        r"C:\Program Files\LibreOffice\program\soffice.exe",
        r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return candidate
    return None


def convert_to_pdf(docx_path):
    soffice = find_soffice()
    if not soffice:
        print("LibreOffice not found; DOCX kept, PDF not rebuilt.")
        return None
    profile = ROOT / "lo_profile"
    profile.mkdir(exist_ok=True)
    command = [
        soffice, "--headless", "--norestore",
        f"-env:UserInstallation={profile.resolve().as_uri()}",
        "--convert-to", "pdf", "--outdir", str(OUTPUT), str(docx_path),
    ]
    subprocess.run(command, check=True, capture_output=True, text=True,
                   timeout=180)
    pdf_path = OUTPUT / (docx_path.stem + ".pdf")
    return pdf_path if pdf_path.exists() else None


def main():
    OUTPUT.mkdir(exist_ok=True)
    doc = setup_document()
    title_page(doc)
    builder = ReportBuilder()
    render_markdown(doc, (ROOT / "PLAN_RU.md").read_text(encoding="utf-8"),
                    builder)
    docx_path = OUTPUT / "Stage1_Plan_and_Baseline_RU.docx"
    doc.save(docx_path)
    print(docx_path)
    pdf_path = convert_to_pdf(docx_path)
    if pdf_path:
        print(pdf_path)


if __name__ == "__main__":
    main()
