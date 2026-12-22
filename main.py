import sys
import os
import json
import csv
import time
import hashlib
import base64
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from eml_analyzer import analyze_eml
from case_summary import build_case_summary, render_markdown, load_json_artifact
from network_intel import collect_network_intelligence
from graph_view import CaseGraphDialog

import requests
from PyQt6.QtCore import QThread, pyqtSignal, Qt
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QLineEdit, QPushButton, QTextEdit, QTableWidget, QTableWidgetItem,
    QFileDialog, QMessageBox, QTabWidget, QSplitter, QComboBox, QProgressBar,
    QCheckBox
)

API_BASE = "https://www.virustotal.com/api/v3"
CONFIG_PATH = Path.home() / ".vt_investigation_toolkit.json"
OUTPUT_DIR = Path.home() / "VT_Investigation_Reports"


def load_config():
    if CONFIG_PATH.exists():
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}
    return {}


def load_api_key():
    return str(load_config().get("api_key", ""))


def save_settings(api_key, proxy_enabled, proxy_url, server_url=None,
                  server_username=None, server_password=None):
    config = load_config()
    config.update({"api_key": api_key, "proxy_enabled": bool(proxy_enabled), "proxy_url": proxy_url.strip()})
    if server_url is not None:
        config["server_url"] = server_url.strip().rstrip("/")
    if server_username is not None:
        config["server_username"] = server_username.strip()
    if server_password is not None:
        config["server_password"] = server_password
    CONFIG_PATH.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(CONFIG_PATH, 0o600)
    except OSError:
        pass


def validate_proxy_url(proxy_url):
    value = proxy_url.strip()
    if not value:
        raise ValueError("Укажите адрес прокси.")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Некорректный адрес прокси: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https", "socks5", "socks5h"}:
        raise ValueError("Поддерживаются схемы http://, https://, socks5:// и socks5h://.")
    if not parsed.hostname or not port:
        raise ValueError("В адресе прокси должны быть указаны хост и порт.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Адрес прокси не должен содержать путь, query или fragment.")
    return value


def url_id(url):
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").strip("=")




class InvestigationServerClient:
    """Authenticated HTTP client for the central investigation server."""

    def __init__(self, base_url, username, password):
        base_url = base_url.strip().rstrip("/")
        parsed = urlsplit(base_url)
        if parsed.scheme not in {"https", "http"} or not parsed.hostname:
            raise ValueError("Укажите URL сервера, например https://investigations.example.net")
        if parsed.scheme != "https" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("Для удалённого сервера требуется HTTPS.")
        if not username or not password:
            raise ValueError("Укажите логин и пароль сервера расследований.")
        self.base_url = base_url
        self.session = requests.Session()
        self.session.auth = (username, password)
        self.session.headers.update({"Accept": "application/json"})

    def request(self, method, path, **kwargs):
        response = self.session.request(method, self.base_url + path, timeout=(10, 90), **kwargs)
        if response.status_code == 401:
            raise RuntimeError("Сервер отклонил логин/пароль (HTTP 401).")
        if response.status_code == 403:
            raise RuntimeError("Доступ к операции запрещён (HTTP 403).")
        if response.status_code >= 400:
            try:
                detail = response.json().get("error", response.text)
            except ValueError:
                detail = response.text
            raise RuntimeError(f"Сервер вернул HTTP {response.status_code}: {detail}")
        return response.json()

    def import_report(self, report, raw_eml_bytes=None):
        payload = {"report": report}
        if raw_eml_bytes is not None:
            payload["raw_eml_base64"] = base64.b64encode(raw_eml_bytes).decode("ascii")
        return self.request("POST", "/api/cases", json=payload)

    def case_overview(self, case_id):
        return self.request("GET", "/api/cases/" + requests.utils.quote(case_id, safe=""))

    def case_graph(self, case_id):
        return self.request("GET", "/api/cases/" + requests.utils.quote(case_id, safe="") + "/graph")

class VTClient:
    def __init__(self, api_key, proxy_url=None):
        self.session = requests.Session()
        self.session.headers.update({"x-apikey": api_key, "accept": "application/json"})
        if proxy_url:
            proxy_url = validate_proxy_url(proxy_url)
            self.session.proxies.update({"http": proxy_url, "https": proxy_url})

    def get(self, endpoint, params=None):
        response = self.session.get(API_BASE + endpoint, params=params, timeout=(15, 40))
        if response.status_code == 429:
            raise RuntimeError("VirusTotal: превышен лимит запросов (HTTP 429). Подождите и повторите.")
        if response.status_code == 401:
            raise RuntimeError("VirusTotal: API-ключ отклонён (HTTP 401). Проверьте ключ.")
        if response.status_code == 403:
            raise RuntimeError("VirusTotal: доступ запрещён (HTTP 403). Возможно, endpoint требует другой тариф.")
        response.raise_for_status()
        return response.json()

    def object(self, kind, value):
        if kind == "url":
            return self.get(f"/urls/{url_id(value)}")
        return self.get(f"/{kind}/{value}")

    def relationship(self, kind, value, relation, limit=40):
        if kind == "url":
            object_id = url_id(value)
            path = f"/urls/{object_id}/{relation}"
        else:
            path = f"/{kind}/{value}/{relation}"
        return self.get(path, params={"limit": limit})


class Worker(QThread):
    progress = pyqtSignal(int, int, str)
    result = pyqtSignal(dict)
    error = pyqtSignal(str)
    finished_all = pyqtSignal()

    def __init__(self, api_key, indicators, relations, proxy_url=None):
        super().__init__()
        self.api_key = api_key
        self.indicators = indicators
        self.relations = relations
        self.proxy_url = proxy_url
        self.cancelled = False

    def run(self):
        client = VTClient(self.api_key, self.proxy_url)
        results = {"created_at": datetime.now(timezone.utc).isoformat(), "objects": [], "relations": []}
        total = len(self.indicators) * (1 + len(self.relations))
        done = 0
        try:
            for kind, value in self.indicators:
                if self.cancelled:
                    break
                self.progress.emit(done, total, f"Анализ {kind}: {value}")
                try:
                    data = client.object(kind, value)
                    results["objects"].append({"kind": kind, "value": value, "response": data})
                except Exception as exc:
                    results["objects"].append({"kind": kind, "value": value, "error": str(exc)})
                done += 1
                self.progress.emit(done, total, f"Получены сведения: {value}")
                for relation in self.relations:
                    if self.cancelled:
                        break
                    try:
                        data = client.relationship(kind, value, relation)
                        results["relations"].append({"kind": kind, "value": value, "relation": relation, "response": data})
                    except Exception as exc:
                        results["relations"].append({"kind": kind, "value": value, "relation": relation, "error": str(exc)})
                    done += 1
                    self.progress.emit(done, total, f"{value}: {relation}")
                    # Public API rate limits vary by account; conservative spacing.
                    time.sleep(16)
            self.result.emit(results)
        except Exception as exc:
            self.error.emit(str(exc))
        finally:
            self.finished_all.emit()


class NetworkWorker(QThread):
    progress = pyqtSignal(str)
    result = pyqtSignal(dict)
    error = pyqtSignal(str)

    def __init__(self, domains, ips, proxy_url=None):
        super().__init__()
        self.domains = domains
        self.ips = ips
        self.proxy_url = proxy_url

    def run(self):
        try:
            self.progress.emit("Запрос DNS/RDAP/RIPEstat…")
            data = collect_network_intelligence(self.domains, self.ips, self.proxy_url)
            self.result.emit(data)
        except Exception as exc:
            self.error.emit(str(exc))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("VT Investigation Toolkit")
        self.resize(1120, 760)
        self.last_results = None
        self.eml_results = None
        self.eml_path = None
        self.osint_artifacts = []
        self.network_results = None
        self.network_worker = None
        self.case_summary = None
        self.worker = None
        config = load_config()

        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)

        top = QHBoxLayout()
        top.addWidget(QLabel("VirusTotal API key:"))
        self.key_edit = QLineEdit(str(config.get("api_key", "")))
        self.key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_edit.setPlaceholderText("Вставьте API-ключ (не отправляйте его в чат)")
        top.addWidget(self.key_edit, 1)
        save_btn = QPushButton("Сохранить настройки")
        save_btn.clicked.connect(self.save_key)
        top.addWidget(save_btn)
        layout.addLayout(top)

        proxy_row = QHBoxLayout()
        self.proxy_enabled = QCheckBox("Использовать прокси")
        self.proxy_enabled.setChecked(bool(config.get("proxy_enabled", False)))
        proxy_row.addWidget(self.proxy_enabled)
        proxy_row.addWidget(QLabel("Адрес:"))
        self.proxy_edit = QLineEdit(str(config.get("proxy_url", "socks5h://127.0.0.1:2080")))
        self.proxy_edit.setPlaceholderText("socks5h://127.0.0.1:2080")
        proxy_row.addWidget(self.proxy_edit, 1)
        layout.addLayout(proxy_row)
        proxy_hint = QLabel("Поддерживаются HTTP(S), SOCKS5 и SOCKS5h. Для DNS через прокси используйте socks5h://.")
        proxy_hint.setWordWrap(True)
        proxy_hint.setStyleSheet("color: #b0b0b0; padding-left: 4px;")
        layout.addWidget(proxy_hint)

        server_row = QHBoxLayout()
        server_row.addWidget(QLabel("Investigation Server:"))
        self.server_url_edit = QLineEdit(str(config.get("server_url", "")))
        self.server_url_edit.setPlaceholderText("https://investigations.example.net")
        server_row.addWidget(self.server_url_edit, 2)
        self.server_username_edit = QLineEdit(str(config.get("server_username", "")))
        self.server_username_edit.setPlaceholderText("Логин")
        server_row.addWidget(self.server_username_edit, 1)
        self.server_password_edit = QLineEdit(str(config.get("server_password", "")))
        self.server_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.server_password_edit.setPlaceholderText("Пароль")
        server_row.addWidget(self.server_password_edit, 1)
        layout.addLayout(server_row)
        server_hint = QLabel("Desktop передаёт отчёты серверу по HTTPS. SQLite находится только на сервере.")
        server_hint.setWordWrap(True)
        server_hint.setStyleSheet("color: #b0b0b0; padding-left: 4px;")
        layout.addWidget(server_hint)

        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)

        scan_tab = QWidget()
        scan_layout = QVBoxLayout(scan_tab)
        scan_layout.addWidget(QLabel("Индикаторы: один на строку. Форматы: IP, домен, URL, SHA-256."))
        self.indicators_edit = QTextEdit()
        self.indicators_edit.setPlaceholderText(
            "2.26.188.72\norder6825829.rest\nhttps://order6825829.rest/pay197463620"
        )
        scan_layout.addWidget(self.indicators_edit, 1)

        opts = QHBoxLayout()
        self.relation_checks = {}
        for rel, label in [
            ("resolutions", "Passive DNS"),
            ("historical_ssl_certificates", "История SSL"),
            ("communicating_files", "Связанные файлы"),
            ("downloaded_files", "Скачанные файлы"),
        ]:
            cb = QComboBox()
            cb.addItems(["Нет", "Да"])
            cb.setCurrentText("Да" if rel in ("resolutions", "historical_ssl_certificates") else "Нет")
            self.relation_checks[rel] = cb
            opts.addWidget(QLabel(label))
            opts.addWidget(cb)
        scan_layout.addLayout(opts)

        buttons = QHBoxLayout()
        self.start_btn = QPushButton("Начать анализ")
        self.start_btn.clicked.connect(self.start_scan)
        buttons.addWidget(self.start_btn)
        self.stop_btn = QPushButton("Остановить")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_scan)
        buttons.addWidget(self.stop_btn)
        self.export_json_btn = QPushButton("Экспорт JSON")
        self.export_json_btn.clicked.connect(self.export_json)
        buttons.addWidget(self.export_json_btn)
        self.export_csv_btn = QPushButton("Экспорт IOC CSV")
        self.export_csv_btn.clicked.connect(self.export_csv)
        buttons.addWidget(self.export_csv_btn)
        scan_layout.addLayout(buttons)

        self.progress = QProgressBar()
        scan_layout.addWidget(self.progress)
        self.status = QLabel("Готово.")
        scan_layout.addWidget(self.status)
        self.tabs.addTab(scan_tab, "Сканирование")

        results_tab = QWidget()
        results_layout = QVBoxLayout(results_tab)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Тип", "Индикатор", "Статус", "Обнаружения", "Последний анализ"])
        self.table.horizontalHeader().setStretchLastSection(True)
        results_layout.addWidget(self.table)
        self.details = QTextEdit()
        self.details.setReadOnly(True)
        results_layout.addWidget(self.details, 1)
        self.tabs.addTab(results_tab, "Результаты")

        # Offline email analysis and consolidated case reporting.
        case_tab = QWidget()
        case_layout = QVBoxLayout(case_tab)
        case_buttons = QHBoxLayout()
        eml_btn = QPushButton("Открыть EML и проанализировать")
        eml_btn.clicked.connect(self.open_eml)
        case_buttons.addWidget(eml_btn)
        network_btn = QPushButton("Собрать DNS / IP / ASN / RDAP")
        network_btn.clicked.connect(self.start_network_scan)
        case_buttons.addWidget(network_btn)
        import_artifact_btn = QPushButton("Добавить JSON-артефакт")
        import_artifact_btn.clicked.connect(self.import_osint_artifact)
        case_buttons.addWidget(import_artifact_btn)
        summary_btn = QPushButton("Сформировать сводку")
        summary_btn.clicked.connect(self.build_summary)
        case_buttons.addWidget(summary_btn)
        export_summary_json_btn = QPushButton("Экспорт сводки JSON")
        export_summary_json_btn.clicked.connect(self.export_summary_json)
        case_buttons.addWidget(export_summary_json_btn)
        export_summary_md_btn = QPushButton("Экспорт сводки Markdown")
        export_summary_md_btn.clicked.connect(self.export_summary_markdown)
        case_buttons.addWidget(export_summary_md_btn)
        case_layout.addLayout(case_buttons)

        storage_buttons = QHBoxLayout()
        save_db_btn = QPushButton("Передать на сервер")
        save_db_btn.clicked.connect(self.save_case_to_database)
        storage_buttons.addWidget(save_db_btn)
        db_status_btn = QPushButton("Состояние сервера")
        db_status_btn.clicked.connect(self.show_database_status)
        storage_buttons.addWidget(db_status_btn)
        graph_btn = QPushButton("Граф связей")
        graph_btn.clicked.connect(self.show_case_graph)
        storage_buttons.addWidget(graph_btn)
        case_layout.addLayout(storage_buttons)
        self.case_status = QLabel("EML анализируется локально. Сетевой модуль обращается только к публичным DNS/RDAP/RIPEstat API, не к исследуемым сайтам.")
        self.case_status.setWordWrap(True)
        case_layout.addWidget(self.case_status)
        self.case_details = QTextEdit()
        self.case_details.setReadOnly(True)
        self.case_details.setPlaceholderText("Здесь появятся результаты анализа EML и сводка расследования.")
        case_layout.addWidget(self.case_details, 1)
        self.tabs.addTab(case_tab, "EML / Сводка")

        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.tabs.addTab(self.log, "Журнал")

        disclaimer = QLabel("Пассивный сбор данных. Программа не открывает исследуемые сайты и не загружает файлы в VirusTotal.")
        disclaimer.setWordWrap(True)
        disclaimer.setStyleSheet("color: #b0b0b0; padding: 6px;")
        layout.addWidget(disclaimer)

        self.table.itemSelectionChanged.connect(self.show_selected)

    def open_eml(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Выбрать оригинал письма", "", "Email files (*.eml *.mime);;All files (*)"
        )
        if not path:
            return
        try:
            self.eml_results = analyze_eml(path)
            self.eml_path = path
            self.case_details.setPlainText(json.dumps(self.eml_results, ensure_ascii=False, indent=2))
            self.case_status.setText(
                f"EML разобран локально: {self.eml_results['source']['filename']} "
                f"({self.eml_results['source']['size']} bytes). "
                f"SHA-256: {self.eml_results['source']['sha256']}"
            )
            self.log.append(f"Локальный анализ EML: {path}")
            self.tabs.setCurrentIndex(self.tabs.count() - 2)
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка анализа EML", str(exc))

    def import_osint_artifact(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Добавить JSON-артефакты OSINT", "", "JSON (*.json)"
        )
        if not paths:
            return
        added = 0
        for path in paths:
            try:
                artifact = load_json_artifact(path)
                artifact.setdefault("name", Path(path).name)
                artifact.setdefault("type", "osint")
                self.osint_artifacts.append(artifact)
                added += 1
            except Exception as exc:
                QMessageBox.warning(self, "Ошибка JSON", f"{path}: {exc}")
        self.case_status.setText(
            f"Загружено OSINT JSON-артефактов: {len(self.osint_artifacts)} (добавлено сейчас: {added})."
        )
        self.log.append(f"Импорт JSON-артефактов: {added}")

    def start_network_scan(self):
        if self.network_worker and self.network_worker.isRunning():
            QMessageBox.information(self, "Запрос уже выполняется", "Дождитесь завершения текущего сбора сетевой информации.")
            return
        domains, ips = set(), set()
        if self.eml_results:
            domains.update(self.eml_results.get("domains", []))
            ips.update(self.eml_results.get("ipv4_addresses", []))
        if self.last_results:
            for obj in self.last_results.get("objects", []):
                value = obj.get("value", "")
                if obj.get("kind") == "domains":
                    domains.add(value)
                elif obj.get("kind") == "ip_addresses":
                    ips.add(value)
                elif obj.get("kind") == "url":
                    try:
                        host = urlsplit(value).hostname
                        if host:
                            domains.add(host)
                    except ValueError:
                        pass
        for kind, value in self.parse_indicators():
            if kind == "domains":
                domains.add(value)
            elif kind == "ip_addresses":
                ips.add(value)
            elif kind == "url":
                try:
                    host = urlsplit(value).hostname
                    if host:
                        domains.add(host)
                except ValueError:
                    pass
        if not domains and not ips:
            QMessageBox.information(self, "Нет индикаторов", "Сначала загрузите EML или добавьте домены/IP в поле «Сканирование».")
            return
        proxy_url = None
        if self.proxy_enabled.isChecked():
            try:
                proxy_url = validate_proxy_url(self.proxy_edit.text())
            except ValueError as exc:
                QMessageBox.warning(self, "Некорректный прокси", str(exc))
                return
        self.network_worker = NetworkWorker(sorted(domains), sorted(ips), proxy_url)
        self.network_worker.progress.connect(self.case_status.setText)
        self.network_worker.result.connect(self.on_network_result)
        self.network_worker.error.connect(
            lambda msg: QMessageBox.critical(self, "Ошибка сетевого анализа", msg)
        )
        self.network_worker.start()
        self.case_status.setText(
            f"Сбор сетевой информации: доменов {len(domains)}, IP {len(ips)}. Запросы идут через "
            + (proxy_url or "прямое соединение") + "."
        )
        self.log.append(f"Запущен пассивный network intelligence: domains={len(domains)}, ips={len(ips)}")

    def on_network_result(self, data):
        self.network_results = data
        self.case_details.setPlainText(json.dumps(data, ensure_ascii=False, indent=2))
        self.case_status.setText(
            f"Сетевой сбор завершён: доменов {len(data.get('domains', []))}, "
            f"IP {len(data.get('ips', []))}, ошибок {len(data.get('errors', []))}."
        )
        self.log.append("Получены результаты DNS/RDAP/RIPEstat.")

    def build_summary(self):
        if not self.eml_results and not self.last_results and not self.network_results and not self.osint_artifacts:
            QMessageBox.information(self, "Нет данных", "Сначала проанализируйте EML, выполните VT-анализ или импортируйте JSON-артефакты.")
            return
        self.case_summary = build_case_summary(
            "IR-2026-001", self.eml_results, self.last_results, self.osint_artifacts, self.network_results
        )
        self.case_details.setPlainText(render_markdown(self.case_summary))
        self.case_status.setText(
            "Промежуточная сводка сформирована. Автоматические совпадения IOC не являются атрибуцией."
        )
        self.log.append("Сформирована промежуточная сводка расследования IR-2026-001.")

    def export_summary_json(self):
        if not self.case_summary:
            self.build_summary()
        if not self.case_summary:
            return
        OUTPUT_DIR.mkdir(exist_ok=True)
        path, _ = QFileDialog.getSaveFileName(
            self, "Сохранить сводку JSON", str(OUTPUT_DIR / "IR-2026-001-summary.json"), "JSON (*.json)"
        )
        if path:
            Path(path).write_text(json.dumps(self.case_summary, ensure_ascii=False, indent=2), encoding="utf-8")
            QMessageBox.information(self, "Экспорт", f"Сохранено: {path}")

    def export_summary_markdown(self):
        if not self.case_summary:
            self.build_summary()
        if not self.case_summary:
            return
        OUTPUT_DIR.mkdir(exist_ok=True)
        path, _ = QFileDialog.getSaveFileName(
            self, "Сохранить сводку Markdown", str(OUTPUT_DIR / "IR-2026-001-summary.md"), "Markdown (*.md)"
        )
        if path:
            Path(path).write_text(render_markdown(self.case_summary), encoding="utf-8")
            QMessageBox.information(self, "Экспорт", f"Сохранено: {path}")

    def save_case_to_database(self):
        if not self.case_summary:
            self.build_summary()
        if not self.case_summary:
            return
        try:
            client = self.investigation_server()
            raw_eml = Path(self.eml_path).read_bytes() if self.eml_path and Path(self.eml_path).is_file() else None
            result = client.import_report(self.case_summary, raw_eml)
            status = "уже был принят (идемпотентный повтор)" if result.get("already_saved") else "передан и сохранён"
            self.case_status.setText(
                f"Отчёт {result['case_id']} {status}. Ревизия: {result['revision']}. "
                f"Артефактов: {result.get('artifact_count', 0)}. Сервер: {client.base_url}"
            )
            self.log.append(
                f"Server API: case={result['case_id']} revision={result['revision']} "
                f"snapshot={result.get('snapshot_id')} already_saved={result.get('already_saved')}"
            )
            QMessageBox.information(
                self, "Сохранение на сервере",
                f"Отчёт: {result['case_id']}\nРевизия: {result['revision']}\n"
                f"Артефактов: {result.get('artifact_count', 0)}\nСервер: {client.base_url}"
            )
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка сервера расследований", str(exc))

    def show_case_graph(self):
        try:
            case_id = (self.case_summary or {}).get("case_id", "IR-2026-001")
            graph = self.investigation_server().case_graph(case_id)
            if not graph.get("found"):
                QMessageBox.information(
                    self, "Граф расследования",
                    "Сохранённые данные IR-2026-001 не найдены. Сначала сформируйте сводку и нажмите «Передать на сервер»."
                )
                return
            if not graph.get("nodes"):
                QMessageBox.information(self, "Граф расследования", "В базе нет сущностей для построения графа.")
                return
            dialog = CaseGraphDialog(graph, self)
            dialog.exec()
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка графа связей", str(exc))

    def show_database_status(self):
        try:
            client = self.investigation_server()
            case_id = (self.case_summary or {}).get("case_id", "IR-2026-001")
            result = client.case_overview(case_id)
            if not result.get("found"):
                QMessageBox.information(
                    self, "База расследований",
                    f"Записей по IR-2026-001 на сервере пока нет.\nСервер: {client.base_url}"
                )
                return
            counts = result["counts"]
            latest = result.get("latest_snapshot") or {}
            QMessageBox.information(
                self, "База расследований",
                f"Кейс: {result['case_id']}\n"
                f"Снимков отчёта: {counts.get('report_snapshots', 0)}\n"
                f"Артефактов: {counts.get('case_artifacts', 0)}\n"
                f"Сущностей: {counts.get('entities', 0)}\n"
                f"Связей: {counts.get('entity_relations', 0)}\n"
                f"Наблюдений: {counts.get('observations', 0)}\n"
                f"Последняя ревизия: {latest.get('revision', '—')}\n"
                f"Сервер: {client.base_url}"
            )
        except Exception as exc:
            QMessageBox.critical(self, "Ошибка сервера расследований", str(exc))

    def investigation_server(self):
        return InvestigationServerClient(
            self.server_url_edit.text(), self.server_username_edit.text(),
            self.server_password_edit.text()
        )

    def save_key(self):
        key = self.key_edit.text().strip()
        server_url_value = self.server_url_edit.text().strip()
        if not key and not server_url_value:
            QMessageBox.warning(self, "Нет настроек", "Введите VirusTotal API key или настройте Investigation Server.")
            return
        try:
            proxy_url = validate_proxy_url(self.proxy_edit.text()) if self.proxy_enabled.isChecked() else self.proxy_edit.text().strip()
            server_url = server_url_value
            if server_url:
                parsed_server = urlsplit(server_url)
                if parsed_server.scheme not in {"https", "http"} or not parsed_server.hostname:
                    raise ValueError("Некорректный URL Investigation Server.")
                if parsed_server.scheme != "https" and parsed_server.hostname not in {"127.0.0.1", "localhost", "::1"}:
                    raise ValueError("Для удалённого сервера требуется HTTPS.")
            save_settings(
                key, self.proxy_enabled.isChecked(), proxy_url,
                server_url, self.server_username_edit.text(), self.server_password_edit.text()
            )
        except ValueError as exc:
            QMessageBox.warning(self, "Некорректный прокси", str(exc))
            return
        QMessageBox.information(self, "Сохранено", f"Настройки сохранены локально: {CONFIG_PATH}")

    def parse_indicators(self):
        items = []
        seen = set()
        for raw in self.indicators_edit.toPlainText().splitlines():
            value = raw.strip()
            if not value or value.startswith("#"):
                continue
            if value.startswith(("http://", "https://")):
                kind = "url"
            elif re.fullmatch(r"[0-9a-fA-F]{64}", value):
                # Hash lookup is supported by files endpoint.
                kind = "files"
            elif re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", value):
                kind = "ip_addresses"
            else:
                kind = "domains"
            key = (kind, value)
            if key not in seen:
                seen.add(key)
                items.append(key)
        return items

    def start_scan(self):
        key = self.key_edit.text().strip()
        if not key:
            QMessageBox.warning(self, "Нет API-ключа", "Введите API-ключ VirusTotal.")
            return
        proxy_url = None
        if self.proxy_enabled.isChecked():
            try:
                proxy_url = validate_proxy_url(self.proxy_edit.text())
            except ValueError as exc:
                QMessageBox.warning(self, "Некорректный прокси", str(exc))
                return
        indicators = self.parse_indicators()
        if not indicators:
            QMessageBox.warning(self, "Нет индикаторов", "Добавьте хотя бы один IP, домен, URL или SHA-256.")
            return
        relations = [rel for rel, cb in self.relation_checks.items() if cb.currentText() == "Да"]
        try:
            save_settings(key, self.proxy_enabled.isChecked(), proxy_url or self.proxy_edit.text().strip())
        except OSError as exc:
            QMessageBox.warning(self, "Ошибка сохранения", f"Не удалось сохранить настройки: {exc}")
            return
        self.worker = Worker(key, indicators, relations, proxy_url)
        self.worker.progress.connect(self.on_progress)
        self.worker.result.connect(self.on_result)
        self.worker.error.connect(lambda msg: QMessageBox.critical(self, "Ошибка API", msg))
        self.worker.finished_all.connect(self.on_finished)
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.progress.setMaximum(max(1, len(indicators) * (1 + len(relations))))
        self.progress.setValue(0)
        self.log.append(f"Запуск: {len(indicators)} индикаторов; отношений: {', '.join(relations) or 'нет'}")
        self.worker.start()

    def stop_scan(self):
        if self.worker:
            self.worker.cancelled = True
            self.status.setText("Остановка после текущего запроса…")

    def on_progress(self, done, total, message):
        self.progress.setMaximum(max(1, total))
        self.progress.setValue(done)
        self.status.setText(message)
        self.log.append(message)

    def on_result(self, data):
        self.last_results = data
        self.table.setRowCount(0)
        for obj in data.get("objects", []):
            row = self.table.rowCount()
            self.table.insertRow(row)
            kind, value = obj["kind"], obj["value"]
            attrs = obj.get("response", {}).get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            detections = f'{stats.get("malicious", 0)} malicious / {stats.get("suspicious", 0)} suspicious'
            status = obj.get("error", "OK")
            last = attrs.get("last_analysis_date", "")
            if isinstance(last, int):
                last = datetime.fromtimestamp(last, timezone.utc).isoformat()
            for col, val in enumerate([kind, value, status, detections, last]):
                self.table.setItem(row, col, QTableWidgetItem(str(val)))
        self.details.setPlainText(json.dumps(data, ensure_ascii=False, indent=2))
        self.tabs.setCurrentIndex(1)
        self.log.append("Анализ завершён. Ответы сохранены в памяти приложения.")

    def show_selected(self):
        if not self.last_results:
            return
        row = self.table.currentRow()
        if row < 0:
            return
        value_item = self.table.item(row, 1)
        if not value_item:
            return
        value = value_item.text()
        for obj in self.last_results.get("objects", []):
            if obj["value"] == value:
                self.details.setPlainText(json.dumps(obj, ensure_ascii=False, indent=2))
                return

    def on_finished(self):
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status.setText("Готово.")

    def export_json(self):
        if not self.last_results:
            QMessageBox.information(self, "Нет данных", "Сначала выполните анализ.")
            return
        OUTPUT_DIR.mkdir(exist_ok=True)
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить JSON", str(OUTPUT_DIR / "vt_report.json"), "JSON (*.json)")
        if path:
            Path(path).write_text(json.dumps(self.last_results, ensure_ascii=False, indent=2), encoding="utf-8")
            QMessageBox.information(self, "Экспорт", f"Сохранено: {path}")

    def export_csv(self):
        if not self.last_results:
            QMessageBox.information(self, "Нет данных", "Сначала выполните анализ.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить IOC CSV", str(OUTPUT_DIR / "vt_ioc.csv"), "CSV (*.csv)")
        if path:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f, delimiter=";")
                writer.writerow(["type", "indicator", "status", "malicious", "suspicious", "last_analysis_date"])
                for obj in self.last_results.get("objects", []):
                    attrs = obj.get("response", {}).get("data", {}).get("attributes", {})
                    stats = attrs.get("last_analysis_stats", {})
                    writer.writerow([obj["kind"], obj["value"], obj.get("error", "OK"),
                                     stats.get("malicious", 0), stats.get("suspicious", 0),
                                     attrs.get("last_analysis_date", "")])
            QMessageBox.information(self, "Экспорт", f"Сохранено: {path}")


def main():
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
