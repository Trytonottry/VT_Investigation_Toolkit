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


def save_settings(api_key, proxy_enabled, proxy_url):
    config = load_config()
    config.update({"api_key": api_key, "proxy_enabled": bool(proxy_enabled), "proxy_url": proxy_url.strip()})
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


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("VT Investigation Toolkit")
        self.resize(1120, 760)
        self.last_results = None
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

        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.tabs.addTab(self.log, "Журнал")

        disclaimer = QLabel("Пассивный сбор данных. Программа не открывает исследуемые сайты и не загружает файлы в VirusTotal.")
        disclaimer.setWordWrap(True)
        disclaimer.setStyleSheet("color: #b0b0b0; padding: 6px;")
        layout.addWidget(disclaimer)

        self.table.itemSelectionChanged.connect(self.show_selected)

    def save_key(self):
        key = self.key_edit.text().strip()
        if not key:
            QMessageBox.warning(self, "Нет ключа", "Введите API-ключ.")
            return
        try:
            proxy_url = validate_proxy_url(self.proxy_edit.text()) if self.proxy_enabled.isChecked() else self.proxy_edit.text().strip()
            save_settings(key, self.proxy_enabled.isChecked(), proxy_url)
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
