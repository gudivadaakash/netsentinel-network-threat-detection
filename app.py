#!/usr/bin/env python3
"""NETSENTINEL interactive desktop SOC workspace."""
from __future__ import annotations
import sys, os, time, html, traceback
from pathlib import Path
from datetime import datetime

from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout,
    QLabel, QMainWindow, QMessageBox, QPushButton, QSpinBox, QSplitter,
    QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
    QProgressBar, QTabWidget, QHeaderView, QLineEdit, QAbstractItemView
)

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
import netsentinel as engine


class CaptureWorker(QThread):
    progress = Signal(int, int, str)  # count, elapsed, detail
    event_seen = Signal(dict)
    status = Signal(str)
    completed = Signal(list, list, str)
    failed = Signal(str)

    def __init__(self, mode: str, source: str, duration: int, output: Path):
        super().__init__()
        self.mode, self.source, self.duration, self.output = mode, source, duration, output
        self._stop_requested = False

    def stop(self):
        self._stop_requested = True

    def run(self):
        try:
            events = []
            started = time.monotonic()
            if self.mode == "pcap":
                from scapy.utils import PcapReader
                self.status.emit(f"Opening capture file: {self.source}")
                with PcapReader(self.source) as reader:
                    for packet in reader:
                        if self._stop_requested:
                            break
                        event = engine.packet_to_event(packet)
                        if event:
                            events.append(event)
                            self.event_seen.emit(event)
                            if len(events) % 25 == 0:
                                self.progress.emit(len(events), int(time.monotonic()-started), "Reading PCAP records")
                elapsed = int(time.monotonic()-started)
            else:
                from scapy.all import sniff
                self.status.emit(f"Listening on {self.source}")
                def on_packet(packet):
                    event = engine.packet_to_event(packet)
                    if event:
                        events.append(event)
                        self.event_seen.emit(event)
                        self.progress.emit(len(events), int(time.monotonic()-started), "Live packet capture")
                # Short sniff slices keep Stop responsive while preserving one selected interface.
                while not self._stop_requested and time.monotonic()-started < self.duration:
                    remaining = self.duration - (time.monotonic()-started)
                    sniff(iface=self.source, timeout=min(0.5, max(0.1, remaining)), store=False, prn=on_packet)
                    self.progress.emit(len(events), min(self.duration, int(time.monotonic()-started)), "Live packet capture")
                elapsed = min(self.duration, int(time.monotonic()-started))
            self.status.emit("Running detection rules and writing reports…")
            alerts = engine.detect_alerts(events)
            engine.write_outputs(events, alerts, self.output)
            self.completed.emit(events, alerts, str(self.output.resolve()))
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class MetricCard(QFrame):
    def __init__(self, caption, value="0", accent="#7dd3fc"):
        super().__init__(); self.setObjectName("metricCard")
        lay=QVBoxLayout(self); lay.setContentsMargins(16,12,16,12)
        self.caption=QLabel(caption.upper()); self.caption.setObjectName("muted")
        self.value=QLabel(value); self.value.setObjectName("metricValue"); self.value.setStyleSheet(f"color:{accent}")
        lay.addWidget(self.caption); lay.addWidget(self.value)
    def set_value(self, value): self.value.setText(str(value))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("NETSENTINEL | Network Security Monitor")
        self.resize(1360, 900); self.setMinimumSize(1050, 700)
        self.worker=None; self.events=[]; self.alerts=[]; self.output_dir=ROOT/"reports"
        self._build_ui(); self.refresh_interfaces()

    def _build_ui(self):
        central=QWidget(); root=QVBoxLayout(central); root.setContentsMargins(24,20,24,16); root.setSpacing(13)
        header=QHBoxLayout(); brandcol=QVBoxLayout()
        brand=QLabel("NETSENTINEL"); brand.setObjectName("brand")
        sub=QLabel("NETWORK THREAT DETECTION  /  SOC ANALYST WORKSPACE"); sub.setObjectName("muted")
        brandcol.addWidget(brand); brandcol.addWidget(sub); header.addLayout(brandcol); header.addStretch()
        self.status=QLabel("●  READY"); self.status.setObjectName("statusPill"); header.addWidget(self.status)
        root.addLayout(header)

        controls=QFrame(); controls.setObjectName("panel"); cl=QVBoxLayout(controls); cl.setContentsMargins(16,14,16,14)
        line=QHBoxLayout(); title=QLabel("CAPTURE CONTROL"); title.setObjectName("sectionTitle"); line.addWidget(title); line.addStretch()
        self.iface_hint=QLabel("Select the adapter that carries the traffic you are authorized to monitor"); self.iface_hint.setObjectName("muted"); line.addWidget(self.iface_hint); cl.addLayout(line)
        row=QHBoxLayout()
        self.interface_box=QComboBox(); self.interface_box.setMinimumWidth(370); self.interface_box.setEditable(False)
        self.interface_box.setMaxVisibleItems(18)
        self.interface_box.setToolTip("Friendly adapter names are shown; the Npcap interface identifier is retained internally.")
        self.refresh_btn=QPushButton("↻  Refresh adapters"); self.refresh_btn.clicked.connect(self.refresh_interfaces)
        self.duration=QSpinBox(); self.duration.setRange(5,300); self.duration.setValue(30); self.duration.setSuffix(" sec")
        self.live_btn=QPushButton("▶  Start capture"); self.live_btn.setObjectName("primaryButton"); self.live_btn.clicked.connect(self.start_live)
        self.stop_btn=QPushButton("■  Stop"); self.stop_btn.setObjectName("dangerButton"); self.stop_btn.setEnabled(False); self.stop_btn.clicked.connect(self.stop_capture)
        self.pcap_btn=QPushButton("▤  Open PCAP"); self.pcap_btn.clicked.connect(self.choose_pcap)
        row.addWidget(QLabel("ADAPTER")); row.addWidget(self.interface_box,2); row.addWidget(self.refresh_btn); row.addWidget(QLabel("DURATION")); row.addWidget(self.duration); row.addWidget(self.live_btn); row.addWidget(self.stop_btn); row.addWidget(self.pcap_btn)
        cl.addLayout(row)
        self.progress=QProgressBar(); self.progress.setRange(0,100); self.progress.setValue(0); self.progress.setFormat("Ready — choose a live capture or PCAP analysis")
        cl.addWidget(self.progress); root.addWidget(controls)

        metrics=QGridLayout(); metrics.setSpacing(12)
        self.events_card=MetricCard("Events observed","0","#e2e8f0"); self.alerts_card=MetricCard("Heuristic alerts","0","#fbbf24"); self.high_card=MetricCard("High severity","0","#fb7185"); self.elapsed_card=MetricCard("Capture duration","—","#7dd3fc")
        for i,w in enumerate((self.events_card,self.alerts_card,self.high_card,self.elapsed_card)): metrics.addWidget(w,0,i)
        root.addLayout(metrics)

        tabs=QTabWidget(); tabs.setDocumentMode(True)
        # Live event stream
        events_tab=QWidget(); evl=QVBoxLayout(events_tab); evl.setContentsMargins(8,10,8,8)
        evhead=QHBoxLayout(); evtitle=QLabel("NETWORK EVENT STREAM"); evtitle.setObjectName("sectionTitle"); evhead.addWidget(evtitle); evhead.addStretch()
        self.event_filter=QLineEdit(); self.event_filter.setPlaceholderText("Filter by IP, protocol or DNS query…"); self.event_filter.setMaximumWidth(340); self.event_filter.textChanged.connect(self.filter_events); evhead.addWidget(self.event_filter)
        self.clear_events_btn=QPushButton("Clear view"); self.clear_events_btn.clicked.connect(lambda:self.event_table.setRowCount(0)); evhead.addWidget(self.clear_events_btn); evl.addLayout(evhead)
        self.event_table=QTableWidget(0,7); self.event_table.setHorizontalHeaderLabels(["TIME (UTC)","SOURCE IP","DESTINATION IP","PROTOCOL","SRC PORT","DST PORT","DNS QUERY"]); self._style_table(self.event_table); self.event_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents); self.event_table.horizontalHeader().setStretchLastSection(True); evl.addWidget(self.event_table)
        tabs.addTab(events_tab,"  Events  ")
        # Alert findings
        alerts_tab=QWidget(); al=QVBoxLayout(alerts_tab); al.setContentsMargins(8,10,8,8)
        alhead=QHBoxLayout(); at=QLabel("DETECTION FINDINGS"); at.setObjectName("sectionTitle"); alhead.addWidget(at); alhead.addStretch()
        self.alert_filter=QComboBox(); self.alert_filter.addItems(["All severities","High","Medium","Low"]); self.alert_filter.currentTextChanged.connect(self.filter_alerts); alhead.addWidget(self.alert_filter)
        self.open_reports_btn=QPushButton("Open reports folder"); self.open_reports_btn.clicked.connect(self.open_reports); alhead.addWidget(self.open_reports_btn); al.addLayout(alhead)
        self.alert_table=QTableWidget(0,7); self.alert_table.setHorizontalHeaderLabels(["SEVERITY","DETECTION","SOURCE IP","DESTINATION","EVIDENCE","ATT&CK","ANALYST FOLLOW-UP"]); self._style_table(self.alert_table); self.alert_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents); self.alert_table.horizontalHeader().setStretchLastSection(True); al.addWidget(self.alert_table)
        tabs.addTab(alerts_tab,"  Alerts  ")
        root.addWidget(tabs,1)

        console_panel=QFrame(); console_panel.setObjectName("panel"); con=QVBoxLayout(console_panel); con.setContentsMargins(14,10,14,10)
        ch=QHBoxLayout(); ct=QLabel("ANALYST CONSOLE"); ct.setObjectName("sectionTitle"); ch.addWidget(ct); ch.addStretch(); self.clear_log_btn=QPushButton("Clear console"); self.clear_log_btn.clicked.connect(lambda:self.console.clear()); ch.addWidget(self.clear_log_btn); con.addLayout(ch)
        self.console=QTextEdit(); self.console.setReadOnly(True); self.console.setMaximumHeight(105); self.console.setObjectName("console"); con.addWidget(self.console)
        root.addWidget(console_panel)
        footer=QLabel("DEFENSIVE USE ONLY  •  Capture only networks and devices you are authorized to monitor  •  Heuristic alerts require analyst validation"); footer.setObjectName("muted"); root.addWidget(footer)
        self.setCentralWidget(central); self.setStyleSheet(STYLE)
        self.log("Workspace initialized. Select an adapter or open a PCAP file.")
        self.log("Tip: use the adapter description and IP shown in the dropdown to identify your active Wi-Fi/Ethernet card.")

    def _style_table(self, table):
        table.setAlternatingRowColors(True); table.setEditTriggers(QAbstractItemView.NoEditTriggers); table.setSelectionBehavior(QAbstractItemView.SelectRows); table.setSortingEnabled(False); table.verticalHeader().setVisible(False); table.setWordWrap(True)

    def refresh_interfaces(self):
        current=self.interface_box.currentData(); self.interface_box.clear()
        try:
            from scapy.all import conf
            devices=list(conf.ifaces.values())
            usable=[]
            for dev in devices:
                name=str(getattr(dev,"name", "") or "")
                if not name: continue
                desc=str(getattr(dev,"description", "") or getattr(dev,"network_name", "") or name)
                ip=str(getattr(dev,"ip", "") or "")
                label=f"{desc}  |  {ip if ip and ip != '0.0.0.0' else 'No IPv4'}"
                low=(desc+" "+name).lower()
                score=0 if any(x in low for x in ("loopback","wan miniport","bluetooth","virtualbox","npcap loopback")) else 10
                if ip and ip != "0.0.0.0": score+=5
                if any(x in low for x in ("wi-fi","wifi","wireless","ethernet")): score+=8
                usable.append((score,label,name,ip))
            usable.sort(key=lambda x:x[0],reverse=True)
            for score,label,name,ip in usable:
                self.interface_box.addItem(label, name)
                idx=self.interface_box.count()-1
                self.interface_box.setItemData(idx, f"Npcap/Scapy device: {name}\nIPv4: {ip or 'not assigned'}", Qt.ToolTipRole)
            if current:
                idx=self.interface_box.findData(current)
                if idx>=0:self.interface_box.setCurrentIndex(idx)
            elif self.interface_box.count(): self.interface_box.setCurrentIndex(0)
            self.log(f"Adapter inventory refreshed: {len(usable)} interface(s).")
        except Exception as exc:
            self.log(f"Adapter enumeration failed: {exc}")
            self.interface_box.addItem("Unable to enumerate adapters — check Scapy/Npcap", "")

    def start_live(self):
        iface=self.interface_box.currentData()
        if not iface:
            QMessageBox.warning(self,"Select an adapter","No usable Scapy adapter is selected. Click Refresh adapters and choose your active Wi-Fi/Ethernet adapter."); return
        self.start_analysis("live",str(iface),self.duration.value())

    def choose_pcap(self):
        path,_=QFileDialog.getOpenFileName(self,"Open packet capture",str(ROOT),"Packet captures (*.pcap *.pcapng);;All files (*.*)")
        if path:self.start_analysis("pcap",path,0)

    def start_analysis(self,mode,source,duration):
        if self.worker and self.worker.isRunning():return
        self.events=[]; self.alerts=[]; self.event_table.setRowCount(0); self.alert_table.setRowCount(0)
        self.events_card.set_value("0"); self.alerts_card.set_value("—"); self.high_card.set_value("—"); self.elapsed_card.set_value("0 sec")
        self.progress.setRange(0,0 if mode=="pcap" else duration); self.progress.setValue(0)
        self.progress.setFormat("Analyzing PCAP…" if mode=="pcap" else "Capturing: 0 sec / %d sec"%duration)
        self._set_running(True); self.status.setText("●  CAPTURING" if mode=="live" else "●  ANALYZING")
        self.log(("Live capture started on " if mode=="live" else "PCAP analysis started: ")+source)
        self.worker=CaptureWorker(mode,source,duration,self.output_dir)
        self.worker.status.connect(self.log); self.worker.progress.connect(self.on_progress); self.worker.event_seen.connect(self.add_event)
        self.worker.completed.connect(self.on_complete); self.worker.failed.connect(self.on_failure); self.worker.finished.connect(lambda:self._set_running(False)); self.worker.start()

    def _set_running(self,running):
        self.live_btn.setEnabled(not running); self.pcap_btn.setEnabled(not running); self.refresh_btn.setEnabled(not running); self.interface_box.setEnabled(not running); self.duration.setEnabled(not running); self.stop_btn.setEnabled(running)
        if not running and self.status.text() not in ("●  ERROR",): self.status.setText("●  READY")

    def stop_capture(self):
        if self.worker and self.worker.isRunning():
            self.worker.stop(); self.stop_btn.setEnabled(False); self.status.setText("●  STOPPING"); self.log("Stop requested — finishing current capture slice…")

    def on_progress(self,count,elapsed,detail):
        self.events_card.set_value(f"{count:,}"); self.elapsed_card.set_value(f"{elapsed} sec")
        if self.progress.maximum()>0:
            self.progress.setValue(min(elapsed,self.progress.maximum())); self.progress.setFormat(f"{detail}: {elapsed} sec / {self.progress.maximum()} sec  •  {count:,} events")
        else:self.progress.setFormat(f"{detail}  •  {count:,} events")

    def add_event(self,event):
        self.events.append(event)
        vals=[str(event.get("timestamp",""))[-15:],event.get("src_ip",""),event.get("dst_ip",""),event.get("protocol",""),event.get("src_port") or "—",event.get("dst_port") or "—",event.get("dns_query","")]
        row=self.event_table.rowCount(); self.event_table.insertRow(row)
        for col,val in enumerate(vals):self.event_table.setItem(row,col,QTableWidgetItem(str(val)))
        if row>=499:self.event_table.removeRow(0)
        self.events_card.set_value(f"{len(self.events):,}")

    def filter_events(self,text):
        needle=text.lower()
        for r in range(self.event_table.rowCount()):
            show=not needle or any(needle in (self.event_table.item(r,c).text().lower() if self.event_table.item(r,c) else "") for c in range(self.event_table.columnCount()))
            self.event_table.setRowHidden(r,not show)

    def on_complete(self,events,alerts,out_dir):
        self.events,self.alerts=events,alerts
        self.events_card.set_value(f"{len(events):,}"); self.alerts_card.set_value(len(alerts)); self.high_card.set_value(sum(a.get("severity")=="High" for a in alerts))
        self.populate_alerts(); self.progress.setRange(0,100); self.progress.setValue(100); self.progress.setFormat("Analysis complete — reports exported")
        self.log(f"Analysis completed: {len(events):,} events; {len(alerts)} heuristic alert(s).")
        self.log(f"Reports written to: {out_dir}")
        if not alerts:self.log("No configured thresholds were met. This does not establish that traffic is benign.")

    def populate_alerts(self):
        self.alert_table.setRowCount(len(self.alerts))
        for r,a in enumerate(self.alerts):
            vals=[a.get("severity",""),a.get("alert_type",""),a.get("source_ip",""),a.get("destination",""),a.get("evidence",""),f"{a.get('mitre_technique','')} {a.get('mitre_name','')}",a.get("recommendation","")]
            for c,v in enumerate(vals):
                item=QTableWidgetItem(str(v))
                if c==0:item.setForeground(QColor({"High":"#fb7185","Medium":"#fbbf24","Low":"#6ee7b7"}.get(str(v),"#e2e8f0")))
                self.alert_table.setItem(r,c,item)
        self.filter_alerts(self.alert_filter.currentText())

    def filter_alerts(self,level):
        for r in range(self.alert_table.rowCount()):
            sev=self.alert_table.item(r,0).text() if self.alert_table.item(r,0) else ""
            self.alert_table.setRowHidden(r,level!="All severities" and sev!=level)

    def on_failure(self,message):
        self.status.setText("●  ERROR"); self.progress.setRange(0,100); self.progress.setValue(0); self.progress.setFormat("Capture/analysis failed — see analyst console")
        self.log("ERROR: "+message)
        QMessageBox.critical(self,"NETSENTINEL could not complete",message+"\n\nCheck that Npcap is installed, the selected adapter is valid, and the app has the required permissions.")

    def open_reports(self):
        self.output_dir.mkdir(exist_ok=True)
        try:os.startfile(str(self.output_dir))
        except Exception as exc:self.log(f"Could not open reports folder: {exc}")

    def log(self,message):
        stamp=datetime.now().strftime("%H:%M:%S")
        self.console.append(f'<span style="color:#64748b">[{stamp}]</span> {html.escape(str(message))}')

STYLE="""
QMainWindow,QWidget{background:#0b1220;color:#e5edf7;font-family:'Segoe UI';font-size:10pt}
QLabel#brand{color:#f8fafc;font-size:25pt;font-weight:800;letter-spacing:2px}
QLabel#muted{color:#8291a8;font-size:8pt;letter-spacing:.5px}
QLabel#sectionTitle{color:#dbe7f5;font-size:10pt;font-weight:800;letter-spacing:1px}
QLabel#statusPill{color:#6ee7b7;background:#12352f;padding:8px 13px;border-radius:10px;font-weight:700}
QFrame#panel,QFrame#metricCard{background:#111c2e;border:1px solid #263750;border-radius:13px}
QLabel#metricValue{font-size:22pt;font-weight:800}
QPushButton{background:#1b2a40;color:#dbe7f5;border:1px solid #344761;border-radius:8px;padding:9px 13px;font-weight:600}
QPushButton:hover{background:#2a405d;border-color:#4b6585}
QPushButton:disabled{color:#64748b;background:#172235}
QPushButton#primaryButton{background:#0f766e;border:1px solid #14b8a6;color:white}
QPushButton#primaryButton:hover{background:#0d9488}
QPushButton#dangerButton{background:#51212c;border:1px solid #9f4354;color:#fecdd3}
QComboBox,QSpinBox,QLineEdit{background:#0b1525;border:1px solid #344761;border-radius:7px;padding:9px;color:#e5edf7;min-height:20px}
QComboBox QAbstractItemView{background:#142238;color:#e5edf7;selection-background-color:#0f766e;border:1px solid #344761}
QTabWidget::pane{border:1px solid #263750;border-radius:10px;background:#111c2e;top:-1px}
QTabBar::tab{background:#101b2c;color:#91a4bd;padding:11px 20px;border:1px solid #263750;border-bottom:0;border-top-left-radius:8px;border-top-right-radius:8px;margin-right:4px}
QTabBar::tab:selected{background:#172840;color:#e5edf7;border-color:#3b5878}
QProgressBar{background:#0b1525;border:1px solid #263750;border-radius:6px;text-align:center;color:#cbd5e1;height:17px}
QProgressBar::chunk{background:#0f9f91;border-radius:5px}
QTableWidget{background:#0c1728;alternate-background-color:#101e32;gridline-color:#22334b;border:1px solid #24334a;border-radius:8px;selection-background-color:#164e63}
QHeaderView::section{background:#17263b;color:#9fb0c7;padding:10px 7px;border:0;font-size:8pt;font-weight:800}
QTextEdit#console{background:#08111e;border:1px solid #22334b;border-radius:8px;color:#cbd5e1;font-family:Consolas;font-size:9pt}
QScrollBar:vertical{background:#0b1525;width:12px;margin:0}QScrollBar::handle:vertical{background:#344761;border-radius:5px;min-height:24px}
"""

def main():
    app=QApplication(sys.argv); app.setFont(QFont("Segoe UI",10)); win=MainWindow(); win.show(); sys.exit(app.exec())

if __name__=="__main__":main()
