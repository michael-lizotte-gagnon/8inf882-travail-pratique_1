#!/usr/bin/env python3
"""Browse VCDB incidents and their related ATT&CK mappings in a desktop UI.

Run ``python query_mitre_incidents.py``. The application reads the packaged
VCDB JSON and the VERIS-to-ATT&CK enterprise crosswalk from this repository.
"""

import json
import queue
import re
import threading
import tkinter as tk
import zipfile
from datetime import date
from pathlib import Path
from tkinter import messagebox, ttk


ROOT = Path(__file__).resolve().parent
DATABASE = ROOT / "VCDB" / "data" / "joined" / "vcdb.json.zip"
MAPPING = (
    ROOT / "mappings-explorer" / "mappings" / "veris" / "attack-16.1"
    / "veris-1.4.0" / "enterprise" / "veris-1.4.0_attack-16.1-enterprise.json"
)
TECHNIQUE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)


def get_path(record, path):
    current = record
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def has_veris_path(record, path):
    parent, separator, leaf = path.rpartition(".")
    if not separator:
        return False
    observed = get_path(record, parent)
    if isinstance(observed, list):
        return any(isinstance(value, str) and value.casefold() == leaf.casefold()
                   for value in observed)
    if isinstance(observed, dict):
        value = observed.get(leaf)
        return value is True or (
            isinstance(value, str) and value.strip().casefold() in {"true", "1", "yes", "y"}
        )
    return isinstance(observed, str) and observed.casefold() == leaf.casefold()


def incident_date(record):
    incident = get_path(record, "timeline.incident")
    if not isinstance(incident, dict):
        return None, ""
    try:
        year = int(incident["year"])
        month = int(incident["month"]) if incident.get("month") else None
        day = int(incident["day"]) if incident.get("day") else None
        if month and day:
            value = date(year, month, day)
            return (value, value), value.isoformat()
        if month:
            start = date(year, month, 1)
            end = date(year + (month == 12), 1 if month == 12 else month + 1, 1)
            return (start, date.fromordinal(end.toordinal() - 1)), f"{year:04d}-{month:02d}"
        return (date(year, 1, 1), date(year, 12, 31)), str(year)
    except (KeyError, TypeError, ValueError, OverflowError):
        return None, ""


def load_database(path):
    with zipfile.ZipFile(path) as archive:
        members = [name for name in archive.namelist() if name.lower().endswith(".json")]
        if len(members) != 1:
            raise ValueError(f"Expected one JSON file in {path}, found {len(members)}")
        with archive.open(members[0]) as source:
            records = json.load(source)
    if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
        raise ValueError(f"Expected an array of incident objects in {path}")
    return records


def load_crosswalk(path):
    with path.open(encoding="utf-8") as source:
        mapping = json.load(source)
    names = {}
    paths = {}
    for item in mapping.get("mapping_objects", []):
        technique = item.get("attack_object_id")
        capability = item.get("capability_id")
        if (item.get("status") == "non_mappable"
                or not isinstance(technique, str)
                or not TECHNIQUE_ID.fullmatch(technique)
                or not isinstance(capability, str)):
            continue
        technique = technique.upper()
        name = item.get("attack_object_name") or ""
        if technique not in names or not names[technique]:
            names[technique] = name
        if (capability.startswith("action.")
                and capability.rsplit(".", 1)[-1].casefold() != "unknown"):
            paths.setdefault(capability, set()).add(technique)
    if not names:
        raise ValueError(f"No ATT&CK technique mappings found in {path}")
    return names, paths


def mapped_techniques(record, crosswalk):
    names, paths = crosswalk
    matches = {}
    for path, techniques in paths.items():
        if has_veris_path(record, path):
            for technique in techniques:
                matches.setdefault(technique, []).append(path)
    return {
        technique: {"name": names[technique], "paths": sorted(evidence)}
        for technique, evidence in sorted(matches.items())
    }


def technique_groups(matches, names):
    groups = {}
    for technique, details in matches.items():
        parent = technique.split(".", 1)[0]
        group = groups.setdefault(parent, {"parent": None, "children": []})
        if technique == parent:
            group["parent"] = details
        else:
            group["children"].append((technique, details))
    return [
        (parent, names.get(parent, ""), group["parent"], sorted(group["children"]))
        for parent, group in sorted(groups.items())
    ]


def parse_date_bound(value, upper=False):
    if re.fullmatch(r"\d{4}", value):
        return date(int(value), 12, 31) if upper else date(int(value), 1, 1)
    return date.fromisoformat(value)


def prepare_incidents(records):
    incidents = []
    for record in records:
        interval, shown_date = incident_date(record)
        incident_id = str(record.get("incident_id") or "")
        victim = get_path(record, "victim.victim_id") or ""
        if isinstance(victim, list):
            victim = ", ".join(str(value) for value in victim)
        victim = str(victim)
        summary = str(record.get("summary") or "")
        incidents.append({
            "record": record,
            "id": incident_id,
            "victim": victim,
            "summary": summary,
            "interval": interval,
            "date": shown_date,
            "search": f"{incident_id}\n{victim}\n{summary}".casefold(),
        })
    incidents.sort(
        key=lambda item: (
            item["interval"] is not None,
            item["interval"][1] if item["interval"] else date.min,
            item["interval"][0] if item["interval"] else date.min,
            item["id"],
        ),
        reverse=True,
    )
    return incidents


def filter_incidents(incidents, crosswalk, filters):
    results = []
    for incident in incidents:
        if filters["search"] and filters["search"] not in incident["search"]:
            continue
        interval = incident["interval"]
        if filters["date_from"] or filters["date_to"]:
            if interval is None:
                continue
            if filters["date_from"] and interval[1] < filters["date_from"]:
                continue
            if filters["date_to"] and interval[0] > filters["date_to"]:
                continue
        if filters["techniques"] or filters["minimum"]:
            matches = mapped_techniques(incident["record"], crosswalk)
            if len(matches) < filters["minimum"]:
                continue
            if not filters["techniques"].issubset(matches):
                continue
        results.append(incident)
    return results


class IncidentBrowser:
    def __init__(self, root):
        self.root = root
        self.root.title("VCDB Incident Explorer")
        self.root.geometry("1450x850")
        self.root.minsize(850, 500)
        self.queue = queue.Queue()
        self.incidents = []
        self.results = []
        self.crosswalk = None
        self.filters = self.empty_filters()
        self.busy = False

        toolbar = ttk.Frame(root, padding=8)
        toolbar.pack(fill="x")
        self.filter_button = ttk.Button(toolbar, text="Filter...", command=self.open_filters)
        self.filter_button.pack(side="left")
        self.clear_button = ttk.Button(toolbar, text="Clear filters", command=self.clear_filters)
        self.clear_button.pack(side="left", padx=(6, 0))
        self.status = tk.StringVar(value="Loading incidents...")
        ttk.Label(toolbar, textvariable=self.status).pack(side="left", padx=12)

        panes = ttk.Panedwindow(root, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        left = ttk.Frame(panes)
        right = ttk.Frame(panes)
        panes.add(left, weight=1)
        panes.add(right, weight=3)

        ttk.Label(left, text="Breaches (newest first; unknown dates last)").pack(anchor="w")
        list_frame = ttk.Frame(left)
        list_frame.pack(fill="both", expand=True, pady=(4, 0))
        self.list = ttk.Treeview(list_frame, columns=("date", "victim"), show="headings",
                                 selectmode="browse")
        self.list.heading("date", text="Incident date")
        self.list.heading("victim", text="Victim / incident ID")
        self.list.column("date", width=105, minwidth=90, stretch=False)
        self.list.column("victim", width=300, minwidth=100)
        list_scroll = ttk.Scrollbar(list_frame, orient="vertical", command=self.list.yview)
        self.list.configure(yscrollcommand=list_scroll.set)
        self.list.pack(side="left", fill="both", expand=True)
        list_scroll.pack(side="right", fill="y")
        self.list.bind("<<TreeviewSelect>>", self.show_selected)

        heading = ttk.Frame(right)
        heading.pack(fill="x", padx=8)
        self.title = tk.StringVar(value="Select an incident")
        ttk.Label(heading, textvariable=self.title, font=("TkDefaultFont", 11, "bold"),
                  wraplength=850).pack(side="left", fill="x", expand=True)
        self.copy_button = ttk.Button(
            heading, text="Copy incident ID", command=self.copy_incident_id, state="disabled"
        )
        self.copy_button.pack(side="right")
        self.copy_status = tk.StringVar(value="")
        ttk.Label(heading, textvariable=self.copy_status).pack(side="right", padx=6)
        ttk.Label(
            right,
            text="Action-based mappings are associations, not proof of techniques used; "
                 "Unknown values are excluded.",
            wraplength=850,
        ).pack(anchor="w", padx=8, pady=(3, 5))

        detail_panes = ttk.Panedwindow(right, orient="vertical")
        detail_panes.pack(fill="both", expand=True, padx=8)
        techniques_frame = ttk.LabelFrame(detail_panes, text="Mapped techniques")
        record_frame = ttk.LabelFrame(detail_panes, text="Complete incident record (JSON)")
        detail_panes.add(techniques_frame, weight=1)
        detail_panes.add(record_frame, weight=2)

        self.techniques = ttk.Treeview(
            techniques_frame, columns=("evidence",), show="tree headings", selectmode="browse"
        )
        self.techniques.heading("#0", text="Technique / sub-technique")
        self.techniques.heading("evidence", text="Matched VERIS paths")
        self.techniques.column("#0", width=300, minwidth=180)
        self.techniques.column("evidence", width=400, minwidth=180)
        technique_scroll = ttk.Scrollbar(
            techniques_frame, orient="vertical", command=self.techniques.yview
        )
        self.techniques.configure(yscrollcommand=technique_scroll.set)
        self.techniques.pack(side="left", fill="both", expand=True)
        technique_scroll.pack(side="right", fill="y")

        self.record = tk.Text(record_frame, wrap="none", state="disabled", undo=False)
        record_y = ttk.Scrollbar(record_frame, orient="vertical", command=self.record.yview)
        record_x = ttk.Scrollbar(record_frame, orient="horizontal", command=self.record.xview)
        self.record.configure(yscrollcommand=record_y.set, xscrollcommand=record_x.set)
        record_y.pack(side="right", fill="y")
        record_x.pack(side="bottom", fill="x")
        self.record.pack(side="left", fill="both", expand=True)

        self.set_busy(True, "Loading incidents...")
        self.start_worker(self.load_data)
        self.root.after(100, self.process_queue)

    @staticmethod
    def empty_filters():
        return {"search": "", "date_from": None, "date_to": None,
                "techniques": set(), "minimum": 0}

    def set_busy(self, busy, status):
        self.busy = busy
        state = "disabled" if busy else "normal"
        self.filter_button.configure(state=state)
        self.clear_button.configure(state=state)
        self.status.set(status)

    def start_worker(self, operation):
        def run():
            try:
                self.queue.put(("success", operation()))
            except Exception as exc:
                self.queue.put(("error", exc))

        threading.Thread(target=run, daemon=True).start()

    def load_data(self):
        crosswalk = load_crosswalk(MAPPING)
        incidents = prepare_incidents(load_database(DATABASE))
        return "loaded", incidents, crosswalk

    def process_queue(self):
        try:
            while True:
                kind, value = self.queue.get_nowait()
                if kind == "error":
                    self.set_busy(False, "Operation failed.")
                    messagebox.showerror("VCDB Incident Explorer", str(value), parent=self.root)
                elif value[0] == "loaded":
                    _, self.incidents, self.crosswalk = value
                    self.display_results(self.incidents)
                elif value[0] == "filtered":
                    self.display_results(value[1])
        except queue.Empty:
            pass
        self.root.after(100, self.process_queue)

    def display_results(self, results):
        self.results = results
        self.list.delete(*self.list.get_children())
        self.clear_details()
        for index, incident in enumerate(results):
            self.list.insert("", "end", iid=str(index), values=(
                incident["date"] or "Unknown", incident["victim"] or incident["id"]
            ))
        self.set_busy(False, f"{len(results):,} of {len(self.incidents):,} breaches")
        if results:
            self.list.selection_set("0")
            self.list.focus("0")
            self.show_selected()

    def clear_details(self):
        self.title.set("Select an incident")
        self.copy_button.configure(state="disabled")
        self.copy_status.set("")
        self.techniques.delete(*self.techniques.get_children())
        self.record.configure(state="normal")
        self.record.delete("1.0", "end")
        self.record.configure(state="disabled")

    def show_selected(self, event=None):
        selected = self.list.selection()
        if not selected or self.crosswalk is None:
            return
        incident = self.results[int(selected[0])]
        self.copy_button.configure(state="normal" if incident["id"] else "disabled")
        self.copy_status.set("")
        self.title.set(
            f'{incident["victim"] or "Unknown victim"} | {incident["id"]} | '
            f'{incident["date"] or "date unknown"}'
        )
        self.techniques.delete(*self.techniques.get_children())
        matches = mapped_techniques(incident["record"], self.crosswalk)
        for parent, name, details, children in technique_groups(matches, self.crosswalk[0]):
            evidence = ", ".join(details["paths"]) if details else "(group only; not mapped)"
            node = self.techniques.insert(
                "", "end", text=f"{parent} {name}".strip(), values=(evidence,), open=True
            )
            for technique, child in children:
                self.techniques.insert(
                    node, "end", text=f'{technique} {child["name"]}'.strip(),
                    values=(", ".join(child["paths"]),)
                )
        self.record.configure(state="normal")
        self.record.delete("1.0", "end")
        self.record.insert("1.0", json.dumps(incident["record"], indent=2, ensure_ascii=True))
        self.record.configure(state="disabled")

    def copy_incident_id(self):
        selected = self.list.selection()
        if not selected:
            return
        incident_id = self.results[int(selected[0])]["id"]
        if not incident_id:
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(incident_id)
        except tk.TclError as exc:
            messagebox.showerror("Clipboard error", str(exc), parent=self.root)
            return
        self.copy_status.set("Copied")

    def open_filters(self):
        if self.crosswalk is None:
            return
        dialog = tk.Toplevel(self.root)
        dialog.title("Filter breaches")
        dialog.transient(self.root)
        dialog.resizable(False, False)
        frame = ttk.Frame(dialog, padding=12)
        frame.pack(fill="both", expand=True)
        current = self.filters
        fields = [
            ("Search (ID, victim or summary)", "search", current["search"]),
            ("Incident date from (YYYY or YYYY-MM-DD)", "date_from",
             current["date_from"].isoformat() if current["date_from"] else ""),
            ("Incident date to (YYYY or YYYY-MM-DD)", "date_to",
             current["date_to"].isoformat() if current["date_to"] else ""),
            ("Required exact technique IDs (comma-separated, all)", "techniques",
             ", ".join(sorted(current["techniques"]))),
            ("Minimum mapped IDs (including sub-techniques)", "minimum", str(current["minimum"])),
        ]
        variables = {}
        for row, (label, key, initial) in enumerate(fields):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=4)
            variables[key] = tk.StringVar(value=initial)
            ttk.Entry(frame, textvariable=variables[key], width=38).grid(
                row=row, column=1, sticky="ew", padx=(10, 0), pady=4
            )

        def apply():
            try:
                date_from = variables["date_from"].get().strip()
                date_to = variables["date_to"].get().strip()
                date_from = parse_date_bound(date_from) if date_from else None
                date_to = parse_date_bound(date_to, upper=True) if date_to else None
                if date_from and date_to and date_from > date_to:
                    raise ValueError("The start date must not be later than the end date.")
                minimum = int(variables["minimum"].get().strip() or "0")
                if minimum < 0:
                    raise ValueError("Minimum mapped techniques must be non-negative.")
                ids = {value.strip().upper() for value in variables["techniques"].get().split(",")
                       if value.strip()}
                invalid = sorted(value for value in ids if not TECHNIQUE_ID.fullmatch(value))
                if invalid:
                    raise ValueError("Invalid technique IDs: " + ", ".join(invalid))
                missing = sorted(ids.difference(self.crosswalk[0]))
                if missing:
                    raise ValueError("Technique IDs not in the crosswalk: " + ", ".join(missing))
            except ValueError as exc:
                messagebox.showerror("Invalid filters", str(exc), parent=dialog)
                return
            self.filters = {
                "search": variables["search"].get().strip().casefold(),
                "date_from": date_from, "date_to": date_to,
                "techniques": ids, "minimum": minimum,
            }
            dialog.destroy()
            self.apply_filters()

        buttons = ttk.Frame(frame)
        buttons.grid(row=len(fields), column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(buttons, text="Cancel", command=dialog.destroy).pack(side="right")
        ttk.Button(buttons, text="Apply", command=apply).pack(side="right", padx=(0, 6))
        dialog.bind("<Return>", lambda event: apply())
        dialog.grab_set()

    def clear_filters(self):
        self.filters = self.empty_filters()
        self.display_results(self.incidents)

    def apply_filters(self):
        filters = self.filters
        self.set_busy(True, "Filtering incidents...")
        self.start_worker(
            lambda: ("filtered", filter_incidents(self.incidents, self.crosswalk, filters))
        )


def main():
    root = tk.Tk()
    IncidentBrowser(root)
    root.mainloop()


if __name__ == "__main__":
    main()
