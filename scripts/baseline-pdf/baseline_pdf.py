"""Render catalog/baseline.yaml + catalog.yaml as a review PDF.

usage: python baseline_pdf.py <repo> <out.pdf> <cis_rules.json from cis_extract.py>
Run it through scripts/baseline-pdf.sh (make baseline-pdf).

Status logic mirrors internal/baseline.view(): image exception, then image
addition, then the item's enforcement; cis items at effective level 2 are
not enforced; role standing exceptions add a "relaxed" note.
"""
import collections
import re
import sys
from datetime import date
from xml.sax.saxutils import escape

import yaml
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (CondPageBreak, KeepTogether, PageBreak, Paragraph,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

repo, out = sys.argv[1], sys.argv[2]
import json
CIS = json.load(open(sys.argv[3], encoding="utf-8"))  # from cis_extract.py
CIS_SRC = {"ubuntu-24.04": "ubuntu-24.04", "rocky-9": "rocky-9" if "rocky-9" in CIS else "rhel-9",
           "rhel-8": "rhel-8", "rhel-9": "rhel-9"}
CIS_SECTIONS = {"1": "Initial setup", "2": "Services", "3": "Network", "4": "Host-based firewall",
                "5": "Access control", "6": "Logging and auditing", "7": "System maintenance"}
RULE_TO_CONTROL = {}
B = yaml.safe_load(open(f"{repo}/catalog/baseline.yaml", encoding="utf-8"))
C = yaml.safe_load(open(f"{repo}/catalog/catalog.yaml", encoding="utf-8"))
DISTROS = C["distros"]
ROLES = C["roles"]

# ---------- status logic (mirror of internal/baseline) ----------
def pick(m, d):
    if not m:
        return ""
    for k in (d["id"], d["family"], "all"):
        if k in m:
            return m[k]
    return ""

def applies(lst, d):
    return not lst or d["id"] in lst

def view(it, d, r):
    lvl = it["level"]
    if r["oscapBase"] == "workstation" and it.get("workstationLevel"):
        lvl = it["workstationLevel"]
    rules = set(it.get("ruleIds") or [])
    hits = lambda rs: bool(rules & set(rs or []))
    status, reg = None, None
    for e in C.get("imageExceptions", []):
        if applies(e.get("distros"), d) and hits(e["ruleIds"]):
            status, reg = "exception", ("exception", e)
    if not status:
        for a in C.get("imageAdditions", []):
            if applies(a.get("distros"), d) and hits(a["ruleIds"]):
                status, reg = "added", ("addition", a)
    if not status:
        enf = it["enforcement"]
        status = {"cis": "enforced" if lvl == 1 else "not-enforced",
                  "platform": "platform", "planned": "planned"}.get(enf, "not-enforced")
    relaxed = [e for e in r.get("standingExceptions") or [] if hits(e["ruleIds"])]
    return {"status": status, "level": lvl, "reg": reg, "relaxed": relaxed}

def in_scope(it, d, r):
    return applies(it.get("distros"), d) and (not it.get("roles") or r["id"] in it["roles"])

# ---------- styles ----------
INK = colors.HexColor("#1f2933")
MUTED = colors.HexColor("#5f6b7a")
LINE = colors.HexColor("#d5dae1")
ACCENT = colors.HexColor("#1d4e89")
STATUS = {
    "enforced": ("CIS L1", colors.HexColor("#e3f1e5"), colors.HexColor("#1e6b34")),
    "added": ("Addition", colors.HexColor("#e2ecf8"), colors.HexColor("#1d4e89")),
    "platform": ("Platform", colors.HexColor("#ece8f8"), colors.HexColor("#4b3a8f")),
    "exception": ("Exception", colors.HexColor("#fbe4e2"), colors.HexColor("#9b2c22")),
    "planned": ("Planned", colors.HexColor("#fbf0d9"), colors.HexColor("#8a5a00")),
    "not-enforced": ("Not enforced", colors.HexColor("#eeeff1"), colors.HexColor("#4a5462")),
    "n/a": ("n/a", colors.white, colors.HexColor("#9aa3ae")),
}
LEVEL = {0: "Forge control", 1: "CIS Level 1", 2: "CIS Level 2"}

ss = getSampleStyleSheet()
base = ParagraphStyle("b", parent=ss["Normal"], fontName="Helvetica", fontSize=9, leading=12.2, textColor=INK)
small = ParagraphStyle("s", parent=base, fontSize=7.6, leading=9.8, textColor=MUTED)
cell = ParagraphStyle("c", parent=base, fontSize=8.2, leading=10.4)
cellb = ParagraphStyle("cb", parent=cell, fontName="Helvetica-Bold")
h1 = ParagraphStyle("h1", parent=base, fontName="Helvetica-Bold", fontSize=20, leading=24, spaceAfter=6, textColor=INK)
h2 = ParagraphStyle("h2", parent=base, fontName="Helvetica-Bold", fontSize=14, leading=18, spaceBefore=4, spaceAfter=4, textColor=ACCENT)
h3 = ParagraphStyle("h3", parent=base, fontName="Helvetica-Bold", fontSize=10.5, leading=13, spaceBefore=2, spaceAfter=2)
lbl = ParagraphStyle("l", parent=base, fontName="Helvetica-Bold", fontSize=8, leading=10.4, textColor=MUTED)
code = ParagraphStyle("code", parent=base, fontName="Courier", fontSize=7.8, leading=9.6, backColor=colors.HexColor("#f4f5f7"),
                      borderPadding=(3, 4, 3, 4), textColor=INK)

def md(t):
    """Escape and turn `code` spans into Courier."""
    t = escape(str(t).strip())
    return re.sub(r"`([^`]+)`", r'<font name="Courier">\1</font>', t)

def P(t, st=base):
    return Paragraph(t, st)

def badge(status):
    label, bg, fg = STATUS[status]
    t = Table([[Paragraph(f'<font color="{fg.hexval()}"><b>{label}</b></font>',
                          ParagraphStyle("bd", parent=cell, fontSize=7.4, leading=9, alignment=1))]],
              colWidths=[21 * mm], rowHeights=[5.2 * mm])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), bg), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                           ("LEFTPADDING", (0, 0), (-1, -1), 1), ("RIGHTPADDING", (0, 0), (-1, -1), 1),
                           ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
    return t

def grid(rows, widths, header=True, zebra=False):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    st = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
          ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
          ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        st += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7")), ("LINEBELOW", (0, 0), (-1, 0), 0.8, ACCENT)]
    t.setStyle(TableStyle(st))
    return t

W = A4[0] - 36 * mm
short = {"ubuntu-24.04": "Ubuntu 24.04", "rocky-9": "Rocky 9", "rhel-8": "RHEL 8", "rhel-9": "RHEL 9"}
sname = lambda d: short.get(d["id"], d["name"])

def grouped(m):
    """Group distros that share the same how/check text."""
    out = {}
    for d in DISTROS:
        t = pick(m, d)
        if t:
            out.setdefault(t, []).append(sname(d))
    allnames = [sname(d) for d in DISTROS]
    return [("" if v == allnames else ", ".join(v), k) for k, v in out.items()]

story = []
today = date.today().strftime("%d %B %Y").lstrip("0")
items = [(s, it) for s in B["sections"] for it in s["items"]]

# ---------- cover ----------
story += [Spacer(1, 30 * mm), P("SecOps VM Forge", ParagraphStyle("k", parent=base, fontSize=11, textColor=ACCENT)),
          P("Hardening baseline: CIS Level 1, Level 2 and Forge controls", h1),
          P(f"Checklist with explanations, per distro and role. For review. {today}. Catalog version {C['version']}.", base),
          Spacer(1, 8 * mm)]
story.append(P(
    "Every Forge image is hardened against the CIS Benchmark for its distro and scanned with OpenSCAP "
    "before it is offered, and every VM is scanned again before handover and weekly after that. This document "
    "has two halves. <b>Parts 1 to 3</b> explain the controls worth understanding: what each one does, why it "
    "matters, how Forge applies it on each distro, and a command to check it on a VM. <b>Part 4</b> is the "
    "complete CIS Level 1 and Level 2 checklist for each distro: every check in the benchmark, numbered by CIS "
    "section, with its level and whether Forge applies it. Both come from the files the build uses "
    "(<font name='Courier'>catalog/baseline.yaml</font>, the registers in "
    "<font name='Courier'>catalog/catalog.yaml</font>, and the pinned ComplianceAsCode 0.1.82 content), so the "
    "status shown is what the images enforce.", base))
story.append(Spacer(1, 6 * mm))
story.append(P("How to read the status", h3))
legend = [[P("<b>Status</b>", cell), P("<b>Meaning</b>", cell)]]
for k, txt in [
    ("enforced", "In the CIS Level 1 profile: applied by the ComplianceAsCode remediation at image build and checked by every scan."),
    ("added", "A CIS Level 2 control Forge applies on top of Level 1, from the reviewed additions register (ADD-IMG-xxx)."),
    ("platform", "Done by a Forge image role rather than the CIS profile (for example the tmpfs /tmp, auditd tamper rules, the EDR sensor)."),
    ("exception", "A Level 1 rule Forge deliberately does not apply, with a reason, approver and review date (EXC-IMG-xxx)."),
    ("planned", "Agreed but not built yet."),
    ("not-enforced", "A CIS Level 2 control (for that role) that Forge does not apply today. Listed so the gap is visible."),
]:
    legend.append([badge(k), P(txt, cell)])
story.append(grid(legend, [26 * mm, W - 26 * mm]))
story.append(Spacer(1, 4 * mm))
story.append(P(
    "<b>CIS Level 1</b>: settings that make a system clearly safer with little impact on how it is used. "
    "<b>CIS Level 2</b>: stricter defence-in-depth settings that can get in the way; Forge takes a reviewed "
    "selection instead of the whole set. <b>Forge control</b>: not in CIS, added by Forge. "
    "Some roles relax specific rules (role standing exceptions, EXC-DEV/WKS-xxx); the scan allows those rules "
    "to fail on that role only.", base))
story.append(PageBreak())

# ---------- distros, roles, summary ----------
story.append(P("1. What is covered", h2))
rows = [[P(f"<b>{x}</b>", cell) for x in ("Distro", "Family / MAC", "CIS profile (server / workstation)", "Values set")]]
for d in DISTROS:
    prof = d["oscapProfiles"]
    p = lambda k: prof.get(k, "").replace("xccdf_org.ssgproject.content_profile_", "")
    vals = "<br/>".join(f"{escape(k)} = {escape(str(v))}" for k, v in (d.get("oscapValues") or {}).items()) or "-"
    rows.append([P(f"<b>{escape(d['name'])}</b>", cell),
                 P(f"{d['family']} / {'SELinux' if d['mac'] == 'selinux' else 'AppArmor'}", cell),
                 P(f'<font name="Courier" size="7.5">{p("server")}<br/>{p("workstation")}</font>', cell),
                 P(f'<font name="Courier" size="7.5">{vals}</font>', cell)])
story.append(grid(rows, [34 * mm, 30 * mm, 60 * mm, W - 124 * mm]))
story.append(Spacer(1, 5 * mm))
rows = [[P(f"<b>{x}</b>", cell) for x in ("Role", "Scanned against", "Rules relaxed on this role")]]
for r in ROLES:
    ex = "<br/>".join(f"<b>{escape(e['id'])}</b> {escape(e['description'])}" for e in r.get("standingExceptions") or []) or "None"
    rows.append([P(f"<b>{escape(r['name'])}</b>", cell), P(f"CIS {r['oscapBase']} profile", cell), P(ex, cell)])
story.append(grid(rows, [30 * mm, 32 * mm, W - 62 * mm]))
story.append(Spacer(1, 5 * mm))
story.append(P("Controls per distro and role", h3))
keys = ["enforced", "added", "platform", "exception", "planned", "not-enforced"]
rows = [[P("<b>Distro / role</b>", cell), P("<b>Total</b>", cell)] + [P(f"<b>{STATUS[k][0]}</b>", cell) for k in keys]]
for d in DISTROS:
    for r in ROLES:
        cnt = dict.fromkeys(keys, 0)
        tot = 0
        for _, it in items:
            if in_scope(it, d, r):
                cnt[view(it, d, r)["status"]] += 1
                tot += 1
        rows.append([P(f"{sname(d)} · {r['name']}", cell), P(str(tot), cell)] + [P(str(cnt[k]), cell) for k in keys])
story.append(grid(rows, [44 * mm, 14 * mm] + [(W - 58 * mm) / 6] * 6))
story.append(P("These are the explained controls of Part 3. Part 4 lists every CIS check (about 300 to 500 per distro).", small))
story.append(PageBreak())

# ---------- registers ----------
story.append(P("2. Registers: what Forge adds and what it leaves out", h2))
story.append(P("Level 2 additions (applied on top of CIS Level 1)", h3))
rows = [[P(f"<b>{x}</b>", cell) for x in ("ID", "What", "Threat it counters", "Distros", "Approver / review")]]
for a in C.get("imageAdditions", []):
    rows.append([P(f"<b>{a['id']}</b>", cell), P(md(a["description"]), cell), P(md(a["threat"]), cell),
                 P(", ".join(short.get(x, x) for x in a.get("distros") or []) or "All", cell),
                 P(f"{escape(a['approvedBy'])}<br/>{a['reviewBy']}", cell)])
story.append(grid(rows, [20 * mm, 42 * mm, W - 124 * mm, 24 * mm, 38 * mm]))
story.append(Spacer(1, 5 * mm))
story.append(P("Image exceptions (Level 1 rules not applied on any role)", h3))
rows = [[P(f"<b>{x}</b>", cell) for x in ("ID", "What", "Justification", "Approver / review")]]
for e in C.get("imageExceptions", []):
    rows.append([P(f"<b>{e['id']}</b>", cell), P(md(e["description"]), cell), P(md(e["justification"]), cell),
                 P(f"{escape(e['approvedBy'])}<br/>{e['reviewBy']}", cell)])
story.append(grid(rows, [20 * mm, 42 * mm, W - 100 * mm, 38 * mm]))
story.append(PageBreak())

# ---------- controls ----------
story.append(P("3. The checklist", h2))
story.append(P("Each control shows its status per distro for the <b>server</b> role, then any difference on the "
               "developer or workstation role. Where the distros do the same thing, they share one line.", base))
story.append(Spacer(1, 3 * mm))
server = next(r for r in ROLES if r["id"] == "server")
n = 0
for s in B["sections"]:
    story.append(CondPageBreak(60 * mm))
    story.append(P(escape(s["title"]), ParagraphStyle("sec", parent=h2, fontSize=12.5, spaceBefore=8)))
    if s.get("summary"):
        story.append(P(md(s["summary"]), ParagraphStyle("ss", parent=base, textColor=MUTED, spaceAfter=4)))
    for it in s["items"]:
        n += 1
        for rid in it.get("ruleIds") or []:
            RULE_TO_CONTROL.setdefault(rid, n)
        block = []
        lvl = LEVEL[it["level"]]
        if it.get("workstationLevel") and it["workstationLevel"] != it["level"]:
            lvl += f" (workstation: {LEVEL[it['workstationLevel']]})"
        block.append(P(f'<font color="{ACCENT.hexval()}">{n}.</font> <b>{escape(it["title"])}</b>'
                       f'  <font size="7.6" color="{MUTED.hexval()}">{lvl} · {it["id"]}</font>', h3))
        # status grid, server role
        hdr = [P(f"<b>{sname(d)}</b>", ParagraphStyle("hc", parent=small, alignment=1)) for d in DISTROS]
        cells, regs = [], {}
        for d in DISTROS:
            if not in_scope(it, d, server):
                cells.append(badge("n/a"))
                continue
            v = view(it, d, server)
            cells.append(badge(v["status"]))
            if v["reg"]:
                regs.setdefault(v["reg"][1]["id"], (v["reg"], []))[1].append(sname(d))
        g = Table([hdr, cells], colWidths=[24 * mm] * len(DISTROS), hAlign="LEFT")
        g.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 1), ("RIGHTPADDING", (0, 0), (-1, -1), 1),
                               ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
        block.append(g)
        # role differences
        notes = []
        for r in ROLES:
            if r["id"] == "server":
                continue
            diff = []
            for d in DISTROS:
                if not in_scope(it, d, r):
                    continue
                a, b = view(it, d, server), view(it, d, r)
                if a["status"] != b["status"] or b["relaxed"]:
                    diff.append((sname(d), b))
            if diff:
                st = {STATUS[b["status"]][0] for _, b in diff}
                rel = {e["id"]: e for _, b in diff for e in b["relaxed"]}
                txt = f"<b>{escape(r['name'])}:</b> "
                if rel:
                    txt += "; ".join(f"relaxed by {e['id']} ({escape(e['description'])}); the scan allows this rule to fail there" for e in rel.values())
                else:
                    txt += f"{', '.join(sorted(st))} on {', '.join(x for x, _ in diff)}"
                notes.append(txt)
        rows = [[P("What it is", lbl), P(md(it["what"]), base)], [P("Why it matters", lbl), P(md(it["why"]), base)]]
        for who, txt in grouped(it.get("how")):
            rows.append([P(f"How ({who})" if who else "How", lbl), P(md(txt), base)])
        if it.get("by"):
            rows.append([P("Applied by", lbl), P(md(it["by"]), base)])
        for who, txt in grouped(it.get("check")):
            rows.append([P(f"Check ({who})" if who else "Check", lbl), P(escape(str(txt).strip()).replace("\n", "<br/>"), code)])
        for rid, ((kind, e), ds) in regs.items():
            reason = e.get("justification") or e.get("threat") or ""
            rows.append([P("Register", lbl), P(f"<b>{rid}</b> ({kind}{'' if len(ds) == len(DISTROS) else ', ' + ', '.join(ds)}): {md(e['description'])}. "
                                               f"{md(reason)} <font color='{MUTED.hexval()}'>Approved by {escape(e['approvedBy'])}, "
                                               f"review by {e['reviewBy']}.</font>", base)])
        for nt in notes:
            rows.append([P("Other roles", lbl), P(nt, base)])
        if it.get("ruleIds"):
            rows.append([P("OpenSCAP rules", lbl),
                         P(", ".join(r.replace("xccdf_org.ssgproject.content_rule_", "") for r in it["ruleIds"]), small)])
        t = Table(rows, colWidths=[28 * mm, W - 28 * mm])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 2),
                               ("RIGHTPADDING", (0, 0), (-1, -1), 2), ("TOPPADDING", (0, 0), (-1, -1), 2),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        block.append(Spacer(1, 1.5 * mm))
        block.append(t)
        block.append(Spacer(1, 2 * mm))
        line = Table([[""]], colWidths=[W], rowHeights=[1])
        line.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE)]))
        block.append(line)
        block.append(Spacer(1, 2 * mm))
        story.append(KeepTogether(block))

# ---------- full CIS checklists ----------
def secnum(v):
    return [int(x) for x in v.split(".")]

def lvl_text(r):
    s = "L1" if r["l1s"] else ("L2" if r["l2s"] else "-")
    w = "L1" if r["l1w"] else ("L2" if r["l2w"] else "-")
    return s if s == w else f"S {s}<br/>W {w}"

FS = {
    "applied": ("Applied", "#1e6b34"), "added": ("Added", "#1d4e89"), "exception": ("Exception", "#9b2c22"),
    "notapplied": ("Not applied", "#4a5462"), "wsonly": ("Workstation only", "#4b3a8f"),
}

def forge_status(r, d):
    rid = r["id"]
    for e in C.get("imageExceptions", []):
        if applies(e.get("distros"), d) and rid in e["ruleIds"]:
            return "exception", e["id"]
    add = next((a["id"] for a in C.get("imageAdditions", [])
                if applies(a.get("distros"), d) and rid in a["ruleIds"]), "")
    if r["l1s"]:
        # Already Level 1 on this distro: the addition changes nothing here.
        return "applied", (f"(also {add}; already Level 1 here)" if add else "")
    if add:
        return "added", add
    if r["l1w"] and not r["l2s"]:
        return "wsonly", ""
    return "notapplied", ""

colw = [17 * mm, W - 17 * mm - 15 * mm - 34 * mm, 15 * mm, 34 * mm]
rowst = ParagraphStyle("rw", parent=cell, fontSize=7.8, leading=9.6)
whyst = ParagraphStyle("wy", parent=small, fontSize=7, leading=8.6)
story.append(PageBreak())
story.append(P("4. Full CIS Level 1 and Level 2 checklists, per distro", h2))
story.append(P(
    "Every check in the CIS profiles Forge uses, one list per distro, in CIS section order. The check names and "
    "the one-line reasons come from the ComplianceAsCode content (version 0.1.82, the same content the image "
    "build pins by checksum); the CIS section numbers are the benchmark's. One CIS recommendation can need "
    "several checks, so a section number can appear on more than one line.", base))
story.append(Spacer(1, 2 * mm))
leg = [[P("<b>Column</b>", cell), P("<b>Meaning</b>", cell)],
       [P("CIS §", cell), P("The benchmark recommendation number.", cell)],
       [P("Level", cell), P("CIS level: L1 or L2. When the server and workstation profiles differ it shows both "
                            "(S = server, used by the server and developer roles; W = workstation).", cell)],
       [P("Forge", cell), P("<b>Applied</b>: in CIS Level 1, applied at build and checked by every scan. "
                            "<b>Added</b>: Level 2, applied by Forge from the additions register. "
                            "<b>Exception</b>: Level 1, deliberately not applied (see Part 2). "
                            "<b>Not applied</b>: Level 2, not applied today. "
                            "<b>Workstation only</b>: in the workstation profile only. "
                            "A role note means the check is relaxed on that role, and "
                            "<i>see control N</i> points to the explanation in Part 3.", cell)]]
story.append(grid(leg, [22 * mm, W - 22 * mm]))
story.append(Spacer(1, 2 * mm))
if CIS_SRC["rocky-9"] == "rocky-9":
    story.append(P("Rocky Linux 9's list comes from Rocky's own packaged content (ssg-rl9-ds.xml, the file its images "
                   "scan with), the same ComplianceAsCode version.", small))
else:
    story.append(P("Rocky Linux 9 images use Rocky's own packaged content, which is built from the same ComplianceAsCode "
                   "RHEL 9 rules; its list here is the RHEL 9 list (set RL9_DS to use Rocky's file).", small))

for d in DISTROS:
    src = CIS[CIS_SRC[d["id"]]]
    rules = src["rules"]
    story.append(PageBreak())
    story.append(P(f"4.{DISTROS.index(d) + 1} {escape(d['name'])}", h2))
    prof = src["profiles"]
    cnt = collections.Counter(forge_status(r, d)[0] for r in rules)
    l1 = sum(r["l1s"] for r in rules)
    l2only = sum(r["l2s"] and not r["l1s"] for r in rules)
    relaxed_n = sum(1 for r in rules for ro in ROLES for e in ro.get("standingExceptions") or [] if r["id"] in e["ruleIds"])
    story.append(P(
        f"Profiles: {escape(prof['l1s'])}; {escape(prof['l2s'])} (and the workstation equivalents). "
        f"<b>{len(rules)}</b> checks in total: <b>{l1}</b> Level 1 (server) and <b>{l2only}</b> Level 2 only. "
        f"Forge applies <b>{cnt['applied']}</b> Level 1 checks, adds <b>{cnt['added']}</b> Level 2 checks "
        f"(plus <b>{sum(1 for a in C.get('imageAdditions', []) if applies(a.get('distros'), d) for x in a['ruleIds'] if x not in {r['id'] for r in rules})}</b> "
        f"that are outside the CIS profiles, listed at the end), makes "
        f"<b>{cnt['exception']}</b> exceptions, and leaves <b>{cnt['notapplied']}</b> Level 2 checks unapplied"
        + (f"; <b>{cnt['wsonly']}</b> are workstation only" if cnt["wsonly"] else "")
        + f". {relaxed_n} checks are relaxed on a specific role.", base))
    story.append(Spacer(1, 2 * mm))
    def key(r):
        return secnum(r["sections"][0]) if r["sections"] else [99]
    groups = collections.OrderedDict()
    for r in sorted(rules, key=key):
        top = r["sections"][0].split(".")[0] if r["sections"] else "other"
        groups.setdefault(top, []).append(r)
    for top, rs in groups.items():
        title = CIS_SECTIONS.get(top, "Supporting checks (no CIS number)")
        story.append(CondPageBreak(30 * mm))
        story.append(P(f"{top + ' ' if top != 'other' else ''}{title}",
                       ParagraphStyle("t", parent=h3, fontSize=11, textColor=ACCENT, spaceBefore=6)))
        rows = [[P("<b>CIS §</b>", rowst), P("<b>Check</b> and why it matters", rowst), P("<b>Level</b>", rowst),
                 P("<b>Forge</b>", rowst)]]
        for r in rs:
            st, reg = forge_status(r, d)
            label, col = FS[st]
            ftxt = f'<font color="{col}"><b>{label}</b></font>' + (f" {reg}" if reg else "")
            for ro in ROLES:
                for e in ro.get("standingExceptions") or []:
                    if r["id"] in e["ruleIds"]:
                        ftxt += f'<br/><font size="6.8">Relaxed on {escape(ro["name"])} ({e["id"]})</font>'
            if r["id"] in RULE_TO_CONTROL:
                ftxt += f'<br/><font size="6.8" color="{MUTED.hexval()}"><i>see control {RULE_TO_CONTROL[r["id"]]}</i></font>'
            why = f'<br/><font size="7" color="{MUTED.hexval()}">{escape(r["why"])}</font>' if r["why"] else ""
            rows.append([P("<br/>".join(r["sections"]) or "-", rowst),
                         P(escape(r["title"]) + why, rowst), P(lvl_text(r), rowst), P(ftxt, rowst)])
        t = Table(rows, colWidths=colw, repeatRows=1)
        st = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.3, LINE),
              ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
              ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
              ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7")), ("LINEBELOW", (0, 0), (-1, 0), 0.8, ACCENT)]
        for i, r in enumerate(rs, start=1):
            if forge_status(r, d)[0] == "notapplied":
                st.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f7f8f9")))
        t.setStyle(TableStyle(st))
        story.append(t)
    have = {r["id"] for r in rules}
    extra = [(a, rid) for a in C.get("imageAdditions", []) if applies(a.get("distros"), d)
             for rid in a["ruleIds"] if rid not in have]
    if extra:
        story.append(CondPageBreak(30 * mm))
        story.append(P("Forge additions that are not in this distro's CIS profiles",
                       ParagraphStyle("t2", parent=h3, fontSize=11, textColor=ACCENT, spaceBefore=6)))
        story.append(P("Forge applies these on top of the benchmark; the CIS profiles for this distro do not include "
                       "them at either level, so they have no CIS number here.", small))
        rows = [[P("<b>Register</b>", rowst), P("<b>Check</b>", rowst), P("<b>Forge</b>", rowst)]]
        for a, rid in extra:
            rows.append([P(a["id"], rowst),
                         P(f'<font name="Courier" size="7.2">{rid.replace("xccdf_org.ssgproject.content_rule_", "")}</font>'
                           f'<br/><font size="7" color="{MUTED.hexval()}">{md(a["description"])}</font>', rowst),
                         P(f'<font color="#1d4e89"><b>Added</b></font>'
                           + (f'<br/><font size="6.8" color="{MUTED.hexval()}"><i>see control {RULE_TO_CONTROL[rid]}</i></font>'
                              if rid in RULE_TO_CONTROL else ""), rowst)])
        t = Table(rows, colWidths=[24 * mm, W - 24 * mm - 34 * mm, 34 * mm], repeatRows=1)
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.3, LINE),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2f7")),
                               ("LINEBELOW", (0, 0), (-1, 0), 0.8, ACCENT),
                               ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        story.append(t)

story.append(Spacer(1, 6 * mm))
story.append(P("Explanations are written by the Forge team. The licensed CIS Benchmark documents remain the reference "
               "for exact wording, numbering and levels. A VM's own scan report is the authority on what passes on that VM. "
               "ComplianceAsCode scores may differ slightly from CIS-CAT.", small))

def footer(c, doc):
    c.saveState()
    c.setFont("Helvetica", 7.5)
    c.setFillColor(MUTED)
    c.drawString(18 * mm, 10 * mm, "SecOps VM Forge · Hardening baseline · for review")
    c.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    c.restoreState()

doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                        bottomMargin=18 * mm, title="Forge hardening baseline: CIS L1, L2 and Forge controls",
                        author="SecOps VM Forge")
doc.build(story, onFirstPage=footer, onLaterPages=footer)
print("controls:", n)
