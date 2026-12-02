"""Extract CIS Level 1/2 rule lists from ComplianceAsCode datastreams to JSON.

usage: python -I cis_extract.py <dir-with-ds.xml> <out.json>
"""
import json
import os
import re
import sys
import defusedxml.ElementTree as ET

X = "{http://checklists.nist.gov/xccdf/1.2}"
SRC = sys.argv[1]
FILES = {
    "ubuntu-24.04": ("ssg-ubuntu2404-ds.xml", {
        "l1s": "cis_level1_server", "l2s": "cis_level2_server",
        "l1w": "cis_level1_workstation", "l2w": "cis_level2_workstation"}),
    "rhel-9": ("ssg-rhel9-ds.xml", {
        "l1s": "cis_server_l1", "l2s": "cis", "l1w": "cis_workstation_l1", "l2w": "cis_workstation_l2"}),
    "rhel-8": ("ssg-rhel8-ds.xml", {
        "l1s": "cis_server_l1", "l2s": "cis", "l1w": "cis_workstation_l1", "l2w": "cis_workstation_l2"}),
    # Rocky's own package (not in the upstream release); optional.
    "rocky-9": ("ssg-rl9-ds.xml", {
        "l1s": "cis_server_l1", "l2s": "cis", "l1w": "cis_workstation_l1", "l2w": "cis_workstation_l2"}),
}
PFX = "xccdf_org.ssgproject.content_profile_"


def text(el):
    if el is None:
        return ""
    s = "".join(el.itertext())
    return re.sub(r"\s+", " ", s).strip()


def first_sentence(s, limit=260):
    s = s.strip()
    m = re.match(r"(.+?[.!?])(\s|$)", s)
    out = m.group(1) if m else s
    if len(out) > limit:
        out = out[:limit].rsplit(" ", 1)[0] + "..."
    return out


out = {}
for distro, (fname, profs) in FILES.items():
    if distro == "rocky-9" and not os.path.exists(f"{SRC}/{fname}"):
        print("rocky-9: no ssg-rl9-ds.xml, the PDF uses the RHEL 9 list for Rocky")
        continue
    root = ET.parse(f"{SRC}/{fname}").getroot()
    sel = {}
    titles = {}
    for p in root.iter(X + "Profile"):
        pid = p.get("id").replace(PFX, "")
        for k, v in profs.items():
            if pid == v:
                sel[k] = {s.get("idref") for s in p.iter(X + "select") if s.get("selected") == "true"}
                titles[k] = text(p.find(X + "title"))
    rules = {}
    for r in root.iter(X + "Rule"):
        rid = r.get("id")
        if not any(rid in s for s in sel.values()):
            continue
        secs = []
        for ref in r.findall(X + "reference"):
            if "cisecurity.org/benchmark" in (ref.get("href") or ""):
                secs += [x.strip() for x in (ref.text or "").split(",") if re.fullmatch(r"\d+(\.\d+)*", x.strip())]
        rules[rid] = {
            "id": rid,
            "title": text(r.find(X + "title")),
            "why": first_sentence(text(r.find(X + "rationale"))),
            "severity": r.get("severity"),
            "sections": sorted(set(secs), key=lambda v: [int(x) if x.isdigit() else 0 for x in v.split(".")]),
            "l1s": rid in sel["l1s"], "l2s": rid in sel["l2s"],
            "l1w": rid in sel["l1w"], "l2w": rid in sel["l2w"],
        }
    out[distro] = {"profiles": titles, "rules": list(rules.values())}
    print(distro, {k: len(v) for k, v in sel.items()}, "rules", len(rules),
          "no section", sum(1 for r in rules.values() if not r["sections"]))

json.dump(out, open(sys.argv[2], "w", encoding="utf-8"), indent=1)
