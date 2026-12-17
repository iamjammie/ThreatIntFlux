"""TEST FIXTURE factory: synthetic source payloads. Not real threat intelligence."""
from datetime import date, timedelta
from pathlib import Path

HERE = Path(__file__).parent
TODAY = date(2026, 12, 17)


def kev_payload(extra_days=None, count=12):
    vulns = []
    for i in range(count):
        added = TODAY - timedelta(days=(extra_days or {}).get(i, i * 9))
        vulns.append({
            "cveID": f"CVE-2099-{1111 + i}", "vendorProject": ["Fortinet", "Microsoft", "Ivanti"][i % 3],
            "product": ["FortiOS", "Windows", "Connect Secure"][i % 3],
            "vulnerabilityName": f"Fixture vulnerability {i} <b>bold</b>", "dateAdded": added.isoformat(),
            "shortDescription": "TEST FIXTURE description. <script>alert(1)</script>",
            "requiredAction": "Apply updates per vendor instructions.", "dueDate": (added + timedelta(days=21)).isoformat(),
            "knownRansomwareCampaignUse": "Known" if i % 4 == 0 else "Unknown",
            "notes": "https://vendor.example/advisory ; javascript:alert(1) ; https://nvd.nist.gov/vuln/detail/CVE-2099-1111",
            "cwes": ["CWE-78", "<bad>"],
        })
    vulns.append({"cveID": "not-a-cve", "vendorProject": "X"})
    return {"title": "TEST FIXTURE KEV", "catalogVersion": "2099.01.01", "dateReleased": "2026-12-16T20:00:00.000Z",
            "count": len(vulns), "vulnerabilities": vulns}


def attack_bundle():
    def ref(eid, kind):
        return [{"source_name": "mitre-attack", "external_id": eid, "url": f"https://attack.mitre.org/{kind}/{eid}"}]
    objs = [
        {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": "99.0"},
        {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1", "tactic_refs": ["x-mitre-tactic--ia", "x-mitre-tactic--ex"]},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--ia", "name": "Initial Access", "x_mitre_shortname": "initial-access", "external_references": ref("TA0001", "tactics")},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--ex", "name": "Execution", "x_mitre_shortname": "execution", "external_references": ref("TA0002", "tactics")},
        {"type": "attack-pattern", "id": "attack-pattern--1", "name": "Exploit Public-Facing Application", "external_references": ref("T1190", "techniques"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]},
        {"type": "attack-pattern", "id": "attack-pattern--2", "name": "Phishing", "external_references": ref("T1566", "techniques"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]},
        {"type": "attack-pattern", "id": "attack-pattern--3", "name": "Spearphishing Attachment", "x_mitre_is_subtechnique": True,
         "external_references": ref("T1566.001", "techniques"), "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]},
        {"type": "attack-pattern", "id": "attack-pattern--old", "name": "Deprecated thing", "x_mitre_deprecated": True,
         "external_references": ref("T1000", "techniques"), "kill_chain_phases": []},
        {"type": "intrusion-set", "id": "intrusion-set--1", "name": "APT29", "aliases": ["APT29", "Cozy Bear", "The Dukes"],
         "description": "[APT29](https://attack.mitre.org/groups/G0016) is a fixture group. (Citation: Fixture 2099) More text.",
         "modified": "2026-10-01T00:00:00.000Z", "external_references": ref("G0016", "groups")},
        {"type": "intrusion-set", "id": "intrusion-set--2", "name": "Gold", "aliases": ["Gold"], "description": "Fixture group with a generic name.",
         "external_references": ref("G9999", "groups")},
        {"type": "malware", "id": "malware--1", "name": "FixtureRAT", "external_references": ref("S9999", "software")},
        {"type": "course-of-action", "id": "course-of-action--1", "name": "Update Software", "external_references": ref("M1051", "mitigations")},
        {"type": "campaign", "id": "campaign--1", "name": "Fixture Campaign", "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-11-01T00:00:00Z",
         "description": "TEST FIXTURE campaign.", "external_references": ref("C9999", "campaigns")},
        {"type": "relationship", "id": "r1", "relationship_type": "uses", "source_ref": "intrusion-set--1", "target_ref": "attack-pattern--1"},
        {"type": "relationship", "id": "r2", "relationship_type": "uses", "source_ref": "intrusion-set--1", "target_ref": "attack-pattern--3"},
        {"type": "relationship", "id": "r3", "relationship_type": "uses", "source_ref": "intrusion-set--1", "target_ref": "malware--1"},
        {"type": "relationship", "id": "r4", "relationship_type": "attributed-to", "source_ref": "campaign--1", "target_ref": "intrusion-set--1"},
        {"type": "relationship", "id": "r5", "relationship_type": "mitigates", "source_ref": "course-of-action--1", "target_ref": "attack-pattern--1"},
        {"type": "relationship", "id": "r6", "relationship_type": "uses", "source_ref": "intrusion-set--1", "target_ref": "attack-pattern--old"},
    ]
    return {"type": "bundle", "id": "bundle--fixture", "objects": objs}


def threatfox_payload():
    return {"query_status": "ok", "data": [
        {"id": "101", "ioc": "evil-fixture.example", "ioc_type": "domain", "threat_type": "botnet_cc", "malware_printable": "FixtureBot",
         "confidence_level": 75, "first_seen": "2026-12-16 10:00:00 UTC", "last_seen": None, "tags": ["fixture", "<x>"]},
        {"id": "102", "ioc": "http://evil-fixture.example/payload.bin", "ioc_type": "url", "threat_type": "payload_delivery",
         "malware_printable": "FixtureBot", "confidence_level": 50, "first_seen": "2026-12-16 11:00:00 UTC"},
        {"id": "103", "ioc": "198.51.100.23:8443", "ioc_type": "ip:port", "threat_type": "botnet_cc", "malware_printable": "OtherBot",
         "confidence_level": 100, "first_seen": "2026-12-16 12:00:00 UTC"},
        {"id": "104", "ioc": "d41d8cd98f00b204e9800998ecf8427e", "ioc_type": "md5_hash", "threat_type": "payload", "malware_printable": "FixtureBot",
         "first_seen": "2026-12-16 12:00:00 UTC"},
        {"id": "105", "ioc": "<script>alert(1)</script>", "ioc_type": "domain"},
    ]}


def read(name):
    return (HERE / name).read_bytes()
