#!/usr/bin/env python3
"""Writes data/demo-seed.json: a made-up company with a mix of good and weak areas, for the example and for screenshots.

The built-in simulation triggers nearly every check. This environment starts from the healthy one of the tests and adds the weaknesses that are
common in practice. All names are invented.

    python3 tools/make_demo_seed.py
    dotnet run --project src/ADSecurityScanner -- --simulate --data-seed data/demo-seed.json
"""
import copy
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
seed = json.loads((ROOT / "tests/ADSecurityScanner.Core.Tests/TestSeeds/clean-seed.json").read_text(encoding="utf-8"))
SID = seed["Domain"]["DomainSid"]
DN = "DC=lab,DC=local"


def ace(name, rid, rights, object_type=None):
    entry = {"Principal": "LAB\\" + name, "PrincipalSid": f"{SID}-{rid}", "IsAllow": True, "Rights": rights, "IsInherited": False, "InheritOnly": False}
    if object_type:
        entry["ObjectType"] = object_type
    return entry


def user(name, ou="Staff", **changes):
    item = copy.deepcopy(next(u for u in seed["Users"] if u["SamAccountName"] == "alice"))
    item.update({"SamAccountName": name, "DistinguishedName": f"CN={name},OU={ou},{DN}"}, **changes)
    seed["Users"].append(item)


def computer(name, system, version, ou, **changes):
    item = copy.deepcopy(next(c for c in seed["Computers"] if c["Name"] == "WKS-002"))
    item.update({"Name": name, "OperatingSystem": system, "OperatingSystemVersion": version, "DistinguishedName": f"CN={name},OU={ou},{DN}"}, **changes)
    seed["Computers"].append(item)


def acl(kind, dn=None):
    return next(a for a in seed["DirectoryAcls"] if a["Kind"] == kind and (dn is None or a["DistinguishedName"].startswith(dn)))


def add_member(group_name, name, **changes):
    group = next(g for g in seed["PrivilegedGroups"] if g["Name"] == group_name)
    group["DirectMembers"].append(name)
    member = {"SamAccountName": name, "Enabled": True, "LastLogon": "@-2d", "PasswordLastSet": "@-200d", "IsServiceAccount": False,
              "PasswordNeverExpires": False, "SmartCardRequired": False, "CanBeDelegated": True, "IsProtectedUser": False, "DistinguishedName": f"CN={name},OU=Admins,{DN}"}
    member.update(changes)
    group["EffectiveUsers"].append(member)


# staff and computers without findings, so that the numbers look like a small company
for n in ("d.weber", "e.schulz", "f.koch", "g.bauer", "h.wolf", "i.neumann", "j.krause", "k.vogel", "l.frank", "m.berger", "n.roth", "o.winter"):
    user(n)
for n in range(3, 25):
    computer(f"WKS-{n:03}", "Windows 11 Enterprise", "10.0 (26100)", "Workstations")
for n in ("SRV-SQL01", "SRV-WEB01", "SRV-CM01", "SRV-PRINT01"):
    computer(n, "Windows Server 2022 Standard", "10.0 (20348)", "Servers")

# accounts that nobody uses any more
for n, days in (("p.lang", 210), ("q.seidel", 340), ("extern.meyer", 480)):
    user(n, LastLogon=f"@-{days}d", PasswordLastSet=f"@-{days + 60}d")

# service accounts with old passwords; one of them is a domain administrator
user("svc_sql", "Service", IsServiceAccount=True, PasswordNeverExpires=True, PasswordLastSet="@-1500d", SupportedEncryptionTypes=4,
     ServicePrincipalNames=["MSSQLSvc/srv-sql01.lab.local:1433"])
user("svc_backup", "Service", IsServiceAccount=True, PasswordNeverExpires=True, PasswordLastSet="@-1100d", SupportedEncryptionTypes=0,
     ServicePrincipalNames=["backup/srv-file01.lab.local"], GroupMembership=["Domain Users", "Domain Admins"], IsAdminCount=True)
add_member("Domain Admins", "svc_backup", IsServiceAccount=True, PasswordNeverExpires=True, PasswordLastSet="@-1100d")

# an account that can be roasted without a password, and a server that may act for every user on the domain controller
user("scan.copier", "Service", IsServiceAccount=True, DoNotRequirePreAuthentication=True, PasswordLastSet="@-900d")
web = next(c for c in seed["Computers"] if c["Name"] == "SRV-WEB01")
web["DelegationTargets"] = ["cifs/dc01.lab.local"]

# an account that may have an empty password, accounts and computers of people who left
user("kiosk.lobby", PasswordNotRequired=True, PasswordLastSet="@-420d")
for n in ("j.brandt", "r.vogel"):
    user(n, Enabled=False, LastLogon="@-240d", PasswordLastSet="@-300d")
computer("WKS-OLD07", "Windows 10 Enterprise", "10.0 (19045)", "Workstations", Enabled=False, LastLogon="@-310d", PasswordLastSet="@-320d")

# administrators: one works with an everyday account, one signs in without smart card or Protected Users
user("adm.weber", "Admins", GroupMembership=["Domain Users", "Domain Admins"], IsAdminCount=True, PasswordLastSet="@-200d")
add_member("Domain Admins", "adm.weber")
next(u for u in seed["Users"] if u["SamAccountName"] == "e.schulz").update(GroupMembership=["Domain Users", "Backup Operators"], IsAdminCount=True)
add_member("Backup Operators", "e.schulz", DistinguishedName=f"CN=e.schulz,OU=Staff,{DN}")

# delegated rights that lead to Tier 0
acl("DomainRoot")["Entries"].append(ace("Exchange Windows Permissions", 1121, "WriteDacl"))
acl("DomainRoot")["Entries"].append(ace("Monitoring", 1122, "ExtendedRight", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"))
acl("DomainRoot")["Entries"].append(ace("Monitoring", 1122, "ExtendedRight", "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"))
acl("PrivilegedGroup")["Entries"].append(ace("IAM Connector", 1123, "WriteProperty"))
acl("OrganizationalUnit", "OU=Servers")["Entries"] += [ace("Server Team", 1124, "GenericAll"), ace("SQL Team", 1127, "GenericWrite")]
acl("OrganizationalUnit", "OU=Workstations")["Entries"].append(ace("Helpdesk", 1125, "GenericAll"))
service = copy.deepcopy(acl("OrganizationalUnit", "OU=Staff"))
service.update({"DistinguishedName": "OU=Service," + DN, "ContainsProtectedObjects": True})
service["Entries"] += [ace("Helpdesk", 1125, "GenericAll"), ace("Onboarding Service", 1128, "GenericWrite")]

# what the principals of the entries are, as the directory would tell
domain_sid = next(e["PrincipalSid"] for e in acl("DomainRoot")["Entries"] if e["PrincipalSid"].endswith("-512"))[:-4]
seed["PrincipalKinds"] = {f"{domain_sid}-{rid}": kind for kind, rids in (("Group", (1121, 1124, 1125, 1126, 1127)), ("User", (1122, 1123, 1128)), ("Computer", (1131,)))
                          for rid in rids}
seed["DirectoryAcls"].append(service)

# Configuration Manager in an OU of the server team, with an extra group on its container
seed["DirectoryAcls"].append({"DistinguishedName": "CN=System Management,CN=System," + DN, "Kind": "ConfigurationManager", "OwnerSid": SID + "-512",
                              "OwnerName": "LAB\\Domain Admins", "Entries": [ace("Domain Admins", 512, "GenericAll"), ace("SRV-CM01$", 1131, "GenericAll"), ace("Client Team", 1126, "GenericAll")]})

# certificate services: a template lets every user request a certificate for any name
template = next(t for t in seed["CertificateServices"]["Templates"] if t["Name"] == "User")
weak = json.loads(json.dumps(template).replace("CN=User,", "CN=VPN-Client,"))
weak.update({"Name": "VPN-Client", "DisplayName": "VPN Client", "SchemaVersion": 2, "NameFlags": 1, "MinimalKeySize": 2048})
seed["CertificateServices"]["Templates"].append(weak)

# systems and settings
computer("SRV-ERP01", "Windows Server 2012 R2 Standard", "6.3 (9600)", "Servers", HasLapsPassword=False, TrustedForDelegation=True, SupportedEncryptionTypes=0)
computer("SRV-SCAN01", "Windows Server 2016 Standard", "10.0 (14393)", "Servers", HasLapsPassword=False)
for c in seed["Computers"]:
    if c["Name"] in ("WKS-007", "WKS-011", "WKS-019"):
        c["HasLapsPassword"] = False
    if c["Name"] == "WKS-023":
        c.update(LastLogon="@-190d", PasswordLastSet="@-190d")
seed["Domain"].update(KrbtgtPasswordLastSet="@-1300d", MachineAccountQuota=10)
next(a for a in seed["WellKnownAccounts"] if a["Rid"] == 502)["PasswordLastSet"] = "@-1300d"
seed["PasswordPolicy"].update(MinimumPasswordLength=10, LockoutThreshold=0)
seed["LdapSecurity"].update(LdapChannelBindingEnabled=False)
seed["ServiceStatus"][1]["SpoolerEnabled"] = True
seed["Backups"][1].update(HasRecentSystemStateBackup=False, LastBackupTime="@-45d")
seed["Trusts"].append({"TargetName": "partner.example", "Direction": "Bidirectional", "Type": "Uplevel", "Attributes": "ForestTransitive", "WhenCreated": "@-1200d",
                       "WhenChanged": "@-20d", "SupportedEncryptionTypes": 24})

(ROOT / "data/demo-seed.json").write_text(json.dumps(seed, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
