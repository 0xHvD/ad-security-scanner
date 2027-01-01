# Permissions: what ad-security-scanner needs

ad-security-scanner only **reads**. It writes no object and changes no setting. This page lists what the collectors need so that the
assessment can run with a dedicated account instead of a Domain Admin. The table follows the code of the collectors; it has not
yet been verified on a live domain, so run `--diagnostics` first and compare.

## Three levels

| Level | How to run | What it sees |
| --- | --- | --- |
| **Passive, standard user** | `--passive`, as an ordinary domain user | everything that an authenticated user may read in the directory and in SYSVOL |
| **Standard user** | without `--passive`, as an ordinary domain user | additionally the probes that need only network access (TLS handshakes, HTTP requests to the web enrollment pages, an unsigned LDAP bind) |
| **Reader with local rights** | without `--passive`, with a reader account that may use remote registry | additionally the registry based checks on domain controllers and certification authorities |

## By collector

| Data | Source | Right needed | Passive |
| --- | --- | --- | --- |
| Users, computers, groups, OUs, trusts, sites, schema, DNS zones, GPO objects, certificate templates | LDAP | read access of an authenticated user (default) | yes |
| Group Policy settings, GPP files, SYSVOL permissions | SYSVOL share | read access to `\\<domain>\SYSVOL` (default for authenticated users) | yes |
| Object permissions (ACLs of the domain root, AdminSDHolder, GPOs, PKI objects) | LDAP, `nTSecurityDescriptor` | read permissions (default); the audit entries (SACL) need the security privilege | yes (SACL: needs the privilege) |
| Fine-grained password policies | LDAP, `CN=Password Settings Container` | **not readable by a standard user**: Domain Admins by default, or a delegated read | yes |
| BitLocker recovery objects | LDAP, `msFVE-RecoveryInformation` | **not readable by a standard user**: Domain Admins or a delegated read | yes |
| LAPS state | LDAP, existence of the password attribute | the password itself is never read | yes |
| Replication status | RPC to every domain controller | an account that may query replication state; verify with `--diagnostics` | **no** |
| Service start type, Netlogon and certificate mapping values | remote registry on every domain controller | local administrator (or a delegated `winreg` right) and the Remote Registry service | **no** |
| Last restart and installed updates of the domain controllers | WMI (DCOM, TCP 135 and dynamic RPC ports) on every domain controller | local administrator (or delegated WMI and DCOM rights) | **no** |
| CA configuration and permissions | remote registry on the certification authority | local administrator on the CA host and the Remote Registry service | **no** |
| TLS endpoints (LDAPS, CA web enrollment) | TCP 636 / 443 handshakes | network access to the ports | **no** |
| CA web enrollment | HTTP requests to the CA host | network access | **no** |
| LDAP signing probe | one unsigned LDAP bind (port 389) to every domain controller | network access; the bind is made with the current identity and writes nothing | **no** (Group Policy setting only) |

Checks that need a missing right do **not** guess: they end as *not applicable* with the reason, or the collection warnings of the
report list what could not be read. Check `--diagnostics` and the warnings after the first run.

## A dedicated reader

1. Create a user (for example `svc-adsecscan`) with a long random password; no other group membership is needed for the passive run.
2. Grant read on the two containers that standard users cannot read (optional, only if you want those checks):

   ```powershell
   $domain = (Get-ADDomain).DistinguishedName
   dsacls "CN=Password Settings Container,CN=System,$domain" /G "CONTOSO\svc-adsecscan:GR" /I:T
   ```

   The BitLocker recovery objects sit below the computer objects; delegate "read" on the computer OUs only if you want that check
   (it shows whether keys are escrowed, not the keys).
3. For the registry based checks, put the reader in the local group `Administrators` of the domain controllers and CA hosts or
   delegate access to the registry key `HKLM\SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg`. Both widen the account's rights:
   use the account only for the assessment, from a secured workstation, and remove the rights afterwards. If that is not acceptable,
   run `--passive`.
4. Never run the assessment as a Domain Admin if a smaller account is enough: the report and the console show what the account sees,
   and the account's credentials are used for every request.

## What the assessment leaves behind

* One unsigned LDAP bind per domain controller (not passive), TLS handshakes with several protocol versions against the
  domain controllers and CA web enrollment, HTTP requests to the CA web enrollment pages, remote registry and WMI connections. Security
  monitoring may log them: tell the SOC before a live run, or use `--passive`.
* The report and the JSON in the output folder (restricted to the current user), and nothing else.
