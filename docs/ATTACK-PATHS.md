# Attack path explorer

The page "Attack paths" of the dashboard shows who controls what in the domain, and how an attacker gets from an ordinary account to the control
of the domain. It works offline, in the HTML file of a run, and needs no database.

## Queries

| Query | Shows |
| --- | --- |
| Shortest paths to domain takeover | everyone who can take over the domain without being meant to, with all shortest ways |
| Paths open to every account | ways that begin at Everyone, Authenticated Users, Domain Users or Domain Computers |
| Members of privileged groups | members of the groups with control of the domain, through nested groups too |
| DCSync rights | who can replicate the password hashes without being meant to |
| Kerberoastable users | enabled users with a service principal name |
| AS-REP roastable users | enabled users without Kerberos pre-authentication |
| Unconstrained delegation | accounts that can capture the ticket of a domain controller |
| Delegation to domain controllers | constrained delegation to a service of a domain controller |
| Rights on critical objects | write and control rights on the domain, privileged groups and OUs with protected accounts |
| Write access to GPOs and SYSVOL | who can change policies or scripts that apply to domain controllers |

The number next to a query counts the objects it starts from. Zero is the good result.

## Using the graph

- **Click** an object for its details, its rights and who controls it. Only the paths through it stay bright.
- **What leads here** and **What it reaches** add the neighbours of an object.
- **Find path** looks for the shortest way from one object to another; without a target it is the nearest object that gives control of the domain.
- **Drag** an object or the background, and zoom with the wheel after a click into the graph, or with Ctrl and the wheel. Two fingers zoom on a touch screen.
- **Keyboard**: Tab moves between the objects, Enter opens the details, `+`, `-` and `0` zoom and fit.
- **SVG** saves the drawing. The address of the page keeps query, path and selected object.

A crown marks an object that gives control of the domain: Domain Admins and the other privileged groups, the domain root, a domain controller, a GPO that applies to
the domain controllers and so on. Its details say why. Red lines are rights, credentials and delegations, grey lines memberships and contents of an OU.

## Attack paths as findings

Every attack path is a finding of its own in the dashboard, in the audit area `PG13` and in the list of all findings: `AD-1301.1`, `AD-1301.2` and so on. Each
one names its entry, its target, its steps and the right to remove; risk and measures explain every step by its type. The findings file, the index and the timeline count the check `AD-1301` once. The
number behind the dot is the position in this scan; it can change with the next one.

## What the graph contains

It is built from data that the scan reads anyway: group memberships, the ACLs of the domain, the privileged groups, the OUs and the certificate services,
GPO and SYSVOL permissions, replication rights, Kerberos delegation and the readers of managed passwords. It holds every object with a way to domain takeover and
every account that can be roasted or is trusted for delegation.

- Every account and group shows its kind: user, group or computer. "Not resolved" stands only for a principal that neither the directory nor Windows can name, for
  example a deleted account.
- Sessions and local administrators of computers are not collected, so ways that need them are missing.
- At most 5,000 objects are in the file and 250 are drawn at once. Plain group members are left out first, never a step of a path; the page says how many.
- The data is in `items[].check.data.controlGraph` of `AD-1301` in the findings file.
