using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Localization;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// The texts of one attack path in the language of the file, so a path can be read as a finding of its own. They follow the type of every step (GenericAll,
/// WriteDacl, DCSync ...) and the object it leads to. The recommendation names the first step: this right belongs to the entry, and without it the path
/// does not exist.
/// </summary>
internal static class AttackPathTexts
{
    public static AttackPath With(AttackPath path)
    {
        var target = path.Steps[^1].To;
        var steps = path.Steps.Count;
        var labels = path.Steps.Select(s => ControlGraph.LabelOf(s.Relation)).ToList();
        var chain = string.Join(" → ", labels);
        return path with
        {
            Title = T($"Angriffspfad von {path.Entry} zu {target} über {labels[0]}", $"Attack path from {path.Entry} to {target} through {labels[0]}"),
            Summary = T(
                $"{Subject(path)} erreicht {target} in {steps} {(steps == 1 ? "Schritt" : "Schritten")} ({chain}) und kann damit die Domäne übernehmen.",
                $"{Subject(path)} reaches {target} in {steps} {(steps == 1 ? "step" : "steps")} ({chain}) and can take over the domain with it.") + Exposed(path),
            Recommendation = Fix(path.Steps[0], labels[0]) + Move(path),
            Risk = Numbered(path.Steps.Select((s, n) => $"{labels[n]}: {Effect(s, labels[n])}")),
            Mitigation = Numbered(path.Steps.Select((s, n) => $"{labels[n]}: {Measure(s, labels[n])}")
                .Append(T("Die Analyse danach wiederholen: Ein längerer Pfad kann bleiben.", "Repeat the analysis afterwards: a longer path can remain."))),
            Steps = Loc.IsGerman ? path.Steps.Select(s => s with { Relation = Loc.Fragment(s.Relation) }).ToList() : path.Steps
        };
    }

    private static string Subject(AttackPath path) => path.EntryKind switch
    {
        "broad" => T($"Jedes Konto der Domäne (über {path.Entry})", $"Every account of the domain (through {path.Entry})"),
        "group" => T($"Die Gruppe {path.Entry}", $"The group {path.Entry}"),
        "user" => T($"Der Benutzer {path.Entry}", $"The user {path.Entry}"),
        "computer" => T($"Der Computer {path.Entry}", $"The computer {path.Entry}"),
        _ => T($"Der Prinzipal {path.Entry}", $"The principal {path.Entry}")
    };

    private static string Exposed(AttackPath path) => path.EntryKind == "group" && path.ExposedUsers > 0
        ? path.ExposedUsers == 1
            ? T(" 1 aktiver Benutzer ist Mitglied dieser Gruppe.", " 1 enabled user is a member of this group.")
            : T($" {path.ExposedUsers} aktive Benutzer sind Mitglied dieser Gruppe.", $" {path.ExposedUsers} enabled users are members of this group.")
        : string.Empty;

    /// <summary>What an attacker does with the step.</summary>
    private static string Effect(AttackPathStep step, string label)
    {
        var (from, to) = (step.From, step.To);
        return (label, TypeOf(step)) switch
        {
            ("GenericAll", Target.Domain) => T($"{from} hat Vollzugriff auf das Domänenobjekt, kann sich Replikationsrechte geben und danach alle Kennwort-Hashes auslesen.",
                $"{from} has full control of the domain object, can grant itself replication rights and then read all password hashes."),
            ("GenericAll", Target.Ou) => T($"{from} hat Vollzugriff auf {to} und kann Berechtigungen setzen, die sich auf die Objekte darin vererben.",
                $"{from} has full control of {to} and can set permissions that the objects in it inherit."),
            ("GenericAll", Target.Group) => T($"{from} hat Vollzugriff auf die Gruppe {to}, kann sich als Mitglied eintragen und erhält damit ihre Rechte.",
                $"{from} has full control of the group {to}, can add itself as a member and gets its rights."),
            ("GenericAll", Target.User) => T($"{from} hat Vollzugriff auf das Konto {to}, kann sein Kennwort zurücksetzen und sich damit anmelden.",
                $"{from} has full control of the account {to}, can reset its password and log on with it."),
            ("GenericAll", Target.Computer) => T($"{from} hat Vollzugriff auf das Computerkonto {to}, kann eine ressourcenbasierte Delegierung eintragen und sich dort als Administrator ausgeben.",
                $"{from} has full control of the computer account {to}, can enter a resource-based delegation and act there as an administrator."),
            ("GenericAll", _) => T($"{from} hat Vollzugriff auf {to} und kann Inhalt, Besitzer und Berechtigungen ändern.",
                $"{from} has full control of {to} and can change its content, owner and permissions."),
            ("GenericWrite", Target.Domain) => T($"{from} kann die Eigenschaften des Domänenobjekts ändern, zum Beispiel über gPLink eine Gruppenrichtlinie mit der ganzen Domäne verknüpfen.",
                $"{from} can change the properties of the domain object, for example link a Group Policy object to the whole domain through gPLink."),
            ("GenericWrite", Target.Ou) => T($"{from} kann die Eigenschaften von {to} ändern, zum Beispiel über gPLink eine Gruppenrichtlinie verknüpfen, die auf die Objekte darin wirkt.",
                $"{from} can change the properties of {to}, for example link a Group Policy object through gPLink that applies to the objects in it."),
            ("GenericWrite", Target.Group) => T($"{from} kann die Eigenschaften der Gruppe {to} ändern, auch das Attribut member: Jedes Konto lässt sich als Mitglied eintragen.",
                $"{from} can change the properties of the group {to}, the attribute member too: any account can be added as a member."),
            ("GenericWrite", Target.User) => T($"{from} kann die Eigenschaften des Kontos {to} ändern, zum Beispiel einen Dienstprinzipalnamen für Kerberoasting oder einen eigenen Anmeldeschlüssel (msDS-KeyCredentialLink) eintragen.",
                $"{from} can change the properties of the account {to}, for example enter a service principal name for Kerberoasting or a logon key of its own (msDS-KeyCredentialLink)."),
            ("GenericWrite", Target.Computer) => T($"{from} kann die Eigenschaften des Computerkontos {to} ändern, eine ressourcenbasierte Delegierung eintragen und sich dort als Administrator ausgeben.",
                $"{from} can change the properties of the computer account {to}, enter a resource-based delegation and act there as an administrator."),
            ("GenericWrite", _) => T($"{from} kann alle Eigenschaften von {to} ändern.", $"{from} can change all properties of {to}."),
            ("WriteDacl", Target.Domain) => T($"{from} kann die Berechtigungen des Domänenobjekts ändern, sich Replikationsrechte geben und danach alle Kennwort-Hashes auslesen (DCSync).",
                $"{from} can change the permissions of the domain object, grant itself replication rights and then read all password hashes (DCSync)."),
            ("WriteDacl", _) => T($"{from} kann die Berechtigungen von {to} ändern und sich selbst Vollzugriff geben.",
                $"{from} can change the permissions of {to} and grant itself full control."),
            ("WriteOwner", _) => T($"{from} kann den Besitz von {to} übernehmen und danach die Berechtigungen ändern.",
                $"{from} can take ownership of {to} and then change its permissions."),
            ("Owns", _) => T($"{from} ist der Besitzer von {to} und kann daher jederzeit die Berechtigungen ändern.",
                $"{from} is the owner of {to} and can therefore change its permissions at any time."),
            ("Contains", _) => T($"{to} liegt in {from}. Wer {from} kontrolliert, erreicht über vererbte Berechtigungen oder eine verknüpfte Gruppenrichtlinie auch {to}.",
                $"{to} is in {from}. Who controls {from} also reaches {to} through inherited permissions or a linked Group Policy object."),
            ("MemberOf", _) => T($"{from} ist Mitglied von {to}. Wer {from} übernimmt, hat alle Rechte dieser Gruppe.",
                $"{from} is a member of {to}. Who takes over {from} has all rights of this group."),
            ("Unconstrained", _) => T($"{from} speichert die Kerberos-Tickets (TGT) aller Konten, die sich dort anmelden. Wird ein Domänencontroller zur Anmeldung an {from} gezwungen, lässt sich mit seinem Ticket die Domäne übernehmen.",
                $"{from} keeps the Kerberos tickets (TGT) of all accounts that log on there. When a domain controller is coerced to authenticate to {from}, its ticket is enough to take over the domain."),
            ("AllowedToDelegate", _) => T($"{from} darf sich gegenüber einem Dienst von {to} als anderer Benutzer ausgeben, auch als Domänenadministrator, sofern dessen Konto nicht vor Delegierung geschützt ist.",
                $"{from} may act as another user towards a service of {to}, also as a domain administrator whose account is not protected against delegation."),
            ("DCSync", _) => T($"{from} darf Verzeichnisdaten wie ein Domänencontroller replizieren und kann damit alle Kennwort-Hashes der Domäne abrufen, auch den von krbtgt.",
                $"{from} may replicate directory data like a domain controller and can read all password hashes of the domain with it, the one of krbtgt too."),
            ("ReadGMSAPassword", _) => T($"{from} kann das verwaltete Kennwort von {to} lesen und sich als dieses Dienstkonto anmelden.",
                $"{from} can read the managed password of {to} and log on as this service account."),
            ("EditGPO", _) => T($"{from} kann {to} bearbeiten. Die Richtlinie gilt auf den Domänencontrollern und führt dort Code mit SYSTEM-Rechten aus.",
                $"{from} can edit {to}. The policy applies to the domain controllers and can run code there as SYSTEM."),
            ("WriteFolder", _) => T($"{from} kann Dateien in {to} ändern. Domänencontroller und Clients führen Skripte und Richtlinien von dort aus.",
                $"{from} can change files in {to}. Domain controllers and clients run scripts and policies from there."),
            ("ResetPassword", _) => T($"{from} kann das Kennwort von {to} zurücksetzen und sich damit anmelden.",
                $"{from} can reset the password of {to} and log on with it."),
            ("AddMember", _) => T($"{from} kann Mitglieder in {to} eintragen, auch sich selbst.", $"{from} can add members to {to}, itself too."),
            _ => T($"{from} hat auf {to} dieses Recht: {Loc.Fragment(step.Relation)}.", $"{from} has this right on {to}: {step.Relation}.")
        };
    }

    /// <summary>The short instruction that closes the step.</summary>
    private static string Fix(AttackPathStep step, string label)
    {
        var (from, to) = (step.From, step.To);
        return label switch
        {
            "Contains" => T($"{to} aus {from} in eine OU verschieben, die nur Domänenadministratoren kontrollieren.",
                $"Move {to} from {from} to an OU that only domain administrators control."),
            "MemberOf" => T($"{from} aus der Gruppe {to} entfernen.", $"Remove {from} from the group {to}."),
            "DCSync" => T($"Die Replikationsrechte von {from} auf {to} entfernen. Nur Domänencontroller und ein dokumentiertes Verzeichnissynchronisierungskonto benötigen sie.",
                $"Remove the replication rights of {from} on {to}. Only domain controllers and a documented directory synchronization account need them."),
            "Unconstrained" => T($"Die uneingeschränkte Delegierung von {from} entfernen. Benötigt der Dienst eine Delegierung, sie auf die einzelnen Zieldienste einschränken.",
                $"Remove the unconstrained delegation of {from}. If the service needs delegation, constrain it to the single target services."),
            "AllowedToDelegate" => T($"Die Dienste von {to} aus den Delegierungszielen von {from} (msDS-AllowedToDelegateTo) entfernen.",
                $"Remove the services of {to} from the delegation targets of {from} (msDS-AllowedToDelegateTo)."),
            "ReadGMSAPassword" => T($"{from} aus den Prinzipalen entfernen, die das verwaltete Kennwort von {to} lesen dürfen (msDS-GroupMSAMembership).",
                $"Remove {from} from the principals that may read the managed password of {to} (msDS-GroupMSAMembership)."),
            "EditGPO" => T($"Das Bearbeitungsrecht von {from} auf {to} entfernen.", $"Remove the edit right of {from} on {to}."),
            "WriteFolder" => T($"Das Schreibrecht von {from} auf den Ordner {to} entfernen.", $"Remove the write permission of {from} on the folder {to}."),
            "Owns" => T($"{from} als Besitzer von {to} durch Domain Admins ersetzen.", $"Replace {from} as the owner of {to} with Domain Admins."),
            "GenericAll" or "GenericWrite" or "WriteDacl" or "WriteOwner" => T($"Die Berechtigung {label} von {from} auf {to} entfernen.", $"Remove the permission {label} of {from} on {to}."),
            _ => T($"Die Berechtigung „{Loc.Fragment(step.Relation)}“ von {from} auf {to} entfernen.", $"Remove the permission \"{step.Relation}\" of {from} on {to}.")
        };
    }

    /// <summary>The instruction with what belongs to it for this type of step.</summary>
    private static string Measure(AttackPathStep step, string label) => Fix(step, label) + label switch
    {
        "GenericAll" or "GenericWrite" => T(" Wird eine Aufgabe delegiert, nur das einzelne Recht vergeben, zum Beispiel das Zurücksetzen von Kennwörtern.",
            " When a task is delegated, grant only the single right, for example to reset passwords."),
        "WriteDacl" or "WriteOwner" => T(" Danach die ACL auf Einträge prüfen, die darüber bereits hinzugefügt wurden.", " Then check the ACL for entries that were already added with it."),
        "Owns" => T(" Danach die ACL auf Einträge prüfen, die der Besitzer hinzugefügt hat.", " Then check the ACL for entries that the owner has added."),
        "MemberOf" => T(" Benötigt das Konto einzelne Rechte, diese gezielt delegieren.", " If the account needs single rights, delegate exactly these."),
        "Unconstrained" => T(" Privilegierte Konten als „Konto ist vertraulich und kann nicht delegiert werden“ kennzeichnen und die Druckwarteschlange auf Domänencontrollern deaktivieren.",
            " Mark privileged accounts as \"Account is sensitive and cannot be delegated\" and disable the print spooler on domain controllers."),
        "AllowedToDelegate" => T(" Privilegierte Konten in die Gruppe Protected Users aufnehmen oder vor Delegierung schützen.",
            " Add privileged accounts to the group Protected Users or protect them against delegation."),
        "DCSync" => T(" Besteht der Verdacht, dass das Recht genutzt wurde, das Kennwort von krbtgt zweimal und die Kennwörter privilegierter Konten zurücksetzen.",
            " If it may have been used, reset the password of krbtgt twice and the passwords of privileged accounts."),
        _ => string.Empty
    };

    /// <summary>A path through an OU also closes when the account does not stay in that OU.</summary>
    private static string Move(AttackPath path) => path.Steps.Skip(1).FirstOrDefault(s => s.Relation == AttackPathAnalysisCheck.RelContains) is { } step
        ? T($" Zusätzlich {step.To} aus {step.From} in eine OU verschieben, die nur Domänenadministratoren kontrollieren.",
            $" Also move {step.To} from {step.From} to an OU that only domain administrators control.")
        : string.Empty;

    private enum Target
    {
        Domain,
        Ou,
        Group,
        User,
        Computer,
        Other
    }

    private static Target TypeOf(AttackPathStep step) => step.ToKind switch
    {
        "group" => Target.Group,
        "user" => Target.User,
        "computer" => Target.Computer,
        _ when step.To == "Domain root" => Target.Domain,
        _ when step.To.StartsWith("OU=", StringComparison.OrdinalIgnoreCase) => Target.Ou,
        _ => Target.Other
    };

    private static string Numbered(IEnumerable<string> lines) => string.Join("\n", lines.Select((line, n) => $"{n + 1}. {line}"));

    private static string T(string german, string english) => Loc.IsGerman ? german : english;
}
