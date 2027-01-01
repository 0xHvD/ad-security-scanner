namespace ADSecurityScanner.Core.Models;

/// <summary>Affected objects that belong together; label and kind are empty when a finding has only one group.</summary>
public sealed record ObjectGroup(string Label, string Kind, IReadOnlyList<string> Names);
