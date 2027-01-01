namespace ADSecurityScanner.Core.Models;

/// <summary>
/// A structured version of the affected objects of a finding: one row per object, the columns named in English (they are translated
/// like every other text). The plain <see cref="CheckResult.FindingDetails"/> stay for readers that know only the list.
/// </summary>
/// <param name="Columns">The column titles.</param>
/// <param name="Rows">The rows; each has one cell per column.</param>
public sealed record DetailTable(IReadOnlyList<string> Columns, IReadOnlyList<IReadOnlyList<string>> Rows)
{
    /// <summary>Indexes of the columns whose cells are fixed English words (for example "Yes", "User") and are translated; the other cells are names from the directory and stay as they are.</summary>
    public IReadOnlySet<int> TranslatedColumns { get; init; } = new HashSet<int>();
}
