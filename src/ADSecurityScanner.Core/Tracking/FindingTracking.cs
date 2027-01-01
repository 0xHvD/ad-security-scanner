using ADSecurityScanner.Core.Execution;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ADSecurityScanner.Core.Tracking;

/// <summary>What is being done about a finding that is still open.</summary>
public enum TrackingStatus
{
    /// <summary>The fix is scheduled: it has an owner, a date, perhaps a ticket.</summary>
    Planned,

    /// <summary>Another product or team already covers the risk (for example an EDR rule or a network control). The check still fails.</summary>
    ThirdParty
}

/// <summary>The status of one finding as the tracking file records it.</summary>
public sealed record TrackedFinding
{
    /// <summary>Id of the check (<c>AD-0501</c>, <c>AD-1104</c>).</summary>
    public string Id { get; init; } = string.Empty;

    /// <summary><c>planned</c> or <c>thirdParty</c>.</summary>
    public string Status { get; init; } = string.Empty;

    /// <summary>Who does the work or who covers the risk.</summary>
    public string? Owner { get; init; }

    /// <summary>For a planned fix: the date by which it is done (ISO 8601).</summary>
    public DateOnly? Due { get; init; }

    /// <summary>Ticket or change number in your own system.</summary>
    public string? Ticket { get; init; }

    /// <summary>Required for <c>thirdParty</c>: which control covers the risk. Free text otherwise.</summary>
    public string? Note { get; init; }

    public TrackingStatus Kind => string.Equals(Status, "thirdParty", StringComparison.OrdinalIgnoreCase) ? TrackingStatus.ThirdParty : TrackingStatus.Planned;
}

/// <summary>
/// The status of findings (<c>--tracking &lt;file.json&gt;</c>, see docs/TRACKING.md). The file records what the organisation does about an
/// open finding: a fix that is planned, or a risk that another control covers. It is shown in the report and the CSV export, and it is
/// the same file from run to run. It does not change the posture index: only a fixed finding or an accepted risk (<c>--exceptions</c>) does.
/// </summary>
public sealed class FindingTracking
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        Converters = { new DateOnlyConverter() }
    };

    public static FindingTracking Empty { get; } = new(Array.Empty<TrackedFinding>());

    public FindingTracking(IReadOnlyList<TrackedFinding> entries) => Entries = entries;

    public IReadOnlyList<TrackedFinding> Entries { get; }

    public bool IsEmpty => Entries.Count == 0;

    public TrackedFinding? For(string checkId) =>
        Entries.FirstOrDefault(e => string.Equals(e.Id, checkId, StringComparison.OrdinalIgnoreCase));

    /// <exception cref="FileNotFoundException">The file does not exist.</exception>
    /// <exception cref="InvalidDataException">The file is not valid; the message names what to correct.</exception>
    public static FindingTracking Load(string path)
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"The tracking file '{path}' was not found.", path);
        }

        FileModel? model;
        try
        {
            model = JsonSerializer.Deserialize<FileModel>(File.ReadAllText(path), Options);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"The tracking file '{path}' is not valid: {ex.Message}", ex);
        }

        var entries = model?.Findings ?? new List<TrackedFinding>();
        for (var i = 0; i < entries.Count; i++)
        {
            var entry = entries[i];
            var where = $"The tracking file '{path}', entry {i + 1}";
            if (entry is null)
            {
                throw new InvalidDataException($"{where} is empty (null).");
            }

            if (string.IsNullOrWhiteSpace(entry.Id))
            {
                throw new InvalidDataException($"{where}: \"id\" (the id of a check) is required.");
            }

            entry = entries[i] = entry with { Id = FormerCheckIds.Current(entry.Id) };

            if (string.Equals(entry.Status, "accepted", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"{where} ({entry.Id}): an accepted risk is not recorded here. Put it into the exceptions file (--exceptions, see docs/EXCEPTIONS.md); that file also takes the finding out of the posture index.");
            }

            if (!string.Equals(entry.Status, "planned", StringComparison.OrdinalIgnoreCase) && !string.Equals(entry.Status, "thirdParty", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"{where} ({entry.Id}): \"status\" must be \"planned\" or \"thirdParty\".");
            }

            if (entry.Kind == TrackingStatus.ThirdParty && string.IsNullOrWhiteSpace(entry.Note))
            {
                throw new InvalidDataException($"{where} ({entry.Id}): \"note\" is required for thirdParty. Name the control that covers the risk.");
            }
        }

        var duplicates = entries.GroupBy(e => e.Id, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        if (duplicates.Count > 0)
        {
            throw new InvalidDataException($"The tracking file '{path}' lists {string.Join(", ", duplicates)} more than once.");
        }

        return new FindingTracking(entries);
    }

    /// <summary>
    /// Notes for the report: entries for checks that do not exist, planned fixes without a date and planned dates that have passed.
    /// <paramref name="openCheckIds"/> are the checks that are open in the run: an entry for a check that passes can be removed.
    /// </summary>
    public IReadOnlyList<string> Review(DateOnly today, IEnumerable<string> knownCheckIds, IEnumerable<string> openCheckIds)
    {
        var known = knownCheckIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var open = openCheckIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var notes = new List<string>();
        foreach (var entry in Entries)
        {
            if (!known.Contains(entry.Id))
            {
                notes.Add(FormerCheckIds.ReplacedBy(entry.Id) is { } now
                    ? $"{entry.Id}: the check has a new id: {now}. The entry has no effect until you change it."
                    : $"{entry.Id}: no check with this id exists; the entry has no effect.");
            }
            else if (!open.Contains(entry.Id))
            {
                notes.Add($"{entry.Id}: the check is not open in this run; the entry can be removed.");
            }
            else if (entry.Kind == TrackingStatus.Planned && entry.Due is null)
            {
                notes.Add($"{entry.Id}: the planned fix has no date. Add \"due\".");
            }
            else if (entry.Kind == TrackingStatus.Planned && entry.Due is { } due && due < today)
            {
                notes.Add($"{entry.Id}: the planned date {due:yyyy-MM-dd} has passed and the finding is still open.");
            }
        }

        return notes;
    }

    private sealed class FileModel
    {
        public List<TrackedFinding>? Findings { get; set; }
    }

    private sealed class DateOnlyConverter : JsonConverter<DateOnly>
    {
        public override DateOnly Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            var text = reader.GetString();
            if (!DateOnly.TryParseExact(text, "yyyy-MM-dd", out var date))
            {
                throw new JsonException($"'{text}' is not a date; use yyyy-MM-dd.");
            }

            return date;
        }

        public override void Write(Utf8JsonWriter writer, DateOnly value, JsonSerializerOptions options) => writer.WriteStringValue(value.ToString("yyyy-MM-dd"));
    }
}
