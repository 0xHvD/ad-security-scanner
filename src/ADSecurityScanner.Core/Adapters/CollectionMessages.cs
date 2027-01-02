namespace ADSecurityScanner.Core.Adapters;

/// <summary>Texts of the live collection that checks and tests use on every platform; the live adapter itself needs Windows.</summary>
internal static class CollectionMessages
{
    /// <summary>Start of the collection warning when the Password Settings Container could not be read; checks use it to tell "none defined" from "not readable".</summary>
    public const string FineGrainedPoliciesUnreadable = "Fine-grained password policies could not be read";

    /// <summary>Start of the collection warning when the read-only domain controllers could not be read; checks use it to tell "none" from "not readable".</summary>
    public const string RodcsUnreadable = "Read-only domain controllers could not be read";

    /// <summary>The exception with its type and error code (for example <c>COMException 0x8007200A</c>): the message alone says too little to find the cause.</summary>
    public static string Describe(Exception ex) => $"{ex.GetType().Name} 0x{ex.HResult:X8}: {ex.Message}";
}
