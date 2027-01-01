using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Trusts;

/// <summary>
/// Interprets the trustDirection / trustAttributes values of a trust according to [MS-ADTS] 6.1.6.7.9
/// and the documented behaviour of <c>netdom trust</c> (/quarantine, /EnableSIDHistory).
/// </summary>
internal static class TrustSecurity
{
    /// <summary>
    /// <c>true</c> when users of the trusted domain can authenticate against this domain (outbound or bidirectional).
    /// </summary>
    public static bool TrustsOtherDomain(DomainTrustInfo trust) =>
        trust.Direction is TrustDirection.Outbound or TrustDirection.Bidirectional;

    /// <summary>
    /// <c>true</c> when the trust accepts SIDs from the trusted domain (sIDHistory / foreign group SIDs) that SID filtering
    /// would remove. Only trusts that point to another security boundary are considered: intra-forest and PIM trusts are
    /// excluded.
    /// </summary>
    public static bool AcceptsForeignSids(DomainTrustInfo trust)
    {
        if (!TrustsOtherDomain(trust)
            || trust.Attributes.HasFlag(TrustAttributes.WithinForest)
            || trust.Attributes.HasFlag(TrustAttributes.PimTrust))
        {
            return false;
        }

        if (trust.Attributes.HasFlag(TrustAttributes.QuarantinedDomain))
        {
            return false;
        }

        // Forest trusts filter by default; "netdom trust /EnableSIDHistory:yes" sets TREAT_AS_EXTERNAL to lift it.
        return trust.Attributes.HasFlag(TrustAttributes.ForestTransitive)
            ? trust.Attributes.HasFlag(TrustAttributes.TreatAsExternal)
            : true;
    }

    /// <summary>
    /// <c>true</c> when forwardable TGTs of this domain's users may be delegated to servers of the trusted forest.
    /// </summary>
    public static bool AllowsTgtDelegation(DomainTrustInfo trust) =>
        trust.Direction is TrustDirection.Inbound or TrustDirection.Bidirectional
        && trust.Attributes.HasFlag(TrustAttributes.ForestTransitive)
        && trust.Attributes.HasFlag(TrustAttributes.EnableTgtDelegation)
        && !trust.Attributes.HasFlag(TrustAttributes.CrossOrganizationNoTgtDelegation);

    /// <summary>
    /// <c>true</c> for trusts that cross a security boundary without selective authentication. The setting lives on the
    /// trusting (outgoing) side, which is where this domain lets the other one in.
    /// </summary>
    public static bool LacksSelectiveAuthentication(DomainTrustInfo trust) =>
        trust.Direction is TrustDirection.Outbound or TrustDirection.Bidirectional
        && !trust.Attributes.HasFlag(TrustAttributes.WithinForest)
        && !trust.Attributes.HasFlag(TrustAttributes.CrossOrganization);

    /// <summary>
    /// <c>true</c> when AES128/AES256 (0x08/0x10) are not enabled for inter-realm tickets of an incoming trust.
    /// </summary>
    public static bool LacksAes(DomainTrustInfo trust) =>
        trust.Direction is TrustDirection.Inbound or TrustDirection.Bidirectional
        && (trust.SupportedEncryptionTypes & 0x18) == 0;

    /// <summary>
    /// Days since the trusted-domain object was last modified (the trust password changes every 30 days),
    /// or <c>null</c> when unknown.
    /// </summary>
    public static int? DaysSinceChange(DomainTrustInfo trust, DateTimeOffset now) =>
        trust.WhenChanged is null ? null : (int)(now - trust.WhenChanged.Value).TotalDays;
}
