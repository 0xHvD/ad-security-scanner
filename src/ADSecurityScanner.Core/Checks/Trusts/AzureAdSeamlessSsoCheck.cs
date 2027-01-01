using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Trusts;

/// <summary>
/// AD-0103 – the AZUREADSSOACC computer account that Microsoft Entra Seamless SSO creates in the domain. Its Kerberos
/// decryption key is shared with the cloud, so it behaves like a trust secret and has to be rolled over regularly.
/// </summary>
public sealed class AzureAdSeamlessSsoCheck : IHealthCheck
{
    private const string AccountName = "AZUREADSSOACC";
    private const int PassUpToDays = 30;
    private const int FailAfterDays = 180;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0103",
        Title: "Entra Seamless SSO Account Key Not Rotated",
        Category: "Trusts",
        Description: "Verifies that the password of the AZUREADSSOACC computer account is rolled over regularly.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Roll over the Kerberos decryption key with the Entra Connect cmdlet Update-AzureADSSOForest (or the Seamless SSO documentation for your version) at least every 30 days and automate the task.",
            TechnicalBackground = "The account's key decrypts the Kerberos tickets that browsers present to Entra ID. Whoever holds it can forge tickets for any synchronised user (a silver ticket for the cloud), and the key only changes when the rollover is run - it is not rotated automatically.",
            BestPracticeReference = "https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-faq"
        };

        var account = computers.FirstOrDefault(c => c.Name.TrimEnd('$').Equals(AccountName, StringComparison.OrdinalIgnoreCase));
        if (account is null)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Assessment = CheckAssessment.NotPresent;
            result.Summary = "No AZUREADSSOACC account exists; Seamless SSO is not configured.";
            return result;
        }

        if (account.PasswordLastSet is null)
        {
            result.Outcome = CheckOutcome.Warning;
            result.RiskScore = 50;
            result.Summary = "The password age of AZUREADSSOACC could not be determined.";
            return result;
        }

        var ageDays = (int)(DateTimeOffset.UtcNow - account.PasswordLastSet.Value).TotalDays;
        if (ageDays <= PassUpToDays)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = $"The AZUREADSSOACC key was rolled over {ageDays} days ago.";
            return result;
        }

        result.AddFindingDetail($"AZUREADSSOACC password last set {account.PasswordLastSet.Value:u} ({ageDays} days ago).");
        result.Outcome = ageDays > FailAfterDays ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = result.Outcome == CheckOutcome.Fail ? CheckHelpers.CvssRisk(Definition, 80) : 50;
        result.Summary = $"The AZUREADSSOACC key is {ageDays} days old (expected: at most {PassUpToDays} days).";
        return result;
    }
}
