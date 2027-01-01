using ADSecurityScanner.Core.Compliance;

namespace ADSecurityScanner.Core.Execution;

/// <summary>
/// How far an assessment is. <paramref name="Completed"/> of <paramref name="Total"/> checks are done; <paramref name="CurrentCheckId"/> is
/// the check that is about to run and <paramref name="Area"/> its audit area (Prüfgebiet), <c>null</c> when no area lists it. After the
/// last check one more report arrives with <c>Completed == Total</c> and an empty check id.
/// </summary>
public sealed record AssessmentProgress(int Completed, int Total, string CurrentCheckId, AuditArea? Area = null);
