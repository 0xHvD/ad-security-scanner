using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Abstractions;

public interface IActiveDirectoryAdapterFactory
{
    IActiveDirectoryAdapter Create(AssessmentContext context);
}
