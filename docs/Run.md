# Build, run and publish the ad-security-scanner

Prerequisites:
- .NET 10 SDK
- Live assessments need a Windows host that is joined to (or can reach) the target domain; `System.DirectoryServices` talks to Active Directory through the Windows API. Simulation mode and the tests run on any platform.

The command line tool runs all checks (audit areas PG01–PG13) and writes the findings file (JSON) and the dashboard (HTML and Markdown).

```bash
# build everything and run the tests
dotnet build ADSecurityScanner.slnx
dotnet test tests/ADSecurityScanner.Core.Tests

# check the current domain
dotnet run --project src/ADSecurityScanner -c Release

# check a specific domain
dotnet run --project src/ADSecurityScanner -c Release -- --domain corp.example.com --output reports/corp.json

# try it without a domain
dotnet run --project src/ADSecurityScanner -- --simulate
```

Publish a self-contained single-file executable for Windows (64-bit):

```bash
dotnet publish src/ADSecurityScanner -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true -o publish/win-x64
```

`publish/win-x64/ad-security-scanner.exe` runs without installing .NET. Without `--output`, it writes `ad-security_<domain>_<yyyyMMdd-HHmm>.json`, `.html` and `.md` into `./reports`. `--customer` and `--author`
are shown in the dashboard; `--no-report` writes the findings file only. Before the first run against a production domain, run it with `--diagnostics` and see [`PERMISSIONS.md`](PERMISSIONS.md).
