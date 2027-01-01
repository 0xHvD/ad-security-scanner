using System.Runtime.InteropServices;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Enables a privilege in the access token of the running process. Windows lists the privileges of an administrator in the token but
/// delivers most of them switched off; the directory only hands out the SACL of an object (audit settings) to a caller whose token has the
/// security privilege (<c>SeSecurityPrivilege</c>) enabled. Enabling it grants nothing new: the account has to hold the privilege already
/// (Domain Admins on a domain controller do), and the tool only reads with it.
/// </summary>
internal static class TokenPrivilege
{
    public const string Security = "SeSecurityPrivilege";

    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenQuery = 0x0008;
    private const uint PrivilegeEnabled = 0x00000002;
    private const int ErrorNotAllAssigned = 1300;

    /// <summary>
    /// Tries to enable <paramref name="privilege"/> for this process.
    /// </summary>
    /// <returns><c>true</c> when the privilege is enabled afterwards; <c>false</c> on other platforms or when the account does not hold it.</returns>
    public static bool TryEnable(string privilege)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out var token))
            {
                return false;
            }

            try
            {
                if (!LookupPrivilegeValue(null, privilege, out var luid))
                {
                    return false;
                }

                var privileges = new TokenPrivileges { PrivilegeCount = 1, Luid = luid, Attributes = PrivilegeEnabled };
                if (!AdjustTokenPrivileges(token, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero))
                {
                    return false;
                }

                // AdjustTokenPrivileges reports success even when the account does not hold the privilege; the last error tells
                return Marshal.GetLastWin32Error() != ErrorNotAllAssigned;
            }
            finally
            {
                CloseHandle(token);
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public Luid Luid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValue(string? systemName, string name, out Luid luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(IntPtr tokenHandle, [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges, ref TokenPrivileges newState, uint bufferLength, IntPtr previousState, IntPtr returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}
