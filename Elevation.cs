using System.Security.Principal;

namespace HwIdSnapshot;

/// <summary>UAC/yönetici durumunu tek yerden bildirir.</summary>
public static class Elevation
{
    private static bool? _isAdmin;

    public static bool IsAdmin
    {
        get
        {
            if (_isAdmin is null)
            {
                try
                {
                    using var id = WindowsIdentity.GetCurrent();
                    _isAdmin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                }
                catch { _isAdmin = false; }
            }
            return _isAdmin.Value;
        }
    }
}
