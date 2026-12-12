namespace FolsomCyberShield.VulnCheck;

/// <summary>
/// The only type allowed to create or write files. Every path is kept inside the USB root.
/// </summary>
public sealed class UsbStore
{
    private readonly string _root;

    public UsbStore(string root)
    {
        _root = Path.GetFullPath(root);
        Directory.CreateDirectory(_root);
        RejectReparse(_root, _root);
    }

    public string Root => _root;

    public string Full(string relativeOrAbsolute)
    {
        var full = Path.IsPathRooted(relativeOrAbsolute)
            ? Path.GetFullPath(relativeOrAbsolute)
            : Path.GetFullPath(Path.Combine(_root, relativeOrAbsolute));
        var checkedPath = RequireInside(_root, full);
        RejectReparse(_root, checkedPath);
        return checkedPath;
    }

    public void WriteText(string relativeOrAbsolute, string content)
    {
        var path = Full(relativeOrAbsolute);
        var parent = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }
        File.WriteAllText(path, content);
    }

    public string ReadText(string relativeOrAbsolute)
    {
        return File.ReadAllText(Full(relativeOrAbsolute));
    }

    public bool Exists(string relativeOrAbsolute)
    {
        return File.Exists(Full(relativeOrAbsolute));
    }

    public void Delete(string relativeOrAbsolute)
    {
        var path = Full(relativeOrAbsolute);
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    public static string RequireInside(string root, string candidate)
    {
        var rootFull = Path.GetFullPath(root);
        var full = Path.GetFullPath(candidate);
        var prefix = rootFull.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!full.Equals(rootFull, StringComparison.Ordinal) &&
            !full.StartsWith(prefix, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Refusing to write outside the USB root.");
        }
        return full;
    }

    private static void RejectReparse(string root, string path)
    {
        var rootFull = Path.GetFullPath(root);
        var current = File.Exists(path)
            ? (FileSystemInfo)new FileInfo(path)
            : new DirectoryInfo(Path.GetDirectoryName(path) ?? path);
        while (current is not null)
        {
            if (current.Exists && current.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new InvalidOperationException("Refusing to write through a link that could leave the USB root.");
            }
            if (current.FullName.Equals(rootFull, StringComparison.Ordinal))
            {
                return;
            }
            current = current is FileInfo file
                ? file.Directory
                : ((DirectoryInfo)current).Parent;
            if (current is not null && !current.FullName.StartsWith(rootFull, StringComparison.Ordinal))
            {
                return;
            }
        }
    }
}
