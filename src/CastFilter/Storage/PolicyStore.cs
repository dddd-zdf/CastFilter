using System;
using System.IO;
using System.Text.Json;
using CastFilter.Models;

namespace CastFilter.Storage;

/// <summary>
/// Persists user policy and last-verified kernel state under %APPDATA%\CastFilter.
/// </summary>
public sealed class PolicyStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public PolicyStore(string? baseDirectory = null)
    {
        BaseDirectory = string.IsNullOrWhiteSpace(baseDirectory)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "CastFilter")
            : baseDirectory;
    }

    public string BaseDirectory { get; }
    public string PolicyFilePath => Path.Combine(BaseDirectory, "policy.json");
    public string AppliedStateFilePath => Path.Combine(BaseDirectory, "applied_state.json");

    public FilterPolicy LoadPolicy()
    {
        return LoadJson<FilterPolicy>(PolicyFilePath) ?? new FilterPolicy();
    }

    public void SavePolicy(FilterPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        SaveJsonAtomic(PolicyFilePath, policy);
    }

    public AppliedState LoadAppliedState()
    {
        return LoadJson<AppliedState>(AppliedStateFilePath) ?? new AppliedState();
    }

    public void SaveAppliedState(AppliedState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        SaveJsonAtomic(AppliedStateFilePath, state);
    }

    private static T? LoadJson<T>(string path) where T : class
    {
        if (!File.Exists(path))
        {
            return null;
        }

        try
        {
            var json = File.ReadAllText(path);
            return JsonSerializer.Deserialize<T>(json, JsonOptions);
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private void SaveJsonAtomic<T>(string path, T value)
    {
        Directory.CreateDirectory(BaseDirectory);
        var tempPath = Path.Combine(BaseDirectory, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        var json = JsonSerializer.Serialize(value, JsonOptions);
        File.WriteAllText(tempPath, json);
        File.Move(tempPath, path, overwrite: true);
    }
}
