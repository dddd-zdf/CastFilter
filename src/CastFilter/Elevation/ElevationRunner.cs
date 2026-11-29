using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text.Json;
using System.Threading.Tasks;
using CastFilter.Models;
using CastFilter.Network;
using CastFilter.Wfp;

namespace CastFilter.Elevation;

public sealed class CliOperationResult
{
    public bool Success { get; set; }
    public string? ErrorMessage { get; set; }
    public AppliedState? State { get; set; }
}

/// <summary>
/// Runs WFP kernel operations directly when elevated, or via a headless self-elevated UAC child process.
/// </summary>
public sealed class ElevationRunner
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static bool IsCurrentlyElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public Task<CliOperationResult> ApplyPolicyAsync(FilterPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (IsCurrentlyElevated())
        {
            return Task.Run(() => ExecuteApplyInProcess(policy));
        }

        return RunElevatedCommandAsync("--apply", policy);
    }

    public Task<CliOperationResult> ResetAllRulesAsync()
    {
        if (IsCurrentlyElevated())
        {
            return Task.Run(ExecuteResetInProcess);
        }

        return RunElevatedCommandAsync("--reset", null);
    }

    public Task<CliOperationResult> VerifyRulesAsync()
    {
        if (IsCurrentlyElevated())
        {
            return Task.Run(ExecuteVerifyInProcess);
        }

        return RunElevatedCommandAsync("--verify", null);
    }

    public static CliOperationResult ExecuteApplyInProcess(FilterPolicy policy)
    {
        try
        {
            var resolver = new MacResolver();
            var guard = resolver.CaptureSnapshot();
            var engine = new WfpEngine();
            var state = engine.Apply(policy, guard);
            return new CliOperationResult { Success = true, State = state };
        }
        catch (Exception ex)
        {
            return new CliOperationResult { Success = false, ErrorMessage = ex.Message };
        }
    }

    public static CliOperationResult ExecuteResetInProcess()
    {
        try
        {
            var engine = new WfpEngine();
            var state = engine.Reset();
            return new CliOperationResult { Success = true, State = state };
        }
        catch (Exception ex)
        {
            return new CliOperationResult { Success = false, ErrorMessage = ex.Message };
        }
    }

    public static CliOperationResult ExecuteVerifyInProcess()
    {
        try
        {
            var engine = new WfpEngine();
            var state = engine.Verify();
            return new CliOperationResult { Success = true, State = state };
        }
        catch (Exception ex)
        {
            return new CliOperationResult { Success = false, ErrorMessage = ex.Message };
        }
    }

    private static async Task<CliOperationResult> RunElevatedCommandAsync(string verb, FilterPolicy? policy)
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return new CliOperationResult
            {
                Success = false,
                ErrorMessage = "Could not locate CastFilter executable path."
            };
        }

        string tempDir = Path.Combine(Path.GetTempPath(), "CastFilter");
        Directory.CreateDirectory(tempDir);

        string id = Guid.NewGuid().ToString("N");
        string resultPath = Path.Combine(tempDir, $"{id}.result.json");
        string? policyPath = null;

        try
        {
            string arguments;
            if (policy != null)
            {
                policyPath = Path.Combine(tempDir, $"{id}.policy.json");
                await File.WriteAllTextAsync(policyPath, JsonSerializer.Serialize(policy, JsonOptions)).ConfigureAwait(false);
                arguments = $"{verb} \"{policyPath}\" \"{resultPath}\"";
            }
            else
            {
                arguments = $"{verb} \"{resultPath}\"";
            }

            var startInfo = new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden,
                CreateNoWindow = true
            };

            using var process = Process.Start(startInfo);
            if (process == null)
            {
                return new CliOperationResult
                {
                    Success = false,
                    ErrorMessage = "Failed to start elevated CastFilter helper."
                };
            }

            await process.WaitForExitAsync().ConfigureAwait(false);

            if (!File.Exists(resultPath))
            {
                return new CliOperationResult
                {
                    Success = false,
                    ErrorMessage = $"Elevated operation exited with code {process.ExitCode} without writing a result."
                };
            }

            string resultJson = await File.ReadAllTextAsync(resultPath).ConfigureAwait(false);
            var parsed = JsonSerializer.Deserialize<CliOperationResult>(resultJson, JsonOptions);
            return parsed ?? new CliOperationResult
            {
                Success = false,
                ErrorMessage = "Elevated operation returned an empty result."
            };
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return new CliOperationResult
            {
                Success = false,
                ErrorMessage = "Administrator permission prompt was cancelled."
            };
        }
        catch (Exception ex)
        {
            return new CliOperationResult
            {
                Success = false,
                ErrorMessage = ex.Message
            };
        }
        finally
        {
            TryDeleteFile(policyPath);
            TryDeleteFile(resultPath);
        }
    }

    private static void TryDeleteFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Ignore temp cleanup failures.
        }
    }
}
