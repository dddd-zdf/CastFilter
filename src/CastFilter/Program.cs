using System;
using System.IO;
using System.Text.Json;
using CastFilter.Elevation;
using CastFilter.Models;

namespace CastFilter;

public static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            return RunHeadlessCli(args);
        }

        var app = new App();
        app.InitializeComponent();
        return app.Run();
    }

    private static int RunHeadlessCli(string[] args)
    {
        string command = args[0].ToLowerInvariant();
        string? resultPath = null;
        CliOperationResult result;

        try
        {
            switch (command)
            {
                case "--apply" when args.Length >= 3:
                {
                    string policyPath = args[1];
                    resultPath = args[2];
                    var policyJson = File.ReadAllText(policyPath);
                    var policy = JsonSerializer.Deserialize<FilterPolicy>(policyJson, JsonOptions)
                        ?? throw new InvalidDataException("Invalid policy JSON.");
                    result = ElevationRunner.ExecuteApplyInProcess(policy);
                    break;
                }
                case "--reset" when args.Length >= 2:
                {
                    resultPath = args[1];
                    result = ElevationRunner.ExecuteResetInProcess();
                    break;
                }
                case "--verify" when args.Length >= 2:
                {
                    resultPath = args[1];
                    result = ElevationRunner.ExecuteVerifyInProcess();
                    break;
                }
                default:
                    return 2;
            }
        }
        catch (Exception ex)
        {
            result = new CliOperationResult
            {
                Success = false,
                ErrorMessage = ex.Message
            };
        }

        if (!string.IsNullOrWhiteSpace(resultPath))
        {
            try
            {
                var dir = Path.GetDirectoryName(resultPath);
                if (!string.IsNullOrWhiteSpace(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                File.WriteAllText(resultPath, JsonSerializer.Serialize(result, JsonOptions));
            }
            catch
            {
                return 3;
            }
        }

        return result.Success ? 0 : 1;
    }
}
