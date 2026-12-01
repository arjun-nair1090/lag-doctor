// Double-clickable launcher for LagDoctor.ps1.
// The script is embedded as a resource; it is written to %TEMP%\LagDoctor and run with
// Windows PowerShell in this same console window, so no .bat file or policy change is needed.
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;

[assembly: AssemblyTitle("LagDoctor")]
[assembly: AssemblyProduct("LagDoctor")]
[assembly: AssemblyDescription("Finds where your game lag and packet loss come from")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

static class Program
{
    static int Main(string[] args)
    {
        int exitCode = 1;
        try
        {
            Console.Title = "LagDoctor";

            string dir = Path.Combine(Path.GetTempPath(), "LagDoctor");
            Directory.CreateDirectory(dir);
            string script = Path.Combine(dir, "LagDoctor.ps1");
            using (Stream src = Assembly.GetExecutingAssembly().GetManifestResourceStream("LagDoctor.ps1"))
            using (FileStream dst = File.Create(script))
            {
                src.CopyTo(dst);
            }

            string powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            var cmd = new StringBuilder("-NoProfile -ExecutionPolicy Bypass -File " + Quote(script));
            foreach (string a in args) cmd.Append(' ').Append(Quote(a));

            var psi = new ProcessStartInfo(powershell, cmd.ToString());
            psi.UseShellExecute = false;   // share this console window
            using (Process p = Process.Start(psi))
            {
                p.WaitForExit();
                exitCode = p.ExitCode;
            }
        }
        catch (Exception e)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("LagDoctor could not start: " + e.Message);
            Console.ResetColor();
        }

        Console.WriteLine();
        Console.WriteLine("Press any key to close...");
        try { Console.ReadKey(true); } catch (InvalidOperationException) { }
        return exitCode;
    }

    static string Quote(string a)
    {
        if (a.Length > 0 && a.IndexOfAny(new[] { ' ', '\t', '"' }) < 0) return a;
        return "\"" + a.Replace("\"", "\\\"") + "\"";
    }
}
