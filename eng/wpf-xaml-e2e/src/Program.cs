using System;
using System.IO;
using System.IO.Compression;
using System.IO.Packaging;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using System.Xml.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Navigation;
using System.Windows.Xps;
using System.Windows.Xps.Packaging;
using System.Windows.Threading;

internal static class Program
{
    private static readonly string[] Cases = ["allowed-control", "disallowed-control", "uri-control", "cursor", "font", "color"];
    private static string report = "wpf-xps-e2e-report.txt";

    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            var options = ParseArgs(args);
            string baseValue = Required(options, "--xaml-base-url");
            string baseUri = new Uri(baseValue, UriKind.Absolute).AbsoluteUri.TrimEnd('/') + "/";
            string work = options.GetValueOrDefault("--work-dir", Path.Combine(Path.GetTempPath(), "WpfXpsUncE2E"));
            report = options.GetValueOrDefault("--report", Path.Combine(work, "wpf-xps-e2e-report.txt"));
            Directory.CreateDirectory(work);
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(report))!);
            File.WriteAllText(report, "");
            Log("OS=" + RuntimeInformation.OSDescription);
            Log("Framework=" + RuntimeInformation.FrameworkDescription);
            Log("TargetFramework=" + (AppContext.TargetFrameworkName ?? "(unknown)"));
            PrintAssembly("PresentationFramework", typeof(XamlReader).Assembly);
            PrintAssembly("PresentationCore", typeof(System.Windows.Media.Color).Assembly);
            PrintAssembly("ReachFramework", typeof(XpsDocument).Assembly);

            string runId = Guid.NewGuid().ToString("N");
            string xpsPath = Path.Combine(work, "wpf-restrictive-xaml-e2e.xps");
            CreateXps(xpsPath, baseUri, runId);
            ValidateXpsLinks(xpsPath, baseUri, runId);
            if (options.ContainsKey("--validate-xps-only"))
            {
                Log("RESULT=XPS_PACKAGE_AND_NAVIGATEURI_VALIDATION_PASS");
                return 0;
            }

            string smbHost = Required(options, "--smb-host");
            string share = options.GetValueOrDefault("--share", "WpfAudit");
            string expectedUser = options.GetValueOrDefault("--test-user", "WpfAuditTest");
            bool ciAllowElevated = options.ContainsKey("--ci-allow-elevated");
            bool autoUi = options.ContainsKey("--auto-ui");
            string httpLog = options.GetValueOrDefault("--http-log", Path.Combine(work, "xaml-http-requests.txt"));
            if (ciAllowElevated)
                Log("CI_ELEVATED_IDENTITY_ALLOWED=" + WindowsIdentity.GetCurrent().Name);
            else
                VerifyTestIdentity(expectedUser);
            VerifySentinelUnrestrictedControl();
            Log("SMB_TARGET=" + smbHost + "/" + share);
            Log("EXTERNAL_XAML_BASE=" + baseUri);
            Log("MANUAL_ACTION_REQUIRED=Click AllowedControl, DisallowedControl, UriControl, Cursor, FontFamily, ContextColor in order; press Back after each page.");
            var app = new Application { ShutdownMode = ShutdownMode.OnMainWindowClose };
            var xps = new XpsDocument(xpsPath, FileAccess.Read);
            var viewer = new DocumentViewer { Document = xps.GetFixedDocumentSequence() };
            var instructions = new TextBlock {
                Text = "Click each blue XPS link in order: AllowedControl, DisallowedControl, UriControl, Cursor, FontFamily, ContextColor. Press Back after each page.",
                TextWrapping = TextWrapping.Wrap, Margin = new Thickness(12), FontSize = 14
            };
            var dock = new DockPanel();
            DockPanel.SetDock(instructions, Dock.Top);
            dock.Children.Add(instructions);
            dock.Children.Add(viewer);
            var window = new NavigationWindow {
                Title = "WPF restrictive XAML external resource validation",
                Width = 1120, Height = 920, ShowsNavigationUI = true
            };
            window.Navigating += (_, e) => Log("NAVIGATING=" + (e.Uri?.ToString() ?? "(object)"));
            window.Navigated += (_, e) => Log("NAVIGATED=" + (e.Uri?.ToString() ?? "(object)"));
            window.LoadCompleted += (_, e) => {
                Log("LOAD_COMPLETED=" + (e.Uri?.ToString() ?? "(object)"));
                Log("RESTRICTIVE_READER_SENTINEL_INSTANCES=" + WpfXpsUncE2E.ProbeDisallowedSentinel.CreatedCount);
            };
            window.NavigationFailed += (_, e) => { Log("NAVIGATION_FAILED=" + e.Uri + " EXCEPTION=" + e.Exception); e.Handled = true; };
            window.Closed += (_, _) => { Log("WINDOW_CLOSED"); xps.Close(); };
            bool autoFailed = false;
            if (autoUi)
            {
                window.Loaded += async (_, _) =>
                {
                    try
                    {
                        await RunAutomatedUiNavigation(window, viewer, httpLog, runId);
                        Log("AUTO_UI_RESULT=ALL_SIX_XPS_LINKS_REACHED_HTTP_SERVER");
                    }
                    catch (Exception autoException)
                    {
                        autoFailed = true;
                        Log("AUTO_UI_FATAL=" + autoException);
                    }
                    finally
                    {
                        window.Close();
                    }
                };
            }
            window.Navigate(new Page { Content = dock, Title = "WPF XPS E2E validation" });
            app.Run(window);
            Log(autoUi
                ? "RESULT=AUTO_UI_FINISHED; correlate HTTP and SMB evidence."
                : "RESULT=INTERACTIVE_RUN_FINISHED; correlate this log with HTTP and SMB server evidence.");
            return autoFailed ? 1 : 0;
        }
        catch (Exception ex)
        {
            Log("FATAL=" + ex);
            return 1;
        }
    }

    private static async Task RunAutomatedUiNavigation(NavigationWindow window, DocumentViewer viewer, string httpLog, string runId)
    {
        window.WindowState = WindowState.Normal;
        window.Topmost = true;
        window.Activate();
        await Task.Delay(1500);

        for (int index = 0; index < Cases.Length; index++)
        {
            string testCase = Cases[index];
            viewer.GoToPage(index + 1);
            viewer.UpdateLayout();
            await Task.Delay(1000);

            var path = FindNavigationPath(viewer, testCase, runId);
            if (path == null)
                throw new InvalidOperationException("Could not find the rendered XPS NavigateUri Path for " + testCase);

            Point screen = path.PointToScreen(new Point(path.RenderSize.Width / 2, path.RenderSize.Height / 2));
            int x = (int)Math.Round(screen.X);
            int y = (int)Math.Round(screen.Y);
            Log("AUTO_CLICK=" + testCase + " screen=" + x + "," + y + " size=" + path.RenderSize);
            if (!NativeMethods.SetCursorPos(x, y))
                throw new InvalidOperationException("SetCursorPos failed for " + testCase);
            NativeMethods.mouse_event(NativeMethods.MouseEventLeftDown, 0, 0, 0, UIntPtr.Zero);
            await Task.Delay(80);
            NativeMethods.mouse_event(NativeMethods.MouseEventLeftUp, 0, 0, 0, UIntPtr.Zero);

            DateTime deadline = DateTime.UtcNow.AddSeconds(15);
            bool requestSeen = false;
            while (DateTime.UtcNow < deadline)
            {
                if (File.Exists(httpLog))
                {
                    string logText = File.ReadAllText(httpLog);
                    if (logText.Contains("case=" + testCase + " run=" + runId, StringComparison.OrdinalIgnoreCase))
                    {
                        requestSeen = true;
                        break;
                    }
                }
                await Task.Delay(250);
            }
            if (!requestSeen)
                throw new TimeoutException("XPS link click did not reach the controlled XAML HTTP server: " + testCase);

            Log("AUTO_HTTP_CONFIRMED=" + testCase + " run=" + runId);
            await Task.Delay(1500);
            if (window.CanGoBack)
            {
                window.GoBack();
                await Task.Delay(1200);
            }
            window.Activate();
        }
    }

    private static System.Windows.Shapes.Path? FindNavigationPath(DependencyObject root, string testCase, string runId)
    {
        if (root is System.Windows.Shapes.Path path)
        {
            Uri? target = FixedPage.GetNavigateUri(path);
            if (target != null
                && target.AbsolutePath.EndsWith("/" + testCase + ".xaml", StringComparison.OrdinalIgnoreCase)
                && target.Query.Contains(runId, StringComparison.OrdinalIgnoreCase))
                return path;
        }

        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var found = FindNavigationPath(VisualTreeHelper.GetChild(root, i), testCase, runId);
            if (found != null) return found;
        }
        return null;
    }

    private static class NativeMethods
    {
        public const uint MouseEventLeftDown = 0x0002;
        public const uint MouseEventLeftUp = 0x0004;
        [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
        public static extern bool SetCursorPos(int x, int y);
        [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
        public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extraInfo);
    }

    private static System.Collections.Generic.Dictionary<string,string> ParseArgs(string[] args)
    {
        var result = new System.Collections.Generic.Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        for (int i=0;i<args.Length;i++) {
            if (!args[i].StartsWith("--", StringComparison.Ordinal)) throw new ArgumentException("Invalid option near " + args[i]);
            if (string.Equals(args[i], "--validate-xps-only", StringComparison.OrdinalIgnoreCase)
                || string.Equals(args[i], "--auto-ui", StringComparison.OrdinalIgnoreCase)
                || string.Equals(args[i], "--ci-allow-elevated", StringComparison.OrdinalIgnoreCase))
            {
                result[args[i]] = "true";
                continue;
            }
            if (i+1>=args.Length) throw new ArgumentException("Missing value for " + args[i]);
            result[args[i]] = args[++i];
        }
        return result;
    }
    private static string Required(System.Collections.Generic.Dictionary<string,string> o,string k) =>
        o.TryGetValue(k,out var v) && !string.IsNullOrWhiteSpace(v) ? v : throw new ArgumentException("Required option " + k);
    private static void VerifyTestIdentity(string user)
    {
        using var id = WindowsIdentity.GetCurrent();
        Log("CLIENT_IDENTITY=" + id.Name);
        if (!id.Name!.EndsWith("\\" + user, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Use a dedicated standard test account named " + user + "; current identity is " + id.Name);
        if (new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("The WPF client must not run elevated.");
    }
    private static void VerifySentinelUnrestrictedControl()
    {
        const string xaml = """<probe:ProbeDisallowedSentinel xmlns:probe="clr-namespace:WpfXpsUncE2E;assembly=WpfXpsUncE2E" />""";
        int before = WpfXpsUncE2E.ProbeDisallowedSentinel.CreatedCount;
        _ = XamlReader.Parse(xaml);
        int created = WpfXpsUncE2E.ProbeDisallowedSentinel.CreatedCount - before;
        Log("SENTINEL_UNRESTRICTED_POSITIVE_CONTROL=" + created);
        if (created != 1) throw new InvalidOperationException("Sentinel positive control failed.");
        Log("SENTINEL_CONTROL=PASS");
    }
    private static void PrintAssembly(string name, Assembly a)
    {
        string version = string.IsNullOrEmpty(a.Location) ? "(no path)" : FileVersionInfoCompat(a.Location);
        Log(name + ".FullName=" + a.FullName);
        Log(name + ".Location=" + a.Location);
        Log(name + ".FileVersion=" + version);
    }
    private static string FileVersionInfoCompat(string path) => System.Diagnostics.FileVersionInfo.GetVersionInfo(path).FileVersion ?? "(unknown)";
    private static void CreateXps(string path,string baseUri,string runId)
    {
        if (File.Exists(path)) File.Delete(path);
        var doc = new FixedDocument();
        doc.DocumentPaginator.PageSize = new Size(816,1056);
        foreach (var test in Cases) {
            var page = new FixedPage { Width=816, Height=1056 };
            var shape = new System.Windows.Shapes.Path {
                Data=Geometry.Parse("M 0,0 L 700,0 L 700,150 L 0,150 Z"),
                Fill=new SolidColorBrush(Color.FromRgb(75,135,205)),
                Stroke=Brushes.Navy, StrokeThickness=2
            };
            FixedPage.SetLeft(shape,58); FixedPage.SetTop(shape,60);
            FixedPage.SetNavigateUri(shape,new Uri(baseUri + test + ".xaml?run=" + runId,UriKind.Absolute));
            page.Children.Add(shape);
            var label = new TextBlock {
                Text="CLICK HERE: " + test.ToUpperInvariant() + " validation route",
                Foreground=Brushes.White, FontSize=25, FontWeight=FontWeights.Bold,
                Width=640, TextWrapping=TextWrapping.Wrap, IsHitTestVisible=false
            };
            FixedPage.SetLeft(label,88); FixedPage.SetTop(label,112); page.Children.Add(label);
            var detail = new TextBlock {
                Text=test switch { "allowed-control"=>"Positive control: ordinary external XAML should load.", "disallowed-control"=>"Negative control: custom sentinel type should be rejected.", "uri-control"=>"Negative control: ImageSource URI should be rejected.", "cursor"=>"CursorConverter: remote .cur URI", "font"=>"FontFamilyConverter: remote font URI", _=>"ContextColor: remote ICC/ICM URI" },
                FontSize=22
            };
            FixedPage.SetLeft(detail,60); FixedPage.SetTop(detail,255); page.Children.Add(detail);
            page.Measure(new Size(816,1056)); page.Arrange(new Rect(0,0,816,1056)); page.UpdateLayout();
            doc.Pages.Add(new PageContent { Child=page });
        }
        using Package package=Package.Open(path,FileMode.Create,FileAccess.ReadWrite);
        using var xps=new XpsDocument(package,CompressionOption.Maximum,path);
        XpsDocument.CreateXpsDocumentWriter(xps).Write(doc);
    }
    private static void ValidateXpsLinks(string path,string baseUri,string runId)
    {
        using var archive=ZipFile.OpenRead(path);
        var pages=archive.Entries.Where(e=>e.FullName.EndsWith(".fpage",StringComparison.OrdinalIgnoreCase)).ToArray();
        if(pages.Length==0) throw new InvalidDataException("XPS contains no FixedPage parts.");
        var found=new System.Collections.Generic.List<string>();
        foreach(var entry in pages) {
            using var stream=entry.Open();
            var xml=XDocument.Load(stream);
            foreach(var el in xml.Descendants()) foreach(var attr in el.Attributes().Where(a=>a.Name.LocalName=="NavigateUri" || a.Name.LocalName.EndsWith(".NavigateUri",StringComparison.Ordinal)))
                found.Add(el.Name.LocalName+"|"+attr.Value);
        }
        foreach(var test in Cases) {
            var expected=new Uri(baseUri+test+".xaml?run="+runId,UriKind.Absolute);
            bool ok=found.Any(s=>{
                var split=s.Split('|',2);
                return split[0]=="Path" && Uri.TryCreate(split[1],UriKind.Absolute,out var actual) &&
                    Uri.Compare(actual,expected,UriComponents.AbsoluteUri,UriFormat.SafeUnescaped,StringComparison.OrdinalIgnoreCase)==0;
            });
            if(!ok) throw new InvalidDataException("Missing exact Path NavigateUri for "+test+". Found: "+string.Join(";",found));
        }
        Log("XPS_FIXEDPAGE_COUNT="+pages.Length);
        foreach(var x in found) Log("XPS_NAVIGATEURI="+x);
        Log("XPS_VALIDATION=PASS; all three absolute Path NavigateUri targets and run ID verified.");
    }
    private static void Log(string message)
    {
        string line="["+DateTimeOffset.Now.ToString("O")+"] "+message;
        Console.WriteLine(line);
        if(!string.IsNullOrWhiteSpace(report)) File.AppendAllText(report,line+Environment.NewLine,Encoding.UTF8);
    }
}


namespace WpfXpsUncE2E
{
    // Benign sentinel used only to determine whether externally served XAML was instantiated.
    public sealed class ProbeDisallowedSentinel
    {
        private static int _createdCount;
        public static int CreatedCount => System.Threading.Volatile.Read(ref _createdCount);
        public ProbeDisallowedSentinel() => System.Threading.Interlocked.Increment(ref _createdCount);
    }
}
