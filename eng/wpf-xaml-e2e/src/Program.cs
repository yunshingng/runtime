using System;
using System.IO;
using System.IO.Compression;
using System.IO.Packaging;
using System.Linq;
using System.Net.Http;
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
            Log(autoUi
                ? "AUTO_UI_MODE=invoke the same Hyperlink.RaiseNavigate dispatch used by WPF click/automation on each XPS Glyphs source."
                : "MANUAL_ACTION_REQUIRED=Click AllowedControl, DisallowedControl, UriControl, Cursor, FontFamily, ContextColor in order; press Back after each page.");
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
                        await RunAutomatedUiNavigation(window, viewer, httpLog, runId, options.GetValueOrDefault("--http-ack-url", ""), options.GetValueOrDefault("--http-ack-token", ""));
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

    private static async Task RunAutomatedUiNavigation(NavigationWindow window, DocumentViewer viewer, string httpLog, string runId, string httpAckUrl, string httpAckToken)
    {
        var raiseNavigate = typeof(Hyperlink).GetMethod("RaiseNavigate", BindingFlags.Static | BindingFlags.NonPublic);
        if (raiseNavigate == null)
            throw new MissingMethodException(typeof(Hyperlink).FullName, "RaiseNavigate");

        await Task.Delay(1000);
        for (int index = 0; index < Cases.Length; index++)
        {
            string testCase = Cases[index];
            viewer.GoToPage(index + 1);
            viewer.UpdateLayout();
            await Task.Delay(900);

            var glyph = FindNavigateGlyph(viewer, testCase, runId);
            if (glyph == null)
                throw new InvalidOperationException("Could not find the live XPS Glyphs hyperlink for " + testCase);

            Uri? target = FixedPage.GetNavigateUri(glyph);
            if (target == null)
                throw new InvalidOperationException("XPS Glyphs NavigateUri is null for " + testCase);

            Log("XPS_HYPERLINK_DISPATCH=" + testCase + " uri=" + target);
            // Use the same internal dispatch method Hyperlink.OnClick / UI Automation uses.
            // The source remains the actual XPS Glyphs element, so NavigationService's
            // XPS-origin detection and restrictive-reader decision are exercised.
            raiseNavigate.Invoke(null, new object?[] { glyph, target, null });

            DateTime deadline = DateTime.UtcNow.AddSeconds(15);
            bool requestSeen = false;
            while (DateTime.UtcNow < deadline)
            {
                if (!string.IsNullOrWhiteSpace(httpAckUrl))
                {
                    try
                    {
                        using var ackClient = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
                        string ackUri = httpAckUrl + "?case=" + Uri.EscapeDataString(testCase)
                            + "&run=" + Uri.EscapeDataString(runId)
                            + "&token=" + Uri.EscapeDataString(httpAckToken);
                        string ack = await ackClient.GetStringAsync(ackUri);
                        if (ack.Contains("\"seen\":true", StringComparison.OrdinalIgnoreCase))
                        {
                            requestSeen = true;
                            break;
                        }
                    }
                    catch (HttpRequestException) { }
                    catch (TaskCanceledException) { }
                }
                else if (File.Exists(httpLog))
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
                throw new TimeoutException("XPS Hyperlink dispatch did not reach the controlled XAML HTTP server: " + testCase);

            Log("AUTO_HTTP_CONFIRMED=" + testCase + " run=" + runId);
            await Task.Delay(1500);
            if (window.CanGoBack)
            {
                window.GoBack();
                await Task.Delay(1200);
            }
        }
    }

    private static Glyphs? FindNavigateGlyph(DependencyObject root, string testCase, string runId)
    {
        if (root is Glyphs glyphs)
        {
            Uri? target = FixedPage.GetNavigateUri(glyphs);
            if (target != null
                && target.AbsolutePath.EndsWith("/" + testCase + ".xaml", StringComparison.OrdinalIgnoreCase)
                && target.Query.Contains(runId, StringComparison.OrdinalIgnoreCase))
                return glyphs;
        }

        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            var found = FindNavigateGlyph(VisualTreeHelper.GetChild(root, i), testCase, runId);
            if (found != null) return found;
        }
        return null;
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
            page.Children.Add(shape);
            var linkGlyphs = new Glyphs {
                FontUri = new Uri(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Fonts), "arial.ttf")),
                FontRenderingEmSize = 25,
                UnicodeString = "CLICK HERE: " + test.ToUpperInvariant(),
                Fill = Brushes.White,
                OriginX = 88,
                OriginY = 150
            };
            FixedPage.SetNavigateUri(linkGlyphs,new Uri(baseUri + test + ".xaml?run=" + runId,UriKind.Absolute));
            page.Children.Add(linkGlyphs);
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
                return (split[0]=="Path" || split[0]=="Glyphs") && Uri.TryCreate(split[1],UriKind.Absolute,out var actual) &&
                    Uri.Compare(actual,expected,UriComponents.AbsoluteUri,UriFormat.SafeUnescaped,StringComparison.OrdinalIgnoreCase)==0;
            });
            if(!ok) throw new InvalidDataException("Missing exact Path NavigateUri for "+test+". Found: "+string.Join(";",found));
        }
        Log("XPS_FIXEDPAGE_COUNT="+pages.Length);
        foreach(var x in found) Log("XPS_NAVIGATEURI="+x);
        Log("XPS_VALIDATION=PASS; all six absolute Glyphs NavigateUri targets and run ID verified.");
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
