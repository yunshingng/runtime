[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SmbHost,
    [string]$ShareName='WpfAudit',
    [int]$Port=8765,
    [string]$LogPath='C:\WpfXpsUncLab\xaml-http-requests.txt',
    [string]$CompletionToken='',
    [string]$CompletionPath=''
)
$ErrorActionPreference='Stop'
$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run this HTTP server as Administrator on the controlled XAML host.'}
if($SmbHost -match '[/\\: ]' -or [string]::IsNullOrWhiteSpace($SmbHost)){throw 'SmbHost must be a simple hostname or IPv4 address.'}
if($ShareName -match '[/\\ ]' -or [string]::IsNullOrWhiteSpace($ShareName)){throw 'ShareName must be a simple share name.'}
if($Port -lt 1024 -or $Port -gt 65535){throw 'Port must be between 1024 and 65535.'}
New-Item -ItemType Directory -Path (Split-Path -Parent $LogPath) -Force | Out-Null
$listener=[System.Net.HttpListener]::new()
$listener.Prefixes.Add("http://+:$Port/")
$listener.Start()
"[$((Get-Date).ToString('o'))] START port=$Port smb=$SmbHost/$ShareName" | Add-Content -LiteralPath $LogPath
Write-Host "Serving controlled XAML on TCP $Port. Routes: /allowed-control.xaml /disallowed-control.xaml /uri-control.xaml /cursor.xaml /font.xaml /color.xaml"
Write-Host "Log: $LogPath. Press Ctrl+C to stop."
function Get-CaseXaml([string]$case){
  $cur="file://$SmbHost/$ShareName/probe.cur"
  $png="file://$SmbHost/$ShareName/uri-control.png"
  $font="file://$SmbHost/$ShareName/arial.ttf#Arial"
  $icc="file://$SmbHost/$ShareName/profile.icm"
  switch($case){
    'allowed-control' { return @"
<Page xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" Title="Allowed control"><Grid Background="White"><TextBlock Text="Allowed external XAML control loaded." FontSize="26" Margin="30"/></Grid></Page>
"@ }
    'disallowed-control' { return @"
<Page xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" xmlns:probe="clr-namespace:WpfXpsUncE2E;assembly=WpfXpsUncE2E" Title="Disallowed type control"><Grid><probe:ProbeDisallowedSentinel /></Grid></Page>
"@ }
    'uri-control' { return @"
<Page xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" Title="Uri control"><Image Source="$png" Width="64" Height="64"/></Page>
"@ }
    'cursor' { return @"
<Page xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" Title="CursorConverter"><Grid Background="White"><Border Width="760" Height="260" Background="#FFE8F1FF" BorderBrush="#FF245080" BorderThickness="3" Cursor="$cur"><TextBlock Text="CursorConverter remote .cur request" FontSize="22" Margin="24"/></Border></Grid></Page>
"@ }
    'font' { return @"
<Page xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" Title="FontFamilyConverter"><Grid Background="White"><TextBlock Text="FontFamilyConverter remote font source" FontFamily="$font" FontSize="32" Margin="30"/></Grid></Page>
"@ }
    'color' { return @"
<Page xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" Title="ContextColor"><Grid><Grid.Resources><SolidColorBrush x:Key="RemoteProfile" Color="ContextColor $icc 1.0,0,0,0"/></Grid.Resources><Border Width="760" Height="260" Margin="30" Background="{StaticResource RemoteProfile}"><TextBlock Text="ContextColor remote ICC/ICM profile" FontSize="22" Margin="24"/></Border></Grid></Page>
"@ }
    default { return $null }
  }
}
try {
 while($listener.IsListening){
  $ctx=$listener.GetContext()
  try {
   $remote=$ctx.Request.RemoteEndPoint.Address.ToString()
   $path=$ctx.Request.Url.AbsolutePath.Trim('/').ToLowerInvariant()
   $case=[IO.Path]::GetFileNameWithoutExtension($path)
   $run=$ctx.Request.QueryString['run']
   "[$((Get-Date).ToString('o'))] REQUEST remote=$remote method=$($ctx.Request.HttpMethod) case=$case run=$run" | Tee-Object -FilePath $LogPath -Append
   $run=$ctx.Request.QueryString['run']
   if($path -eq '__status' -and $ctx.Request.HttpMethod -eq 'GET' -and $CompletionToken -and $ctx.Request.QueryString['token'] -ceq $CompletionToken){
    $caseQuery=$ctx.Request.QueryString['case']; $runQuery=$ctx.Request.QueryString['run']
    $logText=if(Test-Path -LiteralPath $LogPath){Get-Content -LiteralPath $LogPath -Raw}else{''}
    $seen=($caseQuery -and $runQuery -and $logText.Contains("case=$caseQuery run=$runQuery",[StringComparison]::OrdinalIgnoreCase))
    $body=ConvertTo-Json -Compress @{seen=[bool]$seen}
    $bytes=[Text.Encoding]::UTF8.GetBytes($body)
    $ctx.Response.StatusCode=200; $ctx.Response.ContentType='application/json; charset=utf-8'
   } elseif($path -eq '__metadata' -and $ctx.Request.HttpMethod -eq 'GET' -and $CompletionToken -and $ctx.Request.QueryString['token'] -ceq $CompletionToken){
    $body=ConvertTo-Json -Compress @{computerName=$env:COMPUTERNAME;shareName=$ShareName}
    $bytes=[Text.Encoding]::UTF8.GetBytes($body)
    $ctx.Response.StatusCode=200; $ctx.Response.ContentType='application/json; charset=utf-8'
   } elseif($path -eq '__complete' -and $ctx.Request.HttpMethod -eq 'POST' -and $CompletionToken -and $ctx.Request.QueryString['token'] -ceq $CompletionToken){
    if(-not $CompletionPath){throw 'CompletionPath is required for the remote CI completion endpoint.'}
    [IO.File]::WriteAllText($CompletionPath,"completed=$((Get-Date).ToString('o'))")
    $bytes=[byte[]]@()
    $ctx.Response.StatusCode=204; $ctx.Response.ContentType='text/plain'
   } else {
    $body=Get-CaseXaml $case
    if(-not $body -or $ctx.Request.HttpMethod -ne 'GET'){
     $bytes=[Text.Encoding]::UTF8.GetBytes('Not Found'); $ctx.Response.StatusCode=404; $ctx.Response.ContentType='text/plain'
    } else {
     $bytes=[Text.Encoding]::UTF8.GetBytes($body); $ctx.Response.StatusCode=200; $ctx.Response.ContentType='application/xaml+xml; charset=utf-8'
     "[$((Get-Date).ToString('o'))] SERVED case=$case run=$run bytes=$($bytes.Length)" | Add-Content -LiteralPath $LogPath
    }
   }
   $ctx.Response.Headers['Cache-Control']='no-store'
   $ctx.Response.Headers['X-Content-Type-Options']='nosniff'
   $ctx.Response.ContentLength64=$bytes.Length
   $ctx.Response.OutputStream.Write($bytes,0,$bytes.Length)
  } finally { $ctx.Response.Close() }
 }
} finally { if($listener.IsListening){$listener.Stop()}; $listener.Close() }
