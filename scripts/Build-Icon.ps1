#requires -Version 5.1
# The same vector mark is rasterized at the Windows taskbar, Explorer and tray sizes.
$ErrorActionPreference='Stop'
Add-Type -AssemblyName PresentationCore,PresentationFramework,WindowsBase
$tiles=@()
$sizes=@(16,20,24,32,40,48,64,96,128,256)
foreach($n in $sizes){
    $shape=New-Object Windows.Media.DrawingVisual
    $dc=$shape.RenderOpen()
    $dc.PushTransform([Windows.Media.ScaleTransform]::new($n/64.0,$n/64.0))
    $sea=[Windows.Media.LinearGradientBrush]::new([Windows.Media.ColorConverter]::ConvertFromString('#109C8D'),[Windows.Media.ColorConverter]::ConvertFromString('#104254'),65)
    $dc.DrawRoundedRectangle($sea,$null,[Windows.Rect]::new(0,0,64,64),16,16)
    $dc.DrawGeometry([Windows.Media.Brushes]::White,$null,[Windows.Media.Geometry]::Parse('M 36,8 L 33,39 Q 22,35 11,40 Z'))
    $dc.DrawGeometry([Windows.Media.SolidColorBrush]::new([Windows.Media.ColorConverter]::ConvertFromString('#91E9D3')),$null,[Windows.Media.Geometry]::Parse('M 40,15 Q 47,25 51,36 Q 45,35 37,39 Z'))
    $dc.DrawGeometry([Windows.Media.Brushes]::White,$null,[Windows.Media.Geometry]::Parse('M 10,45 Q 20,41 31,43 Q 41,45 55,39 Q 46,52 34,53 Q 19,54 10,45 Z'))
    $dc.Pop()
    $dc.Close()
    $bitmap=[Windows.Media.Imaging.RenderTargetBitmap]::new($n,$n,96,96,[Windows.Media.PixelFormats]::Pbgra32)
    $bitmap.Render($shape)
    $enc=New-Object Windows.Media.Imaging.PngBitmapEncoder
    $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
    $memory=New-Object IO.MemoryStream
    $enc.Save($memory)
    $tiles+=,($memory.ToArray())
    $memory.Dispose()
}
$target=Join-Path (Split-Path -Parent $PSScriptRoot) 'assets\sail.ico'
$out=New-Object IO.MemoryStream
$bin=[IO.BinaryWriter]::new($out)
$bin.Write([uint16]0)
$bin.Write([uint16]1)
$bin.Write([uint16]$sizes.Count)
$start=6+16*$sizes.Count
for($i=0;$i -lt $sizes.Count;$i++){
    $size=[byte]($sizes[$i] % 256)
    $bin.Write($size)
    $bin.Write($size)
    $bin.Write([uint16]0)
    $bin.Write([uint16]1)
    $bin.Write([uint16]32)
    $bin.Write([uint32]$tiles[$i].Length)
    $bin.Write([uint32]$start)
    $start+=$tiles[$i].Length
}
foreach($tile in $tiles){$bin.Write([byte[]]$tile)}
$bin.Flush()
[IO.File]::WriteAllBytes($target,$out.ToArray())
$bin.Dispose()
$out.Dispose()
Write-Output ('Icon sizes '+($sizes -join ', '))
