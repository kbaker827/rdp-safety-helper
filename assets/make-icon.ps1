# Draws the app icon and the README logo. Run it again after changing the design:
#   pwsh assets\make-icon.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$canvas = 256
$ink = [Drawing.Color]::FromArgb(27, 38, 54)
$paper = [Drawing.Color]::FromArgb(246, 244, 239)
$screen = [Drawing.Color]::FromArgb(14, 102, 102)
$shield = [Drawing.Color]::FromArgb(54, 190, 170)

function New-RoundedPath([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $path = [Drawing.Drawing2D.GraphicsPath]::new()
    $d = 2 * $r
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    $path
}

function New-ShieldPath([float]$x, [float]$y, [float]$w, [float]$h) {
    $mid = $x + $w / 2
    $right = $x + $w
    $path = [Drawing.Drawing2D.GraphicsPath]::new()
    $path.AddBezier($mid, $y, $mid + $w * 0.16, $y + $h * 0.1, $right - $w * 0.14, $y + $h * 0.14, $right, $y + $h * 0.14)
    $path.AddBezier($right, $y + $h * 0.14, $right, $y + $h * 0.62, $right - $w * 0.14, $y + $h * 0.84, $mid, $y + $h)
    $path.AddBezier($mid, $y + $h, $x + $w * 0.14, $y + $h * 0.84, $x, $y + $h * 0.62, $x, $y + $h * 0.14)
    $path.AddBezier($x, $y + $h * 0.14, $x + $w * 0.14, $y + $h * 0.14, $mid - $w * 0.16, $y + $h * 0.1, $mid, $y)
    $path.CloseFigure()
    $path
}

function Add-Shield($g, [float]$x, [float]$y, [float]$w, [float]$h, [float]$gap, [float]$stroke) {
    $path = New-ShieldPath $x $y $w $h
    if ($gap -gt 0) {
        $outline = [Drawing.Pen]::new($ink, 2 * $gap)
        $outline.LineJoin = 'Round'
        $g.DrawPath($outline, $path)
    }
    $g.FillPath([Drawing.SolidBrush]::new($shield), $path)
    $check = [Drawing.Pen]::new($ink, $stroke)
    $check.StartCap = $check.EndCap = 'Round'
    $check.LineJoin = 'Round'
    $g.DrawLines($check, [Drawing.PointF[]]@(
        [Drawing.PointF]::new($x + $w * 0.27, $y + $h * 0.51),
        [Drawing.PointF]::new($x + $w * 0.44, $y + $h * 0.67),
        [Drawing.PointF]::new($x + $w * 0.74, $y + $h * 0.35)))
}

function New-Logo([int]$size) {
    $bitmap = [Drawing.Bitmap]::new($size, $size, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [Drawing.Graphics]::FromImage($bitmap)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'
    $g.ScaleTransform($size / $canvas, $size / $canvas)
    $g.FillPath([Drawing.SolidBrush]::new($ink), (New-RoundedPath 4 4 248 248 54))
    if ($size -le 24) {
        # Tiny icons show only the shield, because the screen would turn into a blur.
        Add-Shield $g 44 26 168 204 0 28
    }
    else {
        $g.FillPath([Drawing.SolidBrush]::new($paper), (New-RoundedPath 36 50 184 128 16))
        $g.FillPath([Drawing.SolidBrush]::new($screen), (New-RoundedPath 50 64 156 100 6))
        $g.FillRectangle([Drawing.SolidBrush]::new($paper), 82, 178, 34, 18)
        $g.FillPath([Drawing.SolidBrush]::new($paper), (New-RoundedPath 60 194 78 14 7))
        Add-Shield $g 118 98 106 128 11 16
    }
    $g.Dispose()
    $bitmap
}

function ConvertTo-Png($bitmap) {
    $stream = [IO.MemoryStream]::new()
    $bitmap.Save($stream, [Drawing.Imaging.ImageFormat]::Png)
    , $stream.ToArray()
}

# Older parts of Windows only read uncompressed images at small sizes.
function ConvertTo-IconBitmap($bitmap) {
    $size = $bitmap.Width
    $stream = [IO.MemoryStream]::new()
    $writer = [IO.BinaryWriter]::new($stream)
    $maskBytes = [int]([Math]::Ceiling($size / 32) * 4 * $size)
    foreach ($value in 40, $size, (2 * $size)) { $writer.Write([int]$value) }
    $writer.Write([int16]1); $writer.Write([int16]32)
    foreach ($value in 0, ($size * $size * 4 + $maskBytes), 0, 0, 0, 0) { $writer.Write([int]$value) }
    for ($y = $size - 1; $y -ge 0; $y--) {
        for ($x = 0; $x -lt $size; $x++) { $writer.Write($bitmap.GetPixel($x, $y).ToArgb()) }
    }
    $writer.Write([byte[]]::new($maskBytes))
    $writer.Flush()
    , $stream.ToArray()
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 256
$images = foreach ($size in $sizes) {
    $bitmap = New-Logo $size
    [pscustomobject]@{ Size = $size; Bytes = if ($size -eq 256) { ConvertTo-Png $bitmap } else { ConvertTo-IconBitmap $bitmap } }
    $bitmap.Dispose()
}

$file = [IO.File]::Create("$PSScriptRoot\icon.ico")
$writer = [IO.BinaryWriter]::new($file)
foreach ($value in 0, 1, $images.Count) { $writer.Write([int16]$value) }
$offset = 6 + 16 * $images.Count
foreach ($image in $images) {
    $side = [byte]($image.Size % 256)
    foreach ($value in $side, $side, 0, 0) { $writer.Write([byte]$value) }
    $writer.Write([int16]1); $writer.Write([int16]32)
    $writer.Write([int]$image.Bytes.Length); $writer.Write([int]$offset)
    $offset += $image.Bytes.Length
}
foreach ($image in $images) { $writer.Write([byte[]]$image.Bytes) }
$writer.Dispose()

$logo = New-Logo 512
$logo.Save("$PSScriptRoot\logo.png", [Drawing.Imaging.ImageFormat]::Png)
$logo.Dispose()
