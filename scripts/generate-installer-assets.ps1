<#
.SYNOPSIS
    Generates deterministic Matte Graphite installer artwork for AegisWarp-2:
      - installer\assets\aegiswarp.ico (16, 24, 32, 48, 64, 128, 256 px)
      - installer\assets\wizard-sidebar.bmp (164x314 24-bit BMP)
      - installer\assets\wizard-small.bmp (55x58 24-bit BMP)
#>
[CmdletBinding()]
param(
    [string]$OutputDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Drawing

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "installer\assets"
}
$OutputDir = [System.IO.Path]::GetFullPath($OutputDir)
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

function New-Color {
    param([string]$Hex, [int]$Alpha = 255)
    $clean = $Hex.TrimStart('#')
    $r = [Convert]::ToInt32($clean.Substring(0, 2), 16)
    $g = [Convert]::ToInt32($clean.Substring(2, 2), 16)
    $b = [Convert]::ToInt32($clean.Substring(4, 2), 16)
    return [System.Drawing.Color]::FromArgb($Alpha, $r, $g, $b)
}

function New-RoundedRectPath {
    param([float]$X, [float]$Y, [float]$Width, [float]$Height, [float]$Radius)
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $Radius * 2.0
    if ($d -le 0.5) {
        $path.AddRectangle([System.Drawing.RectangleF]::new($X, $Y, $Width, $Height))
        return $path
    }
    $path.AddArc($X, $Y, $d, $d, 180, 90)
    $path.AddArc($X + $Width - $d, $Y, $d, $d, 270, 90)
    $path.AddArc($X + $Width - $d, $Y + $Height - $d, $d, $d, 0, 90)
    $path.AddArc($X, $Y + $Height - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function New-ShieldPath {
    param([float]$OriginX, [float]$OriginY, [float]$Scale)
    # Exact shield proportions from ui\MainWindow.xaml (16x16 viewbox):
    # M 8,1 L 14,3.4 L 14,8.2 C 14,11.6 11.4,14.2 8,15.5 C 4.6,14.2 2,11.6 2,8.2 L 2,3.4 Z
    $pt = {
        param([float]$px, [float]$py)
        return [System.Drawing.PointF]::new($OriginX + ($px * $Scale), $OriginY + ($py * $Scale))
    }
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddLine((& $pt 8.0 1.0), (& $pt 14.0 3.4))
    $path.AddLine((& $pt 14.0 3.4), (& $pt 14.0 8.2))
    $path.AddBezier((& $pt 14.0 8.2), (& $pt 14.0 11.6), (& $pt 11.4 14.2), (& $pt 8.0 15.5))
    $path.AddBezier((& $pt 8.0 15.5), (& $pt 4.6 14.2), (& $pt 2.0 11.6), (& $pt 2.0 8.2))
    $path.AddLine((& $pt 2.0 8.2), (& $pt 2.0 3.4))
    $path.CloseFigure()
    return $path
}

function Draw-ShieldMark {
    param(
        [System.Drawing.Graphics]$Graphics,
        [float]$CenterX,
        [float]$CenterY,
        [float]$BoxSize,
        [float]$StrokeWidth,
        [bool]$DrawAccentDot = $true
    )
    $scale = $BoxSize / 16.0
    $ox = $CenterX - ($BoxSize / 2.0)
    $oy = $CenterY - ($BoxSize / 2.0)
    $shield = New-ShieldPath -OriginX $ox -OriginY $oy -Scale $scale
    try {
        $fillBrush = New-Object System.Drawing.SolidBrush (New-Color "#1D212A")
        $strokePen = New-Object System.Drawing.Pen (New-Color "#EDEFF3"), $StrokeWidth
        $strokePen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
        try {
            $Graphics.FillPath($fillBrush, $shield)
            $Graphics.DrawPath($strokePen, $shield)
        } finally {
            $fillBrush.Dispose()
            $strokePen.Dispose()
        }

        if ($DrawAccentDot) {
            $dotSize = [Math]::Max(2.2, $BoxSize * 0.21)
            $dotX = $CenterX - ($dotSize / 2.0)
            $dotY = $oy + (7.6 * $scale) - ($dotSize / 2.0)
            $dotBrush = New-Object System.Drawing.SolidBrush (New-Color "#22C55E")
            try {
                $Graphics.FillEllipse($dotBrush, $dotX, $dotY, $dotSize, $dotSize)
            } finally {
                $dotBrush.Dispose()
            }
        }
    } finally {
        $shield.Dispose()
    }
}

function New-AppIconBitmap {
    param([int]$Size)
    $bmp = New-Object System.Drawing.Bitmap $Size, $Size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g.Clear([System.Drawing.Color]::Transparent)

        $pad = [Math]::Max(0.5, $Size * 0.04)
        $cardSize = $Size - ($pad * 2.0)
        $radius = $Size * 0.22
        $cardPath = New-RoundedRectPath -X $pad -Y $pad -Width $cardSize -Height $cardSize -Radius $radius
        try {
            $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
                [System.Drawing.PointF]::new(0, 0),
                [System.Drawing.PointF]::new(0, $Size),
                (New-Color "#171A21"),
                (New-Color "#111317")
            )
            $borderWidth = [Math]::Max(1.0, $Size * 0.032)
            $borderPen = New-Object System.Drawing.Pen (New-Color "#2F3542"), $borderWidth
            try {
                $g.FillPath($bgBrush, $cardPath)
                $g.DrawPath($borderPen, $cardPath)
            } finally {
                $bgBrush.Dispose()
                $borderPen.Dispose()
            }
        } finally {
            $cardPath.Dispose()
        }

        $shieldBox = $Size * 0.68
        $stroke = [Math]::Max(1.25, $Size * 0.068)
        Draw-ShieldMark -Graphics $g -CenterX ($Size / 2.0) -CenterY ($Size / 2.0) -BoxSize $shieldBox -StrokeWidth $stroke -DrawAccentDot ($Size -ge 20)
    } finally {
        $g.Dispose()
    }
    return $bmp
}

function Convert-BitmapToIcoPayload {
    param([System.Drawing.Bitmap]$Bitmap)
    $w = $Bitmap.Width
    $h = $Bitmap.Height

    # Use PNG encoding for 256x256 (standard Vista+ ICO spec); 32-bit BGRA DIB + AND mask for <= 128 px
    # so every Windows Shell, .NET Framework, .NET 8, and Inno Setup consumer reads it identically.
    if ($w -ge 256 -or $h -ge 256) {
        $ms = New-Object System.IO.MemoryStream
        try {
            $Bitmap.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
            return ,$ms.ToArray()
        } finally {
            $ms.Dispose()
        }
    }

    $andStride = [int]([Math]::Floor(($w + 31) / 32) * 4)
    $xorSize = $w * $h * 4
    $andSize = $andStride * $h
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter $ms
    try {
        # BITMAPINFOHEADER (40 bytes)
        $bw.Write([uint32]40)
        $bw.Write([int32]$w)
        $bw.Write([int32]($h * 2))
        $bw.Write([uint16]1)
        $bw.Write([uint16]32)
        $bw.Write([uint32]0)
        $bw.Write([uint32]($xorSize + $andSize))
        $bw.Write([int32]0)
        $bw.Write([int32]0)
        $bw.Write([uint32]0)
        $bw.Write([uint32]0)

        # XOR bitmap (bottom-up BGRA)
        for ($y = $h - 1; $y -ge 0; $y--) {
            for ($x = 0; $x -lt $w; $x++) {
                $px = $Bitmap.GetPixel($x, $y)
                $bw.Write([byte]$px.B)
                $bw.Write([byte]$px.G)
                $bw.Write([byte]$px.R)
                $bw.Write([byte]$px.A)
            }
        }

        # AND mask (bottom-up 1bpp, 1 = transparent)
        for ($y = $h - 1; $y -ge 0; $y--) {
            $row = New-Object byte[] $andStride
            for ($x = 0; $x -lt $w; $x++) {
                if ($Bitmap.GetPixel($x, $y).A -eq 0) {
                    $byteIdx = [int]([Math]::Floor($x / 8))
                    $bitIdx = 7 - ($x % 8)
                    $row[$byteIdx] = [byte]($row[$byteIdx] -bor (1 -shl $bitIdx))
                }
            }
            $bw.Write([byte[]]$row)
        }

        $bw.Flush()
        return ,$ms.ToArray()
    } finally {
        $bw.Dispose()
        $ms.Dispose()
    }
}

function Write-MultiSizeIco {
    param([string]$Path, [int[]]$Sizes)
    $entries = @()
    foreach ($sz in $Sizes) {
        $bmp = New-AppIconBitmap -Size $sz
        try {
            [byte[]]$payload = Convert-BitmapToIcoPayload -Bitmap $bmp
            $entries += [PSCustomObject]@{
                Size    = $sz
                Payload = $payload
            }
        } finally {
            $bmp.Dispose()
        }
    }

    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
    $bw = New-Object System.IO.BinaryWriter $fs
    try {
        # ICONDIR header
        $bw.Write([uint16]0)
        $bw.Write([uint16]1)
        $bw.Write([uint16]$entries.Count)

        $offset = 6 + (16 * $entries.Count)
        foreach ($e in $entries) {
            $dimByte = if ($e.Size -ge 256) { [byte]0 } else { [byte]$e.Size }
            $bw.Write($dimByte)
            $bw.Write($dimByte)
            $bw.Write([byte]0)
            $bw.Write([byte]0)
            $bw.Write([uint16]1)
            $bw.Write([uint16]32)
            $bw.Write([uint32]$e.Payload.Length)
            $bw.Write([uint32]$offset)
            $offset += $e.Payload.Length
        }

        foreach ($e in $entries) {
            $bw.Write([byte[]]$e.Payload)
        }
        $bw.Flush()
    } finally {
        $bw.Dispose()
        $fs.Dispose()
    }
}

function Write-WizardSidebarBmp {
    param([string]$Path)
    $w = 164
    $h = 314
    $bmp = New-Object System.Drawing.Bitmap $w, $h, ([System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit

        $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
            [System.Drawing.PointF]::new(0, 0),
            [System.Drawing.PointF]::new(0, $h),
            (New-Color "#14171D"),
            (New-Color "#111317")
        )
        try {
            $g.FillRectangle($bgBrush, 0, 0, $w, $h)
        } finally {
            $bgBrush.Dispose()
        }

        # Subtle right-edge hairline matching Matte Graphite theme
        $linePen = New-Object System.Drawing.Pen (New-Color "#232731"), 1
        try {
            $g.DrawLine($linePen, $w - 1, 0, $w - 1, $h)
        } finally {
            $linePen.Dispose()
        }

        # Subtle emblem card behind shield
        $cardPath = New-RoundedRectPath -X 42 -Y 58 -Width 80 -Height 80 -Radius 16
        try {
            $cardBrush = New-Object System.Drawing.SolidBrush (New-Color "#171A21")
            $cardPen = New-Object System.Drawing.Pen (New-Color "#262B36"), 1.25
            try {
                $g.FillPath($cardBrush, $cardPath)
                $g.DrawPath($cardPen, $cardPath)
            } finally {
                $cardBrush.Dispose()
                $cardPen.Dispose()
            }
        } finally {
            $cardPath.Dispose()
        }

        Draw-ShieldMark -Graphics $g -CenterX 82 -CenterY 98 -BoxSize 50 -StrokeWidth 3.2 -DrawAccentDot $true

        $sf = New-Object System.Drawing.StringFormat
        $sf.Alignment = [System.Drawing.StringAlignment]::Center
        $titleFont = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
        $subFont = New-Object System.Drawing.Font("Segoe UI", 8.2, [System.Drawing.FontStyle]::Regular)
        $footFont = New-Object System.Drawing.Font("Segoe UI", 7.5, [System.Drawing.FontStyle]::Regular)
        $primaryBrush = New-Object System.Drawing.SolidBrush (New-Color "#EDEFF3")
        $secondaryBrush = New-Object System.Drawing.SolidBrush (New-Color "#949BA8")
        $mutedBrush = New-Object System.Drawing.SolidBrush (New-Color "#68707E")
        try {
            $g.DrawString("AegisWarp-2", $titleFont, $primaryBrush, [System.Drawing.RectangleF]::new(8, 154, $w - 16, 26), $sf)
            $g.DrawString("Local-First Privacy", $subFont, $secondaryBrush, [System.Drawing.RectangleF]::new(8, 180, $w - 16, 20), $sf)
            $g.DrawString("Zero Telemetry", $footFont, $mutedBrush, [System.Drawing.RectangleF]::new(8, 276, $w - 16, 18), $sf)
        } finally {
            $sf.Dispose()
            $titleFont.Dispose()
            $subFont.Dispose()
            $footFont.Dispose()
            $primaryBrush.Dispose()
            $secondaryBrush.Dispose()
            $mutedBrush.Dispose()
        }

        $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Bmp)
    } finally {
        $g.Dispose()
        $bmp.Dispose()
    }
}

function Write-WizardSmallBmp {
    param([string]$Path)
    $w = 55
    $h = 58
    $bmp = New-Object System.Drawing.Bitmap $w, $h, ([System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.Clear((New-Color "#111317"))

        $borderPen = New-Object System.Drawing.Pen (New-Color "#232731"), 1
        try {
            $g.DrawRectangle($borderPen, 0, 0, $w - 1, $h - 1)
        } finally {
            $borderPen.Dispose()
        }

        Draw-ShieldMark -Graphics $g -CenterX ($w / 2.0) -CenterY ($h / 2.0) -BoxSize 34 -StrokeWidth 2.4 -DrawAccentDot $true
        $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Bmp)
    } finally {
        $g.Dispose()
        $bmp.Dispose()
    }
}

$icoPath = Join-Path $OutputDir "aegiswarp.ico"
$sidebarPath = Join-Path $OutputDir "wizard-sidebar.bmp"
$smallPath = Join-Path $OutputDir "wizard-small.bmp"

Write-MultiSizeIco -Path $icoPath -Sizes @(16, 24, 32, 48, 64, 128, 256)
Write-WizardSidebarBmp -Path $sidebarPath
Write-WizardSmallBmp -Path $smallPath

Write-Host "[assets] Generated installer assets in $OutputDir"
Get-Item -LiteralPath $icoPath, $sidebarPath, $smallPath | Select-Object Name, Length | Format-Table -AutoSize
