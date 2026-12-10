# Test helper: drives the SecureOS VM mouse through the VirtualBox COM API.
# Usage: tools\vbox-mouse.ps1 "click 40 15" "drag 300 76 500 200" "move 100 100"
# Positions are guest screen pixels; the cursor is first parked at (0,0).
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Steps)

$vb = New-Object -ComObject VirtualBox.VirtualBox
$session = New-Object -ComObject VirtualBox.Session
$vb.FindMachine("SecureOS").LockMachine($session, 1)  # 1 = shared lock
$mouse = $session.Console.Mouse
$script:x = 0; $script:y = 0; $script:buttons = 0

function Send-Delta([int]$dx, [int]$dy) {
    # PS/2 packets carry at most +-255 per axis: send in small steps.
    while ($dx -ne 0 -or $dy -ne 0) {
        $sx = [Math]::Max(-100, [Math]::Min(100, $dx)); $sy = [Math]::Max(-100, [Math]::Min(100, $dy))
        $mouse.PutMouseEvent($sx, $sy, 0, 0, $script:buttons)
        $dx -= $sx; $dy -= $sy
        Start-Sleep -Milliseconds 15
    }
}
function Move-To([int]$tx, [int]$ty) {
    if ($script:abs) { $mouse.PutMouseEventAbsolute($tx + 1, $ty + 1, 0, 0, $script:buttons); Start-Sleep -Milliseconds 60 }
    else { Send-Delta ($tx - $script:x) ($ty - $script:y) }
    $script:x = $tx; $script:y = $ty
}
function Set-Buttons([int]$b) {
    $script:buttons = $b
    if ($script:abs) { $mouse.PutMouseEventAbsolute($script:x + 1, $script:y + 1, 0, 0, $b) } else { $mouse.PutMouseEvent(0, 0, 0, 0, $b) }
    Start-Sleep -Milliseconds 80
}

# With mouse integration (vboxmouse driver) the guest takes absolute positions.
$script:abs = $mouse.AbsoluteSupported
if (-not $script:abs) { Send-Delta -4000 -4000 }   # park at top-left (the guest clamps the cursor)
foreach ($step in $Steps) {
    $p = $step -split '\s+'
    switch ($p[0]) {
        'move'  { Move-To $p[1] $p[2] }
        'click' { Move-To $p[1] $p[2]; Set-Buttons 1; Set-Buttons 0 }
        'rclick'{ Move-To $p[1] $p[2]; Set-Buttons 2; Set-Buttons 0 }
        'drag'  { Move-To $p[1] $p[2]; Set-Buttons 1; Move-To $p[3] $p[4]; Set-Buttons 0 }
        'wait'  { Start-Sleep -Milliseconds $p[1] }
    }
    Start-Sleep -Milliseconds 300
}
$session.UnlockMachine()
