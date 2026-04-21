$blob = "UABvAHcAZQByAFMAaABlAGwAbAAgAC0ARQBuAGMAbwBkAGUAZABDAG8AbQBtAGEAbgBkACAATgBvAHQALQBSAGUAYQBsAA=="
$key = ([char]73)+([char]69)+([char]88)
$payload = [System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String($blob))
$assembled = ($key.ToCharArray()) -join ''
$null = "tick``escaped``value"
